export class CIDRMatcher {
  /**
   * Convert a valid dotted-quad IPv4 address into an unsigned 32-bit integer.
   */
  public static ipToInt(ip: string): number {
    const parts = ip.trim().split('.');
    if (parts.length !== 4) {
      throw new Error(`Invalid IPv4 address: ${ip}`);
    }

    let result = 0;
    for (const part of parts) {
      if (!/^\d{1,3}$/.test(part)) {
        throw new Error(`Invalid IPv4 octet "${part}" in ${ip}`);
      }
      const octet = Number(part);
      if (octet < 0 || octet > 255 || (part.length > 1 && part.startsWith('0'))) {
        throw new Error(`Invalid IPv4 octet "${part}" in ${ip}`);
      }
      result = ((result << 8) + octet) >>> 0;
    }
    return result;
  }

  /**
   * Parse an IPv6 address (including :: compression) into a 128-bit bigint.
   */
  public static ipv6ToBigInt(ip: string): bigint {
    const trimmed = ip.trim().toLowerCase();
    const zoneIndex = trimmed.indexOf('%');
    const clean = zoneIndex >= 0 ? trimmed.slice(0, zoneIndex) : trimmed;

    const doubleColonCount = clean.split('::').length - 1;
    if (doubleColonCount > 1) {
      throw new Error(`Invalid IPv6 address (multiple ::): ${ip}`);
    }

    let groups: string[];
    if (doubleColonCount === 1) {
      const [leftRaw, rightRaw] = clean.split('::');
      const left = leftRaw ? leftRaw.split(':') : [];
      const right = rightRaw ? rightRaw.split(':') : [];
      const missing = 8 - (left.length + right.length);
      if (missing < 1) {
        throw new Error(`Invalid IPv6 address (too many groups): ${ip}`);
      }
      groups = [...left, ...Array<string>(missing).fill('0'), ...right];
    } else {
      groups = clean.split(':');
      if (groups.length !== 8) {
        throw new Error(`Invalid IPv6 address (expected 8 groups): ${ip}`);
      }
    }

    let value = 0n;
    for (const group of groups) {
      if (!/^[0-9a-f]{1,4}$/.test(group)) {
        throw new Error(`Invalid IPv6 hextet "${group}" in ${ip}`);
      }
      value = (value << 16n) + BigInt(parseInt(group, 16));
    }
    return value;
  }

  private static isValidIPv4(ip: string): boolean {
    try {
      this.ipToInt(ip);
      return true;
    } catch {
      return false;
    }
  }

  private static isValidIPv6(ip: string): boolean {
    try {
      this.ipv6ToBigInt(ip);
      return true;
    } catch {
      return false;
    }
  }

  /**
   * Deterministic IPv4 and IPv6 CIDR matcher.
   */
  public static isIpInCidr(ip: string, cidr: string): boolean {
    const cleanIp = ip.trim();
    const cleanCidr = cidr.trim();

    if (!cleanCidr.includes('/')) {
      if (this.isValidIPv4(cleanIp) && this.isValidIPv4(cleanCidr)) {
        return this.ipToInt(cleanIp) === this.ipToInt(cleanCidr);
      }
      if (this.isValidIPv6(cleanIp) && this.isValidIPv6(cleanCidr)) {
        return this.ipv6ToBigInt(cleanIp) === this.ipv6ToBigInt(cleanCidr);
      }
      return false;
    }

    const parts = cleanCidr.split('/');
    if (parts.length !== 2) {
      return false;
    }
    const [range, bitsStr] = parts;
    if (!/^\d{1,3}$/.test(bitsStr)) {
      return false;
    }
    const bits = Number(bitsStr);

    if (this.isValidIPv4(cleanIp) && this.isValidIPv4(range)) {
      if (bits < 0 || bits > 32) {
        return false;
      }
      const mask = bits === 0 ? 0 : (~0 << (32 - bits)) >>> 0;
      return (this.ipToInt(cleanIp) & mask) === (this.ipToInt(range) & mask);
    }

    if (this.isValidIPv6(cleanIp) && this.isValidIPv6(range)) {
      if (bits < 0 || bits > 128) {
        return false;
      }
      if (bits === 0) {
        return true;
      }
      const shift = BigInt(128 - bits);
      return (this.ipv6ToBigInt(cleanIp) >> shift) === (this.ipv6ToBigInt(range) >> shift);
    }

    return false;
  }
}
