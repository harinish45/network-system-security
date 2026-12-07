export interface FirewallRuleDefinition {
  chain: 'INPUT' | 'FORWARD' | 'OUTPUT';
  protocol: 'tcp' | 'udp' | 'icmp';
  port?: number;
  sourceCidr?: string;
  action: 'ACCEPT' | 'DROP' | 'REJECT';
  comment?: string;
}

export class FirewallRuleBuilder {
  private static validateRule(rule: FirewallRuleDefinition): void {
    if (rule.port !== undefined) {
      if (!Number.isInteger(rule.port) || rule.port < 1 || rule.port > 65535) {
        throw new Error(`Invalid port number: ${rule.port}. Must be between 1 and 65535.`);
      }
    }
  }

  private static sanitizeComment(comment: string): string {
    return comment.replace(/["\\\r\n]/g, '').trim();
  }

  public static toIptables(rule: FirewallRuleDefinition): string {
    this.validateRule(rule);
    let cmd = `iptables -A ${rule.chain} -p ${rule.protocol}`;
    if (rule.sourceCidr) {
      cmd += ` -s ${rule.sourceCidr}`;
    }
    if (rule.port !== undefined && rule.protocol !== 'icmp') {
      cmd += ` --dport ${rule.port}`;
    }
    cmd += ` -j ${rule.action}`;
    if (rule.comment) {
      const safe = this.sanitizeComment(rule.comment);
      if (safe.length > 0) {
        cmd += ` -m comment --comment "${safe}"`;
      }
    }
    return cmd;
  }

  public static toNftables(rule: FirewallRuleDefinition): string {
    this.validateRule(rule);
    const verdict = rule.action.toLowerCase();
    let stmt = `nft add rule inet filter ${rule.chain.toLowerCase()} ip protocol ${rule.protocol}`;
    if (rule.sourceCidr) {
      stmt += ` ip saddr ${rule.sourceCidr}`;
    }
    if (rule.port !== undefined && rule.protocol !== 'icmp') {
      stmt += ` ${rule.protocol} dport ${rule.port}`;
    }
    stmt += ` ${verdict}`;
    if (rule.comment) {
      const safe = this.sanitizeComment(rule.comment);
      if (safe.length > 0) {
        stmt += ` comment "${safe}"`;
      }
    }
    return stmt;
  }
}
