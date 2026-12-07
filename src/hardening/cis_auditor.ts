export interface CISCheckResult {
  ruleId: string;
  description: string;
  compliant: boolean;
  actualValue: string;
  expectedValue: string;
}

export class CISHardeningAuditor {
  public static auditSysctl(settings: Record<string, string>): CISCheckResult[] {
    const standards: Record<string, { desc: string; expected: string }> = {
      'net.ipv4.ip_forward': { desc: 'Disable IP forwarding', expected: '0' },
      'net.ipv4.conf.all.send_redirects': { desc: 'Disable packet send redirects', expected: '0' },
      'net.ipv4.conf.all.accept_source_route': { desc: 'Disable source routing', expected: '0' },
      'net.ipv4.conf.all.accept_redirects': { desc: 'Disable ICMP redirect acceptance', expected: '0' },
      'net.ipv4.tcp_syncookies': { desc: 'Enable TCP SYN cookies against SYN floods', expected: '1' }
    };

    return Object.entries(standards).map(([key, config]) => {
      const actual = settings[key] ?? 'unset';
      return {
        ruleId: `CIS-NET-${key}`,
        description: config.desc,
        compliant: actual === config.expected,
        actualValue: actual,
        expectedValue: config.expected
      };
    });
  }

  public static auditSshdConfig(config: Record<string, string>): CISCheckResult[] {
    const standards: Record<string, { desc: string; expected: string }> = {
      PermitRootLogin: { desc: 'Disable SSH root login', expected: 'no' },
      PasswordAuthentication: { desc: 'Require key-based SSH authentication', expected: 'no' },
      PermitEmptyPasswords: { desc: 'Disallow empty SSH passwords', expected: 'no' },
      X11Forwarding: { desc: 'Disable X11 forwarding over SSH', expected: 'no' },
      MaxAuthTries: { desc: 'Limit SSH authentication attempts', expected: '4' }
    };

    return Object.entries(standards).map(([key, standard]) => {
      const actual = config[key] ?? 'unset';
      return {
        ruleId: `CIS-SSH-${key}`,
        description: standard.desc,
        compliant: actual.toLowerCase() === standard.expected.toLowerCase(),
        actualValue: actual,
        expectedValue: standard.expected
      };
    });
  }

  public static calculateComplianceScore(results: CISCheckResult[]): number {
    if (results.length === 0) {
      return 100;
    }
    const passed = results.filter((r) => r.compliant).length;
    return Math.round((passed / results.length) * 100);
  }
}
