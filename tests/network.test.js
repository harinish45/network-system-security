const assert = require('assert');
const test = require('node:test');
const {
  CIDRMatcher,
  ZeroTrustPolicyManager,
  FirewallRuleBuilder,
  CISHardeningAuditor
} = require('../dist/index.js');

test('CIDRMatcher matches IPv4 and IPv6 subnets deterministically', () => {
  assert.strictEqual(CIDRMatcher.isIpInCidr('10.0.1.45', '10.0.0.0/16'), true);
  assert.strictEqual(CIDRMatcher.isIpInCidr('10.1.1.45', '10.0.0.0/16'), false);
  assert.strictEqual(CIDRMatcher.isIpInCidr('192.168.1.100', '192.168.1.0/24'), true);
  assert.strictEqual(CIDRMatcher.isIpInCidr('192.168.2.100', '192.168.1.0/24'), false);
  assert.strictEqual(CIDRMatcher.isIpInCidr('172.16.0.5', '172.16.0.5'), true);
  assert.strictEqual(CIDRMatcher.isIpInCidr('10.0.0.1', '0.0.0.0/0'), true);
  assert.strictEqual(CIDRMatcher.isIpInCidr('999.0.0.1', '10.0.0.0/8'), false);

  // IPv6
  assert.strictEqual(CIDRMatcher.isIpInCidr('2001:db8::1', '2001:db8::/32'), true);
  assert.strictEqual(CIDRMatcher.isIpInCidr('2001:db9::1', '2001:db8::/32'), false);
  assert.strictEqual(CIDRMatcher.isIpInCidr('fe80::1ff:fe23:4567:890a', 'fe80::/10'), true);
});

test('ZeroTrustPolicyManager enforces CIDR subnet, port, protocol, tags, and default DENY', () => {
  const manager = new ZeroTrustPolicyManager();
  manager.registerRule({
    id: 'allow-payments-db',
    sourceSubnet: '10.0.1.0/24',
    destinationPort: 5432,
    protocol: 'TCP',
    action: 'ALLOW',
    requiredTags: ['role=payments-backend']
  });

  const allowed = manager.evaluatePacket({
    sourceIP: '10.0.1.45',
    destinationPort: 5432,
    protocol: 'TCP',
    sourceTags: ['role=payments-backend', 'env=prod']
  });
  assert.strictEqual(allowed.verdict, 'ALLOW');
  assert.strictEqual(allowed.matchedRuleId, 'allow-payments-db');

  // Outside subnet must DENY
  const wrongSubnet = manager.evaluatePacket({
    sourceIP: '10.0.2.45',
    destinationPort: 5432,
    protocol: 'TCP',
    sourceTags: ['role=payments-backend']
  });
  assert.strictEqual(wrongSubnet.verdict, 'DENY');

  // Missing required tag must DENY
  const missingTag = manager.evaluatePacket({
    sourceIP: '10.0.1.45',
    destinationPort: 5432,
    protocol: 'TCP',
    sourceTags: ['role=analytics']
  });
  assert.strictEqual(missingTag.verdict, 'DENY');
});

test('FirewallRuleBuilder generates iptables and nftables syntax with validation', () => {
  const rule = {
    chain: 'INPUT',
    protocol: 'tcp',
    port: 5432,
    sourceCidr: '10.0.1.0/24',
    action: 'ACCEPT'
  };

  assert.strictEqual(
    FirewallRuleBuilder.toIptables(rule),
    'iptables -A INPUT -p tcp -s 10.0.1.0/24 --dport 5432 -j ACCEPT'
  );
  assert.strictEqual(
    FirewallRuleBuilder.toNftables(rule),
    'nft add rule inet filter input ip protocol tcp ip saddr 10.0.1.0/24 tcp dport 5432 accept'
  );

  assert.throws(() => FirewallRuleBuilder.toIptables({ ...rule, port: 70000 }), /Invalid port/);
});

test('CISHardeningAuditor audits sysctl and sshd settings accurately', () => {
  const sysctlResults = CISHardeningAuditor.auditSysctl({
    'net.ipv4.ip_forward': '0',
    'net.ipv4.conf.all.send_redirects': '0',
    'net.ipv4.conf.all.accept_source_route': '0',
    'net.ipv4.conf.all.accept_redirects': '0',
    'net.ipv4.tcp_syncookies': '1'
  });
  assert.strictEqual(sysctlResults.every((r) => r.compliant), true);
  assert.strictEqual(CISHardeningAuditor.calculateComplianceScore(sysctlResults), 100);

  const sshResults = CISHardeningAuditor.auditSshdConfig({
    PermitRootLogin: 'yes',
    PasswordAuthentication: 'no',
    PermitEmptyPasswords: 'no',
    X11Forwarding: 'no',
    MaxAuthTries: '4'
  });
  assert.strictEqual(CISHardeningAuditor.calculateComplianceScore(sshResults), 80);
});
