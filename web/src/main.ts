import {
  CIDRMatcher,
  CISHardeningAuditor,
  FirewallRuleBuilder,
  ZeroTrustPolicyManager,
  type FirewallRuleDefinition
} from './engine';
import { initDefenseSphereScene } from './scene';

function mustEl<T extends HTMLElement>(id: string): T {
  const el = document.getElementById(id);
  if (!el) throw new Error(`Missing DOM element #${id}`);
  return el as T;
}

const tabs = Array.from(document.querySelectorAll<HTMLButtonElement>('.tab'));
const tabPanels = Array.from(document.querySelectorAll<HTMLElement>('.tab-panel'));

for (const tab of tabs) {
  tab.addEventListener('click', () => {
    const target = tab.dataset.tab;
    tabs.forEach((t) => {
      const active = t === tab;
      t.classList.toggle('active', active);
      t.setAttribute('aria-selected', String(active));
    });
    tabPanels.forEach((p) => p.classList.toggle('active', p.id === `tab-${target}`));
  });
}

const teleVerdict = mustEl<HTMLElement>('tele-verdict');
const teleCounts = mustEl<HTMLElement>('tele-counts');
const teleMotion = mustEl<HTMLElement>('tele-motion');

let allowedCount = 0;
let blockedCount = 0;

const sceneCtrl = initDefenseSphereScene(
  mustEl('three-container'),
  mustEl('node-tooltip'),
  mustEl('scene-hud'),
  (reduced) => {
    teleMotion.textContent = reduced ? 'Reduced (Accessible)' : 'Standard 60fps';
  }
);

function recordPacketVerdict(verdict: 'ALLOW' | 'DENY', ip: string): void {
  if (verdict === 'ALLOW') allowedCount++;
  else blockedCount++;
  teleVerdict.textContent = `${verdict} (${ip})`;
  teleCounts.textContent = `${blockedCount} / ${allowedCount}`;
  sceneCtrl.emitPacket(verdict, ip);
}

// --- TAB 1: Zero-Trust Policy Manager ---
const policyManager = new ZeroTrustPolicyManager();
policyManager.registerRule({
  id: 'allow-payments-db',
  sourceSubnet: '10.0.1.0/24',
  destinationPort: 5432,
  protocol: 'TCP',
  action: 'ALLOW',
  requiredTags: ['role=payments-backend']
});
policyManager.registerRule({
  id: 'allow-https-ingress',
  sourceSubnet: '192.168.10.0/24',
  destinationPort: 443,
  protocol: 'TCP',
  action: 'ALLOW'
});
policyManager.registerRule({
  id: 'deny-legacy-telnet',
  sourceSubnet: '0.0.0.0/0',
  destinationPort: 23,
  protocol: 'TCP',
  action: 'DENY'
});

const pktIp = mustEl<HTMLInputElement>('pkt-ip');
const pktPort = mustEl<HTMLInputElement>('pkt-port');
const pktProto = mustEl<HTMLSelectElement>('pkt-proto');
const pktTags = mustEl<HTMLInputElement>('pkt-tags');
const ztnaVerdict = mustEl<HTMLElement>('ztna-verdict');
const ztnaRule = mustEl<HTMLElement>('ztna-rule');
const ztnaReason = mustEl<HTMLElement>('ztna-reason');
const ztnaRuleList = mustEl<HTMLElement>('ztna-rule-list');

function renderPolicyRules(): void {
  ztnaRuleList.innerHTML = '';
  for (const r of policyManager.getRules()) {
    const row = document.createElement('div');
    row.className = 'rule-row';
    const tags = r.requiredTags && r.requiredTags.length > 0 ? ` [${r.requiredTags.join(', ')}]` : '';
    row.innerHTML = `<span><strong>${r.id}</strong> · ${r.sourceSubnet} → :${r.destinationPort}/${r.protocol}${tags}</span>`;
    const badge = document.createElement('span');
    badge.className = `badge ${r.action === 'ALLOW' ? 'ok' : 'err'}`;
    badge.textContent = r.action;
    row.appendChild(badge);
    ztnaRuleList.appendChild(row);
  }
}

function evaluateCurrentPacket(): void {
  const ip = pktIp.value.trim();
  const port = Number(pktPort.value);
  const protocol = pktProto.value as 'TCP' | 'UDP' | 'ICMP';
  const tags = pktTags.value
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean);

  const res = policyManager.evaluatePacket({
    sourceIP: ip,
    destinationPort: port,
    protocol,
    sourceTags: tags
  });

  ztnaVerdict.textContent = res.verdict;
  ztnaVerdict.className = `badge ${res.verdict === 'ALLOW' ? 'ok' : 'err'}`;
  ztnaRule.textContent = res.matchedRuleId ?? 'NONE (DEFAULT-DENY)';
  ztnaReason.textContent = res.reason;
  recordPacketVerdict(res.verdict, ip);
}

mustEl('btn-eval-packet').addEventListener('click', evaluateCurrentPacket);
mustEl('btn-preset-allow').addEventListener('click', () => {
  pktIp.value = '10.0.1.45';
  pktPort.value = '5432';
  pktProto.value = 'TCP';
  pktTags.value = 'role=payments-backend, env=prod';
  evaluateCurrentPacket();
});
mustEl('btn-preset-rogue').addEventListener('click', () => {
  pktIp.value = '10.99.4.12';
  pktPort.value = '5432';
  pktProto.value = 'TCP';
  pktTags.value = 'role=compromised-pod';
  evaluateCurrentPacket();
});
mustEl('btn-add-rule').addEventListener('click', () => {
  const ip = pktIp.value.trim();
  const port = Number(pktPort.value) || 443;
  const protocol = pktProto.value as 'TCP' | 'UDP' | 'ICMP';
  const subnet = ip.includes(':') ? `${ip}/128` : `${ip}/32`;
  const tags = pktTags.value
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean);

  policyManager.registerRule({
    id: `custom-allow-${policyManager.getRules().length + 1}`,
    sourceSubnet: subnet,
    destinationPort: port,
    protocol,
    action: 'ALLOW',
    requiredTags: tags.length > 0 ? tags : undefined
  });
  renderPolicyRules();
  evaluateCurrentPacket();
});

mustEl('btn-burst-sim').addEventListener('click', () => {
  const probes = ['10.0.1.45', '185.220.101.4', '10.99.1.7', '192.168.10.12', '45.155.205.9'];
  for (const probe of probes) {
    const res = policyManager.evaluatePacket({
      sourceIP: probe,
      destinationPort: probe.startsWith('192.168.') ? 443 : 5432,
      protocol: 'TCP',
      sourceTags: probe === '10.0.1.45' ? ['role=payments-backend'] : []
    });
    recordPacketVerdict(res.verdict, probe);
  }
});

// --- TAB 2: CIDR Matcher ---
const cidrIp = mustEl<HTMLInputElement>('cidr-ip');
const cidrRange = mustEl<HTMLInputElement>('cidr-range');
const cidrBadge = mustEl<HTMLElement>('cidr-badge');
const cidrFamily = mustEl<HTMLElement>('cidr-family');
const cidrMatchBool = mustEl<HTMLElement>('cidr-match-bool');
const cidrDetails = mustEl<HTMLElement>('cidr-details');

function runCidrCheck(): void {
  const ip = cidrIp.value.trim();
  const range = cidrRange.value.trim();
  const matched = CIDRMatcher.isIpInCidr(ip, range);
  const isV6 = ip.includes(':') || range.includes(':');
  cidrFamily.textContent = isV6 ? 'IPv6 (128-bit BigInt)' : 'IPv4 (32-bit Unsigned Int)';
  cidrMatchBool.textContent = String(matched);
  cidrBadge.textContent = matched ? 'SUBNET MATCH' : 'OUT OF RANGE';
  cidrBadge.className = `badge ${matched ? 'ok' : 'err'}`;
  cidrDetails.textContent = matched
    ? `${ip} falls inside ${range}`
    : `${ip} does not match ${range} (or address family mismatch / invalid format)`;
}

mustEl('btn-check-cidr').addEventListener('click', runCidrCheck);
mustEl('btn-cidr-v6').addEventListener('click', () => {
  cidrIp.value = '2001:db8:85a3::8a2e:370:7334';
  cidrRange.value = '2001:db8::/32';
  runCidrCheck();
});

// --- TAB 3: Firewall Rule Builder ---
const fwChain = mustEl<HTMLSelectElement>('fw-chain');
const fwProto = mustEl<HTMLSelectElement>('fw-proto');
const fwCidr = mustEl<HTMLInputElement>('fw-cidr');
const fwPort = mustEl<HTMLInputElement>('fw-port');
const fwAction = mustEl<HTMLSelectElement>('fw-action');
const fwComment = mustEl<HTMLInputElement>('fw-comment');
const fwStatus = mustEl<HTMLElement>('fw-status');
const outIptables = mustEl<HTMLElement>('out-iptables');
const outNftables = mustEl<HTMLElement>('out-nftables');

function compileFirewallRules(): void {
  try {
    const def: FirewallRuleDefinition = {
      chain: fwChain.value as FirewallRuleDefinition['chain'],
      protocol: fwProto.value as FirewallRuleDefinition['protocol'],
      sourceCidr: fwCidr.value.trim() || undefined,
      port: fwProto.value === 'icmp' ? undefined : Number(fwPort.value),
      action: fwAction.value as FirewallRuleDefinition['action'],
      comment: fwComment.value.trim() || undefined
    };
    outIptables.textContent = FirewallRuleBuilder.toIptables(def);
    outNftables.textContent = FirewallRuleBuilder.toNftables(def);
    fwStatus.textContent = 'COMPILED';
    fwStatus.className = 'badge ok';
  } catch (err) {
    fwStatus.textContent = 'VALIDATION ERROR';
    fwStatus.className = 'badge err';
    outIptables.textContent = err instanceof Error ? err.message : String(err);
    outNftables.textContent = '—';
  }
}

mustEl('btn-gen-fw').addEventListener('click', compileFirewallRules);

// --- TAB 4: CIS Hardening Auditor ---
const cisScore = mustEl<HTMLElement>('cis-score');
const cisPassed = mustEl<HTMLElement>('cis-passed');
const cisPosture = mustEl<HTMLElement>('cis-posture');
const cisResultsList = mustEl<HTMLElement>('cis-results-list');

const sysctlState: Record<string, string> = {
  'net.ipv4.ip_forward': '0',
  'net.ipv4.conf.all.send_redirects': '0',
  'net.ipv4.conf.all.accept_source_route': '0',
  'net.ipv4.conf.all.accept_redirects': '0',
  'net.ipv4.tcp_syncookies': '1'
};

const sshdState: Record<string, string> = {
  PermitRootLogin: 'no',
  PasswordAuthentication: 'no',
  PermitEmptyPasswords: 'no',
  X11Forwarding: 'no',
  MaxAuthTries: '4'
};

function runCisAudit(): void {
  const sysctlResults = CISHardeningAuditor.auditSysctl(sysctlState);
  const sshdResults = CISHardeningAuditor.auditSshdConfig(sshdState);
  const all = [...sysctlResults, ...sshdResults];
  const score = CISHardeningAuditor.calculateComplianceScore(all);
  const passed = all.filter((r) => r.compliant).length;

  cisScore.textContent = `${score}%`;
  cisPassed.textContent = `${passed} / ${all.length}`;
  cisPosture.textContent = score === 100 ? 'HARDENED' : 'DRIFT DETECTED';
  sceneCtrl.setShieldAlert(score === 100 ? 'hardened' : 'drift');

  cisResultsList.innerHTML = '';
  for (const item of all) {
    const row = document.createElement('div');
    row.className = `cis-row ${item.compliant ? 'pass' : 'fail'}`;
    const left = document.createElement('span');
    left.textContent = `${item.ruleId} (expected=${item.expectedValue})`;

    const input = document.createElement('input');
    input.className = 'cis-input';
    input.value = item.actualValue;
    input.setAttribute('aria-label', item.ruleId);
    input.addEventListener('change', () => {
      if (item.ruleId.startsWith('CIS-NET-')) {
        sysctlState[item.ruleId.replace('CIS-NET-', '')] = input.value.trim();
      } else {
        sshdState[item.ruleId.replace('CIS-SSH-', '')] = input.value.trim();
      }
      runCisAudit();
    });

    row.appendChild(left);
    row.appendChild(input);
    cisResultsList.appendChild(row);
  }
}

mustEl('btn-cis-audit').addEventListener('click', runCisAudit);
mustEl('btn-cis-hardened').addEventListener('click', () => {
  sysctlState['net.ipv4.ip_forward'] = '0';
  sysctlState['net.ipv4.tcp_syncookies'] = '1';
  sshdState.PermitRootLogin = 'no';
  sshdState.PasswordAuthentication = 'no';
  runCisAudit();
});
mustEl('btn-cis-drifted').addEventListener('click', () => {
  sysctlState['net.ipv4.ip_forward'] = '1';
  sshdState.PermitRootLogin = 'yes';
  runCisAudit();
});

// Initialize views
renderPolicyRules();
evaluateCurrentPacket();
runCidrCheck();
compileFirewallRules();
runCisAudit();
