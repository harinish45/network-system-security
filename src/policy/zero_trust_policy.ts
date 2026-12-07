import { CIDRMatcher } from './cidr_matcher';

export type NetworkAction = 'ALLOW' | 'DENY';

export interface SecurityPolicyRule {
  id: string;
  sourceSubnet: string;
  destinationPort: number;
  protocol: 'TCP' | 'UDP' | 'ICMP';
  action: NetworkAction;
  requiredTags?: string[];
}

export interface PacketContext {
  sourceIP: string;
  destinationPort: number;
  protocol: 'TCP' | 'UDP' | 'ICMP';
  sourceTags?: string[];
}

export interface EvaluationResult {
  verdict: NetworkAction;
  matchedRuleId?: string;
  reason: string;
}

export class ZeroTrustPolicyManager {
  private readonly rules: SecurityPolicyRule[] = [];

  public registerRule(rule: SecurityPolicyRule): void {
    if (!rule.id || rule.id.trim().length === 0) {
      throw new Error('Policy rule id must be non-empty');
    }
    if (!rule.sourceSubnet || rule.sourceSubnet.trim().length === 0) {
      throw new Error('Policy rule sourceSubnet must be non-empty');
    }
    this.rules.push({
      ...rule,
      requiredTags: rule.requiredTags ? [...rule.requiredTags] : undefined
    });
  }

  public getRules(): SecurityPolicyRule[] {
    return this.rules.map((rule) => ({
      ...rule,
      requiredTags: rule.requiredTags ? [...rule.requiredTags] : undefined
    }));
  }

  public evaluatePacket(packet: PacketContext): EvaluationResult {
    for (const rule of this.rules) {
      if (rule.protocol !== packet.protocol) continue;
      if (rule.destinationPort !== packet.destinationPort) continue;
      if (!CIDRMatcher.isIpInCidr(packet.sourceIP, rule.sourceSubnet)) continue;

      // Tag validation
      if (rule.requiredTags && rule.requiredTags.length > 0) {
        const packetTags = packet.sourceTags || [];
        const hasAllTags = rule.requiredTags.every((t) => packetTags.includes(t));
        if (!hasAllTags) continue;
      }

      return {
        verdict: rule.action,
        matchedRuleId: rule.id,
        reason: `Matched rule ${rule.id} (${rule.sourceSubnet}) with action ${rule.action}`
      };
    }

    // Default Zero-Trust Posture: Explicit Deny
    return {
      verdict: 'DENY',
      reason: 'Default-deny policy enforced: No matching rule allowed this traffic.'
    };
  }
}
