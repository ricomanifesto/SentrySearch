import type { BriefingJudgment } from './report-briefing';

export type OperationalAnchorCategory = 'path' | 'query' | 'version' | 'network' | 'rule';

export type OperationalAnchor = {
  key: string;
  claimClass: BriefingJudgment['claimClass'];
  headline: string;
  confidence: BriefingJudgment['confidence'];
  basis: BriefingJudgment['basis'];
  primarySourceId: string;
  sourceIds: string[];
  categories: OperationalAnchorCategory[];
  tokens: string[];
};

export const operationalAnchorCategoryLabels: Record<OperationalAnchorCategory, string> = {
  path: 'Path / registry',
  query: 'CLI / query',
  version: 'Version / ID',
  network: 'Protocol / port',
  rule: 'Detection / rule',
};

const MAX_TOKENS_PER_ANCHOR = 3;

const URL_PATTERN = /https?:\/\/\S+/gi;

const CATEGORY_PATTERNS: ReadonlyArray<{
  category: OperationalAnchorCategory;
  patterns: ReadonlyArray<RegExp>;
}> = [
  {
    category: 'path',
    patterns: [
      /\b(?:HKLM|HKCU|HKCR|HKU|HKCC|HKEY_LOCAL_MACHINE|HKEY_CURRENT_USER|HKEY_CLASSES_ROOT|HKEY_USERS)\\[A-Za-z0-9._\\-]+/gi,
      /\b[A-Za-z]:\\[A-Za-z0-9._\\-]+/g,
      /(?:^|[\s"'(`])(\/(?:etc|var|usr|opt|tmp|proc|bin|sbin|dev|sys|run|home|root|srv|mnt|boot|lib|Library|System|Applications)\/[A-Za-z0-9._/@-]+)/g,
      /(?:^|[\s"'(`])(\/[A-Za-z][A-Za-z0-9._-]{1,32}\/[A-Za-z0-9._/-]+)/g,
    ],
  },
  {
    category: 'query',
    patterns: [
      /\b[A-Za-z][A-Za-z0-9_.-]{1,32}\s*(?:==|!=|>=|<=|=|~=)\s*(?:["'`][^"'`]{1,48}["'`]|[A-Za-z0-9_.:/-]{1,48})/g,
      /\b(?:[A-Za-z][A-Za-z0-9]*[._-][A-Za-z0-9_.-]{1,31}|[A-Za-z][a-z0-9]*[A-Z][A-Za-z0-9]{0,30})\s+(?:contains|startswith|endswith)\s+["'`][^"'`]{1,48}["'`]/g,
      /\b(?:Event\s*ID|EventID|Sysmon\s*(?:Event\s*)?ID)\s*[:=]?\s*\d{1,5}\b/gi,
      /(?:^|[\s"'(`])(--[a-z][a-z0-9-]{1,30})\b/g,
      /\b[A-Za-z0-9_-]+\.(?:exe|dll|sys|ps1|sh|bat|vbs|msi|scr|elf)\b/gi,
    ],
  },
  {
    category: 'version',
    patterns: [
      /\bCVE-\d{4}-\d{4,7}\b/gi,
      /\b(?:T\d{4}(?:\.\d{3})?|S\d{4}|TA\d{4})\b/g,
      /\bv\d+\.\d+(?:\.\d+){0,2}(?:-[A-Za-z0-9.-]+)?\b(?!\.\d)/g,
      /\b[A-Z][A-Za-z0-9._-]{1,24}\s+\d+\.\d+(?:\.\d+)?\b(?!\.\d)/g,
      /(?<!\d\.)\b\d+\.\d+\.\d+(?:-[A-Za-z0-9.-]+)?\b(?!\.\d)/g,
    ],
  },
  {
    category: 'network',
    patterns: [
      /\b(?:TCP|UDP)\s*(?:port\s*)?\/?\d{1,5}\b|\bport\s+\d{1,5}\b|\b\d{1,5}\/(?:tcp|udp)\b/gi,
      /\b(?:\d{1,3}\.){3}\d{1,3}(?:\/\d{1,2})?\b/g,
      /\\\\[A-Za-z0-9._-]+\\[A-Za-z0-9._\\$-]+/g,
      /\b(?:mTLS|WireGuard|SMB|RDP|SSH|LDAPS?|DNS-over-HTTPS|DoH|SOCKS[45]|WinRM|WMI|Kerberos|NTLM|HTTPS?|TLS\s*1\.[23]|named pipe)\b/g,
    ],
  },
  {
    category: 'rule',
    patterns: [
      /\b(?:Sigma|YARA|Snort|Suricata|KQL|SPL|EQL|Sysmon|AppLocker|WDAC|GPO|Group Policy|SELinux|iptables|nftables|firewalld|WAF|EDR|SIEM)\b/g,
      /\b(?:[a-f0-9]{64}|[a-f0-9]{40}|[a-f0-9]{32})\b/gi,
    ],
  },
];

function collectMatches(text: string, patterns: ReadonlyArray<RegExp>): string[] {
  const matches: string[] = [];
  for (const pattern of patterns) {
    pattern.lastIndex = 0;
    for (const match of text.matchAll(pattern)) {
      const token = (match[1] ?? match[0]).trim().replace(/[.,;:]+$/, '');
      if (token && !matches.includes(token)) {
        matches.push(token);
      }
    }
  }
  return matches;
}

function extractAnchorSignals(headline: string): {
  categories: OperationalAnchorCategory[];
  tokens: string[];
} {
  const sanitized = headline.replace(URL_PATTERN, ' ');
  const categories: OperationalAnchorCategory[] = [];
  const tokens: string[] = [];

  for (const group of CATEGORY_PATTERNS) {
    const found = collectMatches(sanitized, group.patterns);
    if (!found.length) continue;
    categories.push(group.category);
    for (const token of found) {
      if (tokens.length < MAX_TOKENS_PER_ANCHOR && !tokens.includes(token)) {
        tokens.push(token);
      }
    }
  }

  return { categories, tokens };
}

function confidenceRank(confidence: BriefingJudgment['confidence']): number {
  if (confidence === 'disputed') return 0;
  if (confidence === 'moderate') return 1;
  return 2;
}

function basisRank(basis: BriefingJudgment['basis']): number {
  if (basis === 'reported') return 0;
  if (basis === 'description') return 1;
  return 2;
}

/**
 * Deterministically identifies verified claims containing concrete operational
 * tokens (paths, CLI/query predicates, versions/IDs, protocols/ports, or rules)
 * so analysts can jump directly to their captured source passages first.
 */
export function extractOperationalAnchors(
  findings: readonly BriefingJudgment[],
  maxAnchors = 5,
): OperationalAnchor[] {
  const candidates: Array<{ anchor: OperationalAnchor; index: number }> = [];

  for (const [index, item] of findings.entries()) {
    if (item.basis === 'unverified' || item.sourceIds.length === 0) {
      continue;
    }
    const { categories, tokens } = extractAnchorSignals(item.headline);
    if (categories.length === 0 || tokens.length === 0) {
      continue;
    }
    candidates.push({
      index,
      anchor: {
        key: item.claimClass + ':' + item.claim,
        claimClass: item.claimClass,
        headline: item.headline,
        confidence: item.confidence,
        basis: item.basis,
        primarySourceId: item.sourceIds[0],
        sourceIds: item.sourceIds,
        categories,
        tokens,
      },
    });
  }

  candidates.sort((left, right) => {
    const disputedDelta =
      Number(left.anchor.confidence !== 'disputed') -
      Number(right.anchor.confidence !== 'disputed');
    if (disputedDelta !== 0) return disputedDelta;

    const categoryDelta = right.anchor.categories.length - left.anchor.categories.length;
    if (categoryDelta !== 0) return categoryDelta;

    const confidenceDelta =
      confidenceRank(left.anchor.confidence) - confidenceRank(right.anchor.confidence);
    if (confidenceDelta !== 0) return confidenceDelta;

    const basisDelta = basisRank(left.anchor.basis) - basisRank(right.anchor.basis);
    if (basisDelta !== 0) return basisDelta;

    return left.index - right.index;
  });

  return candidates.slice(0, Math.max(0, maxAnchors)).map((entry) => entry.anchor);
}
