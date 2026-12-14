import crypto from 'node:crypto';
import net from 'node:net';
import {
  BRAND_TARGETS,
  CREDENTIAL_FORM_PATTERNS,
  HIGH_RISK_TLDS,
  PHISHING_PATH_KEYWORDS,
  SUSPICIOUS_BRAND_TOKENS,
  matchOfficialPiDomain
} from '../registry/piOfficialRegistry.js';
import { checkUrlSsrfSafe } from './ssrfGuard.js';
import { pinnedHttpGet } from './pinnedFetch.js';

export type RiskVerdict =
  | 'OFFICIAL_PI'
  | 'LOW_RISK'
  | 'CAUTION'
  | 'HIGH_RISK'
  | 'CRITICAL_PHISHING'
  | 'BLOCKED_SSRF';

export interface SignalFinding {
  id: string;
  severity: 'info' | 'low' | 'medium' | 'high' | 'critical';
  category: 'registry' | 'domain' | 'transport' | 'redirect' | 'content' | 'ssrf';
  title: string;
  detail: string;
  scoreDelta: number;
}

export interface RedirectHop {
  url: string;
  status: number;
  host: string;
}

export interface ScanReport {
  scanId: string;
  scannedAt: string;
  inputUrl: string;
  normalizedUrl: string;
  hostname: string;
  asciiHostname: string;
  verdict: RiskVerdict;
  riskScore: number; // 0 (official/clean) .. 100 (critical phishing)
  officialMatch: {
    matched: boolean;
    exact: boolean;
    label: string | null;
    passphraseAllowed: boolean;
    isThirdPartyPinetSubdomain: boolean;
  };
  tlsHttps: boolean;
  resolvedIps: string[];
  redirects: RedirectHop[];
  liveProbePerformed: boolean;
  liveProbeStatus: string;
  findings: SignalFinding[];
  recommendation: string;
  disclaimer: string;
  receiptSha256: string;
}

export interface AnalyzeOptions {
  liveProbe?: boolean;
  resolveDns?: boolean;
  timeoutMs?: number;
  maxRedirects?: number;
}

const CONFUSABLES_MAP: Record<string, string> = {
  '0': 'o',
  '1': 'l',
  '3': 'e',
  '4': 'a',
  '5': 's',
  '7': 't',
  'rn': 'm',
  'vv': 'w'
};

function normalizeConfusables(value: string): string {
  let out = value.toLowerCase();
  for (const [k, v] of Object.entries(CONFUSABLES_MAP)) {
    out = out.split(k).join(v);
  }
  return out;
}

export function levenshtein(a: string, b: string): number {
  const m = a.length;
  const n = b.length;
  const dp: number[][] = Array.from({ length: m + 1 }, () => new Array(n + 1).fill(0));
  for (let i = 0; i <= m; i++) dp[i][0] = i;
  for (let j = 0; j <= n; j++) dp[0][j] = j;
  for (let i = 1; i <= m; i++) {
    for (let j = 1; j <= n; j++) {
      const cost = a[i - 1] === b[j - 1] ? 0 : 1;
      dp[i][j] = Math.min(dp[i - 1][j] + 1, dp[i][j - 1] + 1, dp[i - 1][j - 1] + cost);
    }
  }
  return dp[m][n];
}

const MULTI_PART_PUBLIC_SUFFIXES = new Set([
  'co.uk', 'org.uk', 'ac.uk', 'gov.uk',
  'com.au', 'net.au', 'org.au',
  'com.br', 'com.tr', 'com.mx', 'co.jp', 'co.kr', 'co.in', 'com.sg', 'com.cn'
]);

function getRegistrableBase(host: string): string {
  const parts = host.toLowerCase().split('.').filter(Boolean);
  if (parts.length <= 2) return host.toLowerCase();
  const lastTwo = parts.slice(-2).join('.');
  if (MULTI_PART_PUBLIC_SUFFIXES.has(lastTwo) && parts.length >= 3) {
    return parts.slice(-3).join('.');
  }
  return lastTwo;
}

function getTld(host: string): string {
  const parts = host.toLowerCase().split('.').filter(Boolean);
  return parts.length > 1 ? parts[parts.length - 1] : '';
}

function normalizeInputUrl(raw: string): URL {
  const trimmed = raw.trim();
  if (!trimmed) throw new Error('Please enter a URL to inspect.');
  const hasScheme = /^[a-zA-Z][a-zA-Z0-9+.-]*:/.test(trimmed);
  const candidate = hasScheme ? trimmed : `https://${trimmed}`;
  return new URL(candidate);
}

function computeReceiptHash(payload: Omit<ScanReport, 'receiptSha256'>): string {
  const canonical = JSON.stringify({
    normalizedUrl: payload.normalizedUrl,
    hostname: payload.hostname,
    verdict: payload.verdict,
    riskScore: payload.riskScore,
    findings: payload.findings.map((f) => `${f.id}:${f.scoreDelta}`),
    scannedAt: payload.scannedAt
  });
  return crypto.createHash('sha256').update(canonical).digest('hex');
}

export async function analyzeUrl(
  inputUrl: string,
  options: AnalyzeOptions = {}
): Promise<ScanReport> {
  const liveProbe = options.liveProbe ?? true;
  const resolveDns = options.resolveDns ?? liveProbe;
  const timeoutMs = options.timeoutMs ?? 4500;
  const maxRedirects = options.maxRedirects ?? 4;

  const parsed = normalizeInputUrl(inputUrl);
  const findings: SignalFinding[] = [];
  const scannedAt = new Date().toISOString();
  const scanId = `ls_${crypto.randomBytes(6).toString('hex')}`;
  const disclaimer =
    'LinkSentry is a deterministic pre-flight risk inspector, not an antivirus guarantee. NEVER enter your 24-word Pi Wallet Passphrase anywhere except wallet.pinet.com inside Pi Browser.';

  // 1. SSRF & Protocol Guard (fail-closed)
  const ssrf = await checkUrlSsrfSafe(parsed, resolveDns);
  if (!ssrf.allowed) {
    findings.push({
      id: 'ssrf_blocked',
      severity: 'critical',
      category: 'ssrf',
      title: 'Blocked by SSRF / Protocol Guard',
      detail: ssrf.reason ?? 'Target is restricted.',
      scoreDelta: 100
    });
    const baseReport: Omit<ScanReport, 'receiptSha256'> = {
      scanId,
      scannedAt,
      inputUrl,
      normalizedUrl: parsed.href,
      hostname: parsed.hostname,
      asciiHostname: parsed.hostname,
      verdict: 'BLOCKED_SSRF',
      riskScore: 100,
      officialMatch: {
        matched: false,
        exact: false,
        label: null,
        passphraseAllowed: false,
        isThirdPartyPinetSubdomain: false
      },
      tlsHttps: parsed.protocol === 'https:',
      resolvedIps: ssrf.resolvedIps,
      redirects: [],
      liveProbePerformed: false,
      liveProbeStatus: 'blocked_ssrf',
      findings,
      recommendation:
        'LinkSentry refused to fetch this target because it points to a non-HTTP scheme, localhost, private IP, or cloud metadata address.',
      disclaimer
    };
    return { ...baseReport, receiptSha256: computeReceiptHash(baseReport) };
  }

  const asciiHost = parsed.hostname.toLowerCase();
  const official = matchOfficialPiDomain(asciiHost);
  let score = 0;

  // 2. Official Pi Registry Evaluation
  if (official.matched && official.entry) {
    if (official.isThirdPartyPinetSubdomain) {
      findings.push({
        id: 'third_party_pinet',
        severity: 'low',
        category: 'registry',
        title: 'PiNet Ecosystem Subdomain (Third-Party App)',
        detail: `${asciiHost} is hosted on PiNet, but is NOT wallet.pinet.com. Treat third-party PiNet apps with normal caution and never enter your wallet passphrase.`,
        scoreDelta: 12
      });
      score += 12;
    } else {
      findings.push({
        id: 'official_pi_domain',
        severity: 'info',
        category: 'registry',
        title: `Verified Official Pi Domain (${official.entry.label})`,
        detail: official.entry.notes,
        scoreDelta: 0
      });
    }
  } else {
    findings.push({
      id: 'not_official_pi',
      severity: 'info',
      category: 'registry',
      title: 'External / Non-Official Domain',
      detail: `${asciiHost} is not an official Pi Core domain. Unknown does not automatically mean scam, but never enter your Pi Wallet Passphrase here.`,
      scoreDelta: 5
    });
    score += 5;
  }

  // 3. Transport / HTTPS check
  const tlsHttps = parsed.protocol === 'https:';
  if (!tlsHttps) {
    findings.push({
      id: 'insecure_http',
      severity: 'high',
      category: 'transport',
      title: 'Unencrypted HTTP Connection (No TLS)',
      detail: 'Traffic is sent in plaintext without HTTPS encryption. Legitimate Pi services always use HTTPS.',
      scoreDelta: 28
    });
    score += 28;
  }

  // 4. Userinfo "@" credential spoofing (e.g. https://wallet.pinet.com@evil.xyz)
  if (parsed.username || parsed.password) {
    findings.push({
      id: 'userinfo_spoof',
      severity: 'critical',
      category: 'domain',
      title: 'URL Contains "@" Userinfo Spoofing',
      detail: `The URL embeds "${parsed.username}@" before the real host "${asciiHost}" — a classic trick to disguise the true destination.`,
      scoreDelta: 55
    });
    score += 55;
  }

  // 5. Punycode / IDN Homoglyph detection
  if (asciiHost.includes('xn--')) {
    findings.push({
      id: 'punycode_idn',
      severity: 'high',
      category: 'domain',
      title: 'Internationalized Punycode Domain (xn--)',
      detail: `Hostname "${asciiHost}" uses Punycode encoding, frequently abused for homoglyph lookalike attacks (e.g., Cyrillic or Greek characters mimicking Latin letters).`,
      scoreDelta: 35
    });
    score += 35;
  }

  // 6. Direct IP literal URL
  const bareHost = asciiHost.replace(/^\[|\]$/g, '');
  if (net.isIP(bareHost)) {
    findings.push({
      id: 'raw_ip_url',
      severity: 'high',
      category: 'domain',
      title: 'Raw IP Address Used Instead of Domain',
      detail: `Links pointing directly to IP ${bareHost} bypass domain reputation checks and are never used by official Pi services.`,
      scoreDelta: 30
    });
    score += 30;
  }

  // 7. Lookalike / Typosquatting & Brand Impersonation (only for non-official domains)
  if (!official.matched) {
    const baseDomain = getRegistrableBase(asciiHost);
    const normalizedHost = normalizeConfusables(asciiHost);
    const normalizedBase = normalizeConfusables(baseDomain);

    // 7a. Subdomain spoofing: e.g. wallet.pinet.com.evil.xyz or minepi.com.verify.top
    for (const target of BRAND_TARGETS) {
      if (asciiHost.includes(target) && asciiHost !== target && !asciiHost.endsWith(`.${target}`)) {
        findings.push({
          id: 'subdomain_brand_spoof',
          severity: 'critical',
          category: 'domain',
          title: `Subdomain Impersonates "${target}"`,
          detail: `Host "${asciiHost}" embeds official Pi domain "${target}" inside an unrelated domain "${baseDomain}".`,
          scoreDelta: 55
        });
        score += 55;
        break;
      }
    }

    // 7b. Levenshtein typosquatting & exact confusable match (e.g. rninepi.com -> minepi.com => dist 0!)
    let typoDetected = false;
    for (const target of BRAND_TARGETS) {
      const distRaw = levenshtein(baseDomain, target);
      const distNorm = levenshtein(normalizedBase, target);
      const distFull = levenshtein(normalizedHost, target);
      const minDist = Math.min(distRaw, distNorm, distFull);
      if (minDist >= 0 && minDist <= 2) {
        findings.push({
          id: minDist === 0 ? 'exact_confusable_clone' : 'typosquat_lookalike',
          severity: 'critical',
          category: 'domain',
          title:
            minDist === 0
              ? `Exact Homoglyph/Confusable Clone of "${target}"`
              : `Lookalike Typosquat of "${target}"`,
          detail:
            minDist === 0
              ? `"${asciiHost}" normalizes directly to official domain "${target}" via confusable characters (e.g., rn→m, 1→l, 0→o).`
              : `"${asciiHost}" is only ${minDist} edit(s) away from official domain "${target}" (after homoglyph normalization).`,
          scoreDelta: minDist === 0 ? 70 : 50
        });
        score += minDist === 0 ? 70 : 50;
        typoDetected = true;
        break;
      }
    }

    // 7c. Brand keyword inside third-party domain (e.g. wallet-pinet.example, pi-kyc-claim.xyz)
    if (!typoDetected) {
      const matchedTokens = SUSPICIOUS_BRAND_TOKENS.filter((tok) => normalizedHost.includes(tok));
      if (matchedTokens.length > 0) {
        findings.push({
          id: 'brand_keyword_impersonation',
          severity: 'high',
          category: 'domain',
          title: `Pi Brand Keyword in Unofficial Domain (${matchedTokens[0]})`,
          detail: `Domain "${asciiHost}" includes Pi-related token "${matchedTokens[0]}" while not belonging to Pi Network.`,
          scoreDelta: 34
        });
        score += 34;
      }
    }

    // 7d. High-risk TLD
    const tld = getTld(asciiHost);
    if (HIGH_RISK_TLDS.has(tld)) {
      findings.push({
        id: 'high_risk_tld',
        severity: 'medium',
        category: 'domain',
        title: `High-Abuse TLD (.${tld})`,
        detail: `The .${tld} TLD has an elevated rate of disposable crypto phishing campaigns.`,
        scoreDelta: 15
      });
      score += 15;
    }

    // 7e. Excessive subdomains
    const labelCount = asciiHost.split('.').length;
    if (labelCount >= 4) {
      findings.push({
        id: 'deep_subdomain',
        severity: 'medium',
        category: 'domain',
        title: `Deep Subdomain Nesting (${labelCount} levels)`,
        detail: 'Phishing links often stack subdomains to push the real registrable domain out of mobile browser view.',
        scoreDelta: 12
      });
      score += 12;
    }

    // 7f. Phishing keywords in path/query
    const pathAndQuery = `${parsed.pathname}${parsed.search}`.toLowerCase();
    const matchedPathKw = PHISHING_PATH_KEYWORDS.filter((kw) => pathAndQuery.includes(kw));
    if (matchedPathKw.length > 0) {
      findings.push({
        id: 'phishing_path_keywords',
        severity: 'medium',
        category: 'domain',
        title: `Sensitive Wallet/Claim Keywords in URL (${matchedPathKw.slice(0, 3).join(', ')})`,
        detail: 'URL path/query references wallet passphrase, unlock, airdrop, or KYC claim flows on an unofficial domain.',
        scoreDelta: Math.min(26, matchedPathKw.length * 14)
      });
      score += Math.min(26, matchedPathKw.length * 14);
    }
  }

  // 8. Live SSRF-Safe Redirect & Static HTML Credential Form Probe (NO JS execution)
  const redirects: RedirectHop[] = [];
  let liveProbePerformed = false;
  let liveProbeStatus = liveProbe ? 'skipped' : 'disabled_static_only';

  if (liveProbe) {
    liveProbePerformed = true;
    let currentUrl = parsed.href;
    let hopCount = 0;

    try {
      while (hopCount <= maxRedirects) {
        const hopParsed = new URL(currentUrl);
        const hopSsrf = await checkUrlSsrfSafe(hopParsed, true);
        if (!hopSsrf.allowed) {
          findings.push({
            id: 'redirect_ssrf_blocked',
            severity: 'critical',
            category: 'ssrf',
            title: 'Redirect Target Blocked by SSRF Guard',
            detail: hopSsrf.reason ?? 'Redirect attempted to reach a restricted IP/host.',
            scoreDelta: 60
          });
          score += 60;
          liveProbeStatus = 'redirect_blocked_ssrf';
          break;
        }

        if (hopSsrf.resolvedIps.length === 0) {
          liveProbeStatus = 'dns_nxdomain';
          break;
        }

        // Prefer IPv4 addresses first (avoids IPv6 egress failures on IPv4-primary hosts like Render)
        // and fall back across up to 3 safe resolved IPs if the first edge IP is unreachable.
        const orderedIps = [...hopSsrf.resolvedIps].sort((a, b) => {
          const aV4 = a.includes(':') ? 1 : 0;
          const bV4 = b.includes(':') ? 1 : 0;
          return aV4 - bV4;
        });

        let res: Awaited<ReturnType<typeof pinnedHttpGet>> | null = null;
        let lastErr: unknown = null;
        for (const candidateIp of orderedIps.slice(0, 3)) {
          try {
            res = await pinnedHttpGet(hopParsed, candidateIp, {
              timeoutMs,
              maxBytes: 128 * 1024
            });
            break;
          } catch (err) {
            lastErr = err;
          }
        }
        if (!res) {
          throw lastErr ?? new Error('All resolved IPs unreachable');
        }

        if (res.status >= 300 && res.status < 400 && res.location) {
          const nextLocation = new URL(res.location, currentUrl).href;
          redirects.push({
            url: currentUrl,
            status: res.status,
            host: hopParsed.hostname
          });
          if (hopCount === maxRedirects) {
            findings.push({
              id: 'excessive_redirects',
              severity: 'medium',
              category: 'redirect',
              title: `Redirect Chain Exceeded Limit (>${maxRedirects} hops)`,
              detail: 'Excessive redirect chains are commonly used to cloak phishing landing pages.',
              scoreDelta: 18
            });
            score += 18;
            liveProbeStatus = 'max_redirects_exceeded';
            break;
          }
          currentUrl = nextLocation;
          hopCount++;
          continue;
        }

        // Reached final response — check cross-domain redirect mismatch
        if (redirects.length > 0) {
          const finalHost = hopParsed.hostname.toLowerCase();
          if (getRegistrableBase(finalHost) !== getRegistrableBase(asciiHost)) {
            findings.push({
              id: 'cross_domain_redirect',
              severity: 'medium',
              category: 'redirect',
              title: `Cross-Domain Redirect (${asciiHost} → ${finalHost})`,
              detail: `Link redirected across domains to "${finalHost}". Verify the final destination carefully.`,
              scoreDelta: 18
            });
            score += 18;
          }
        }

        // Static HTML inspection (exact 128 KB slice from pinnedHttpGet, ZERO JS execution)
        if (res.contentType.includes('text/html') && !official.entry?.passphraseAllowed) {
          const html = res.bodyText;
          for (const rule of CREDENTIAL_FORM_PATTERNS) {
            if (rule.regex.test(html)) {
              findings.push({
                id: rule.id,
                severity: rule.weight >= 40 ? 'critical' : 'high',
                category: 'content',
                title: rule.label,
                detail: `Static HTML inspection detected "${rule.id}" on non-wallet host "${hopParsed.hostname}".`,
                scoreDelta: rule.weight
              });
              score += rule.weight;
            }
          }
        }

        liveProbeStatus = `http_${res.status}`;
        break;
      }
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Network error';
      liveProbeStatus = msg.includes('abort') ? 'timeout' : 'unreachable';
      findings.push({
        id: 'live_probe_unreachable',
        severity: 'info',
        category: 'transport',
        title: 'Live Network Probe Could Not Reach Host',
        detail: `Static domain intelligence completed, but live HTTP fetch returned: ${liveProbeStatus}.`,
        scoreDelta: 0
      });
    }
  }

  const riskScore = Math.max(0, Math.min(100, score));
  let verdict: RiskVerdict;
  let recommendation: string;

  if (official.matched && !official.isThirdPartyPinetSubdomain && riskScore <= 10) {
    verdict = 'OFFICIAL_PI';
    recommendation = official.entry?.passphraseAllowed
      ? 'Verified official Pi Wallet address (wallet.pinet.com). Confirm you are inside official Pi Browser before unlocking.'
      : `Verified official Pi Network domain (${official.entry?.label}). Note: even official non-wallet Pi sites never ask for your 24-word Wallet Passphrase.`;
  } else if (riskScore >= 65) {
    verdict = 'CRITICAL_PHISHING';
    recommendation =
      'DO NOT OPEN OR ENTER YOUR WALLET PASSPHRASE. Strong phishing or brand-impersonation indicators detected. Only wallet.pinet.com is official for Pi Wallet.';
  } else if (riskScore >= 40) {
    verdict = 'HIGH_RISK';
    recommendation =
      'High risk detected. Avoid connecting wallets or submitting any credentials. Cross-check the service in the official Pi Ecosystem Directory.';
  } else if (riskScore >= 18) {
    verdict = 'CAUTION';
    recommendation =
      'Proceed with caution. Review the flagged indicators below and never enter your 24-word Pi Wallet Passphrase on this domain.';
  } else {
    verdict = 'LOW_RISK';
    recommendation =
      'No obvious Pi phishing patterns detected in static checks. Remember: unknown external domains are not endorsed by Pi Network—never enter your wallet passphrase here.';
  }

  const baseReport: Omit<ScanReport, 'receiptSha256'> = {
    scanId,
    scannedAt,
    inputUrl,
    normalizedUrl: parsed.href,
    hostname: parsed.hostname,
    asciiHostname: asciiHost,
    verdict,
    riskScore,
    officialMatch: {
      matched: official.matched,
      exact: official.exact,
      label: official.entry?.label ?? null,
      passphraseAllowed: official.entry?.passphraseAllowed ?? false,
      isThirdPartyPinetSubdomain: official.isThirdPartyPinetSubdomain
    },
    tlsHttps,
    resolvedIps: ssrf.resolvedIps,
    redirects,
    liveProbePerformed,
    liveProbeStatus,
    findings,
    recommendation,
    disclaimer
  };

  return {
    ...baseReport,
    receiptSha256: computeReceiptHash(baseReport)
  };
}
