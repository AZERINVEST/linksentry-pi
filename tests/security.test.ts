import { describe, expect, it } from 'vitest';
import { analyzeUrl } from '../src/engine/urlAnalyzer.js';
import { isPrivateOrReservedIp } from '../src/engine/ssrfGuard.js';
import { createApp } from '../src/server.js';
import type { AddressInfo } from 'node:net';

describe('LinkSentry Deterministic URL & SSRF Security Engine', () => {
  it('1. Verifies official Pi Wallet (wallet.pinet.com) with passphraseAllowed=true', async () => {
    const report = await analyzeUrl('https://wallet.pinet.com', { liveProbe: false });
    expect(report.verdict).toBe('OFFICIAL_PI');
    expect(report.riskScore).toBe(0);
    expect(report.officialMatch.passphraseAllowed).toBe(true);
    expect(report.receiptSha256).toMatch(/^[a-f0-9]{64}$/);
  });

  it('2. Flags lookalike phishing domain (wallet-pinet.xyz/unlock-passphrase) as CRITICAL_PHISHING', async () => {
    const report = await analyzeUrl('https://wallet-pinet.xyz/unlock-passphrase', { liveProbe: false });
    expect(report.verdict).toBe('CRITICAL_PHISHING');
    expect(report.riskScore).toBeGreaterThanOrEqual(65);
    expect(report.officialMatch.matched).toBe(false);
  });

  it('3. Flags subdomain spoofing (minepi.com.kyc-verify.top/claim) as CRITICAL_PHISHING', async () => {
    const report = await analyzeUrl('https://minepi.com.kyc-verify.top/claim', { liveProbe: false });
    expect(report.verdict).toBe('CRITICAL_PHISHING');
    expect(report.findings.some((f) => f.id === 'subdomain_brand_spoof')).toBe(true);
  });

  it('4. Detects Punycode + userinfo "@" spoofing', async () => {
    const report = await analyzeUrl('https://wallet.pinet.com@xn--pnet-43a.xyz/seed', { liveProbe: false });
    expect(report.verdict).toBe('CRITICAL_PHISHING');
    expect(report.findings.some((f) => f.id === 'userinfo_spoof')).toBe(true);
    expect(report.findings.some((f) => f.id === 'punycode_idn')).toBe(true);
  });

  it('5. Blocks SSRF targets (localhost, cloud metadata 169.254.169.254, IPv6 loopback, javascript:)', async () => {
    const meta = await analyzeUrl('http://169.254.169.254/latest/meta-data/', { liveProbe: false });
    const local = await analyzeUrl('http://localhost:4173/api/health', { liveProbe: false });
    const jsScheme = await analyzeUrl('javascript:alert(1)', { liveProbe: false });

    expect(meta.verdict).toBe('BLOCKED_SSRF');
    expect(local.verdict).toBe('BLOCKED_SSRF');
    expect(jsScheme.verdict).toBe('BLOCKED_SSRF');
    expect(isPrivateOrReservedIp('::1')).toBe(true);
    expect(isPrivateOrReservedIp('::ffff:127.0.0.1')).toBe(true);
    expect(isPrivateOrReservedIp('8.8.8.8')).toBe(false);
  });

  it('6. Treats unknown external domain honestly (LOW_RISK, not automatic scam)', async () => {
    const report = await analyzeUrl('https://example.org', { liveProbe: false });
    expect(report.verdict).toBe('LOW_RISK');
    expect(report.officialMatch.matched).toBe(false);
    expect(report.officialMatch.passphraseAllowed).toBe(false);
  });

  it('7. Serves Pi Sandbox CSP headers (no X-Frame-Options) and enforces 402 paywall on >3 bulk URLs', async () => {
    const app = createApp();
    const server = app.listen(0);
    const port = (server.address() as AddressInfo).port;
    const base = `http://127.0.0.1:${port}`;

    try {
      const health = await fetch(`${base}/api/health`);
      expect(health.status).toBe(200);
      expect(health.headers.get('x-frame-options')).toBeNull();
      const csp = health.headers.get('content-security-policy') || '';
      expect(csp).toContain("frame-ancestors 'self' https://*.pinet.com https://*.minepi.com");
      expect(csp).toContain('https://socialchain.app');

      // Bulk >3 without Pro Pass returns 402
      const bulk402 = await fetch(`${base}/api/scan/bulk`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          urls: [
            'https://wallet.pinet.com',
            'https://minepi.com',
            'https://example.org',
            'https://wallet-pinet.xyz'
          ]
        })
      });
      expect(bulk402.status).toBe(402);

      // Unlock Demo Pro Pass -> bulk 4 URLs succeeds
      await fetch(`${base}/api/pi/payments/complete`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ paymentId: 'p1', txid: 't1', username: 'pioneer_demo', demo: true })
      });

      const bulkOk = await fetch(`${base}/api/scan/bulk`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          username: 'pioneer_demo',
          urls: [
            'https://wallet.pinet.com',
            'https://minepi.com',
            'https://example.org',
            'https://wallet-pinet.xyz'
          ]
        })
      });
      expect(bulkOk.status).toBe(200);
      const body = (await bulkOk.json()) as { count: number; isPro: boolean };
      expect(body.count).toBe(4);
      expect(body.isPro).toBe(true);
    } finally {
      server.close();
    }
  });
});
