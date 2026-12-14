import { describe, expect, it } from 'vitest';
import http from 'node:http';
import { analyzeUrl } from '../src/engine/urlAnalyzer.js';
import { isPrivateOrReservedIp } from '../src/engine/ssrfGuard.js';
import { pinnedHttpGet } from '../src/engine/pinnedFetch.js';
import { assertValidProPayment } from '../src/pi/piPlatform.js';
import { createApp } from '../src/server.js';
import { issueSessionToken } from '../src/auth/session.js';
import type { AddressInfo } from 'node:net';

async function withServer(
  fn: (base: string) => Promise<void>,
  opts: { disableRateLimit?: boolean } = { disableRateLimit: true }
) {
  const app = createApp(opts);
  const server = app.listen(0);
  const port = (server.address() as AddressInfo).port;
  const base = `http://127.0.0.1:${port}`;
  try {
    await fn(base);
  } finally {
    server.close();
  }
}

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

  it('5. Blocks SSRF targets (localhost, metadata, IPv6 loopback, javascript:)', async () => {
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

  it('6. Blocks alternate IPv4 SSRF encodings (decimal, hex, octal, short loopback)', async () => {
    for (const payload of [
      'http://2130706433/',
      'http://0x7f000001/',
      'http://0177.0.0.1/',
      'http://127.1/'
    ]) {
      const report = await analyzeUrl(payload, { liveProbe: false });
      expect(report.verdict).toBe('BLOCKED_SSRF');
    }
  });

  it('7. Treats unknown external domain honestly (LOW_RISK, not automatic scam)', async () => {
    const report = await analyzeUrl('https://example.org', { liveProbe: false });
    expect(report.verdict).toBe('LOW_RISK');
    expect(report.officialMatch.matched).toBe(false);
    expect(report.officialMatch.passphraseAllowed).toBe(false);
  });
});

describe('LinkSentry Auth, Access Control, Payments & Hardening (Audit Regressions)', () => {
  it('8. Serves strict Pi Sandbox CSP (no X-Frame-Options, no style-src unsafe-inline)', async () => {
    await withServer(async (base) => {
      const health = await fetch(`${base}/api/health`);
      expect(health.status).toBe(200);
      expect(health.headers.get('x-frame-options')).toBeNull();
      const csp = health.headers.get('content-security-policy') || '';
      expect(csp).toContain("frame-ancestors 'self' https://*.pinet.com https://*.minepi.com");
      expect(csp).toContain("style-src 'self'");
      expect(csp).not.toContain('unsafe-inline');
    });
  });

  it('9. Rejects unauthenticated Watchlist access and blocks cross-user IDOR', async () => {
    await withServer(async (base) => {
      // Unauthenticated request rejected with 401
      const noAuth = await fetch(`${base}/api/watchlist?owner=victim`);
      expect(noAuth.status).toBe(401);

      const tokenA = issueSessionToken({ uid: 'uid-alice', username: 'alice', mode: 'pi_live' });
      const tokenB = issueSessionToken({ uid: 'uid-bob', username: 'bob', mode: 'pi_live' });

      // Alice adds an item
      const addRes = await fetch(`${base}/api/watchlist`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${tokenA}` },
        body: JSON.stringify({ url: 'https://wallet.pinet.com', label: 'My Wallet' })
      });
      expect(addRes.status).toBe(201);
      const { item } = (await addRes.json()) as { item: { id: string } };

      // Bob cannot see Alice's watchlist even if passing ?owner=alice
      const bobList = await fetch(`${base}/api/watchlist?owner=alice`, {
        headers: { Authorization: `Bearer ${tokenB}` }
      });
      const bobData = (await bobList.json()) as { items: unknown[] };
      expect(bobData.items.length).toBe(0);

      // Bob cannot delete Alice's watchlist item
      const bobDel = await fetch(`${base}/api/watchlist/${item.id}?owner=alice`, {
        method: 'DELETE',
        headers: { Authorization: `Bearer ${tokenB}` }
      });
      expect(bobDel.status).toBe(404);
    });
  });

  it('10. Rejects demo payment bypass completely when NODE_ENV=production', async () => {
    const prevEnv = process.env.NODE_ENV;
    process.env.NODE_ENV = 'production';
    try {
      await withServer(async (base) => {
        const demoToken = issueSessionToken({
          uid: 'demo-uid-linksentry',
          username: 'pioneer_demo',
          mode: 'demo_simulated'
        });

        const approveRes = await fetch(`${base}/api/pi/payments/approve`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${demoToken}` },
          body: JSON.stringify({ paymentId: 'fake_prod_pay', demo: true })
        });
        expect(approveRes.status).toBe(403);

        const completeRes = await fetch(`${base}/api/pi/payments/complete`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${demoToken}` },
          body: JSON.stringify({ paymentId: 'fake_prod_pay', txid: 'fake_tx', demo: true })
        });
        expect(completeRes.status).toBe(403);
      });
    } finally {
      process.env.NODE_ENV = prevEnv;
    }
  });

  it('11. Enforces payment lifecycle (approve before complete) & rejects replay in dev', async () => {
    await withServer(async (base) => {
      const authRes = await fetch(`${base}/api/pi/auth`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ mode: 'demo' })
      });
      const { sessionToken } = (await authRes.json()) as { sessionToken: string };

      // Completing without prior approval fails (400)
      const skipApprove = await fetch(`${base}/api/pi/payments/complete`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${sessionToken}` },
        body: JSON.stringify({ paymentId: 'p_unapproved', txid: 'tx_1', demo: true })
      });
      expect(skipApprove.status).toBe(400);

      // Proper lifecycle: approve -> complete -> replay rejected (409)
      const appRes = await fetch(`${base}/api/pi/payments/approve`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${sessionToken}` },
        body: JSON.stringify({ paymentId: 'p_valid', demo: true })
      });
      expect(appRes.status).toBe(200);

      const compRes = await fetch(`${base}/api/pi/payments/complete`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${sessionToken}` },
        body: JSON.stringify({ paymentId: 'p_valid', txid: 'tx_valid', demo: true })
      });
      expect(compRes.status).toBe(200);

      const replayRes = await fetch(`${base}/api/pi/payments/complete`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${sessionToken}` },
        body: JSON.stringify({ paymentId: 'p_valid', txid: 'tx_valid', demo: true })
      });
      expect(replayRes.status).toBe(409);
    });
  });

  it('12. Enforces 402 paywall on >3 bulk URLs and ignores forged body username', async () => {
    await withServer(async (base) => {
      const urls = [
        'https://wallet.pinet.com',
        'https://minepi.com',
        'https://example.org',
        'https://wallet-pinet.xyz'
      ];
      // Forged body username without Bearer token is rejected with 402
      const forged = await fetch(`${base}/api/scan/bulk`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ username: 'pioneer_demo', urls })
      });
      expect(forged.status).toBe(402);
    });
  });

  it('13. Rejects unauthenticated Community Reports and derives username from signed session only', async () => {
    await withServer(async (base) => {
      const noAuth = await fetch(`${base}/api/reports`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          username: 'spoofed_admin',
          url: 'https://wallet-pinet.xyz',
          evidenceNote: 'Attempted spoofing without bearer token'
        })
      });
      expect(noAuth.status).toBe(401);

      const aliceToken = issueSessionToken({ uid: 'uid-alice', username: 'real_alice', mode: 'pi_live' });
      const okRes = await fetch(`${base}/api/reports`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${aliceToken}` },
        body: JSON.stringify({
          username: 'spoofed_admin', // must be ignored!
          url: 'https://wallet-pinet.xyz',
          channel: 'Telegram',
          evidenceNote: 'Telegram scammer asking for 24-word passphrase.'
        })
      });
      expect(okRes.status).toBe(201);
      const { entry } = (await okRes.json()) as { entry: { submittedBy: string; demoSession: boolean } };
      expect(entry.submittedBy).toBe('real_alice');
      expect(entry.demoSession).toBe(false);
    });
  });

  it('14. Public /api/proof exposes aggregates only (zero usernames, paymentIds, or txids)', async () => {
    await withServer(async (base) => {
      const authRes = await fetch(`${base}/api/pi/auth`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ mode: 'demo' })
      });
      const { sessionToken } = (await authRes.json()) as { sessionToken: string };
      await fetch(`${base}/api/pi/payments/approve`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${sessionToken}` },
        body: JSON.stringify({ paymentId: 'secret_pay_12345', demo: true })
      });
      await fetch(`${base}/api/pi/payments/complete`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${sessionToken}` },
        body: JSON.stringify({ paymentId: 'secret_pay_12345', txid: 'secret_tx_98765', demo: true })
      });

      const res = await fetch(`${base}/api/proof`);
      expect(res.status).toBe(200);
      const text = await res.text();
      expect(text).not.toContain('recentPayments');
      expect(text).not.toContain('secret_pay_12345');
      expect(text).not.toContain('secret_tx_98765');
      expect(text).not.toContain('pioneer_demo');
      const data = JSON.parse(text) as { paymentStats: { totalCompleted: number } };
      expect(data.paymentStats.totalCompleted).toBe(1);
    });
  });

  it('15. Enforces rate limiting (429) on bulk scan flooding', async () => {
    await withServer(
      async (base) => {
        let saw429 = false;
        for (let i = 0; i < 8; i++) {
          const res = await fetch(`${base}/api/scan/bulk`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ urls: ['https://wallet.pinet.com'] })
          });
          if (res.status === 429) {
            saw429 = true;
            break;
          }
        }
        expect(saw429).toBe(true);
      },
      { disableRateLimit: false }
    );
  });

  it('16. pinnedHttpGet succeeds on Node >=20 (opts.all) and terminates Slowloris drip-feed by hard deadline', async () => {
    const server = http.createServer((req, res) => {
      if (req.url === '/slow') {
        res.writeHead(200, { 'Content-Type': 'text/html' });
        res.write('<html>');
        const iv = setInterval(() => {
          if (!res.destroyed) res.write('a');
        }, 80);
        res.on('close', () => clearInterval(iv));
        return;
      }
      res.writeHead(200, { 'Content-Type': 'text/html' });
      res.end('<html><title>Pi Wallet Unlock</title><textarea name="passphrase"></textarea></html>');
    });
    await new Promise<void>((r) => server.listen(0, '127.0.0.1', r));
    const port = (server.address() as AddressInfo).port;
    try {
      const ok = await pinnedHttpGet(new URL(`http://test.example:${port}/`), '127.0.0.1', {
        timeoutMs: 2000,
        maxBytes: 1024
      });
      expect(ok.status).toBe(200);
      expect(ok.bodyText).toContain('passphrase');

      await expect(
        pinnedHttpGet(new URL(`http://test.example:${port}/slow`), '127.0.0.1', {
          timeoutMs: 250,
          maxBytes: 1024
        })
      ).rejects.toThrow(/timeout/);
    } finally {
      server.close();
    }
  });

  it('17. Catches exact confusable clone rninepi.com (dist 0 after rn->m) as CRITICAL_PHISHING', async () => {
    const report = await analyzeUrl('https://rninepi.com', { liveProbe: false });
    expect(report.verdict).toBe('CRITICAL_PHISHING');
    expect(report.findings.some((f) => f.id === 'exact_confusable_clone')).toBe(true);
  });

  it('18. Blocks NAT64 (64:ff9b::a9fe:a9fe) and 6to4 (2002:7f00:1::) IPv6 SSRF encodings', () => {
    expect(isPrivateOrReservedIp('64:ff9b::a9fe:a9fe')).toBe(true);
    expect(isPrivateOrReservedIp('2002:7f00:1::')).toBe(true);
    expect(isPrivateOrReservedIp('2001:0:4136:e378::1')).toBe(true);
  });

  it('19. Rejects underpaid (0.0001 Pi), wrong-SKU, or wrong-UID Pi payments', () => {
    expect(() =>
      assertValidProPayment(
        { identifier: 'p1', user_uid: 'uid-a', amount: 0.0001, metadata: { sku: 'bulk_pro_pass' } },
        'uid-a'
      )
    ).toThrow(/Invalid payment amount/);

    expect(() =>
      assertValidProPayment(
        { identifier: 'p2', user_uid: 'uid-b', amount: 1.0, metadata: { sku: 'bulk_pro_pass' } },
        'uid-a'
      )
    ).toThrow(/does not match/);

    expect(() =>
      assertValidProPayment(
        { identifier: 'p3', user_uid: 'uid-a', amount: 1.0, metadata: { sku: 'other_sku' } },
        'uid-a'
      )
    ).toThrow(/SKU/);

    expect(() =>
      assertValidProPayment(
        { identifier: 'p4', user_uid: 'uid-a', amount: 1.0, metadata: { sku: 'bulk_pro_pass' } },
        'uid-a'
      )
    ).not.toThrow();
  });

  it('20. Rate limiter ignores spoofed leftmost X-Forwarded-For and isolates demo UIDs', async () => {
    await withServer(
      async (base) => {
        // Two demo sessions receive distinct UIDs
        const d1 = (await (
          await fetch(`${base}/api/pi/auth`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ mode: 'demo' })
          })
        ).json()) as { uid: string };
        const d2 = (await (
          await fetch(`${base}/api/pi/auth`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ mode: 'demo' })
          })
        ).json()) as { uid: string };
        expect(d1.uid).not.toBe(d2.uid);

        // Spoofing X-Forwarded-For with a chain still hits 429 on req.ip
        let saw429 = false;
        for (let i = 0; i < 9; i++) {
          const res = await fetch(`${base}/api/scan/bulk`, {
            method: 'POST',
            headers: {
              'Content-Type': 'application/json',
              'X-Forwarded-For': `10.8.8.${i}, 127.0.0.1`
            },
            body: JSON.stringify({ urls: ['https://wallet.pinet.com'] })
          });
          if (res.status === 429) {
            saw429 = true;
            break;
          }
        }
        expect(saw429).toBe(true);
      },
      { disableRateLimit: false }
    );
  });

  it('21. Watchlist recheck enforces global live-probe semaphore (returns 503 when cap is 0)', async () => {
    const app = createApp({ disableRateLimit: true, maxConcurrentLiveProbes: 0 });
    const server = app.listen(0);
    const port = (server.address() as AddressInfo).port;
    const base = `http://127.0.0.1:${port}`;
    try {
      const token = issueSessionToken({ uid: 'uid-sem', username: 'sem_tester', mode: 'pi_live' });
      const addRes = await fetch(`${base}/api/watchlist`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${token}` },
        body: JSON.stringify({ url: 'https://wallet.pinet.com', label: 'Sem Test' })
      });
      const { item } = (await addRes.json()) as { item: { id: string } };

      const recheck = await fetch(`${base}/api/watchlist/${item.id}/recheck`, {
        method: 'POST',
        headers: { Authorization: `Bearer ${token}` }
      });
      expect(recheck.status).toBe(503);
    } finally {
      server.close();
    }
  });

  it('22. Render CF-Connecting-IP rate limiter blocks 25x spoofed X-Forwarded-For with HTTP 429', async () => {
    const prevRender = process.env.RENDER;
    process.env.RENDER = 'true';
    try {
      await withServer(
        async (base) => {
          let saw429 = false;
          for (let i = 0; i < 25; i++) {
            const res = await fetch(`${base}/api/scan`, {
              method: 'POST',
              headers: {
                'Content-Type': 'application/json',
                'CF-Connecting-IP': '198.51.100.77',
                'X-Forwarded-For': `10.9.9.${i}`
              },
              body: JSON.stringify({ url: 'https://wallet.pinet.com', liveProbe: false })
            });
            if (res.status === 429) {
              saw429 = true;
              break;
            }
          }
          expect(saw429).toBe(true);
        },
        { disableRateLimit: false }
      );
    } finally {
      if (prevRender === undefined) delete process.env.RENDER;
      else process.env.RENDER = prevRender;
    }
  });

  it('23. Production mode serves zero fabricated seed reports and masks public submitter usernames', async () => {
    const prevEnv = process.env.NODE_ENV;
    process.env.NODE_ENV = 'production';
    try {
      const app = createApp({ disableRateLimit: true, store: new (await import('../src/store/memoryStore.js')).LinkSentryStore(null) });
      const server = app.listen(0);
      const port = (server.address() as AddressInfo).port;
      const base = `http://127.0.0.1:${port}`;
      try {
        const emptyRes = await fetch(`${base}/api/reports`);
        const emptyData = (await emptyRes.json()) as { reports: unknown[] };
        expect(emptyData.reports.length).toBe(0);

        const token = issueSessionToken({ uid: 'uid-real', username: 'secret_pioneer', mode: 'pi_live' });
        await fetch(`${base}/api/reports`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${token}` },
          body: JSON.stringify({
            url: 'https://wallet-pinet.xyz/claim',
            channel: 'Telegram',
            evidenceNote: 'Real phishing DM asking for 24-word passphrase.'
          })
        });

        const afterRes = await fetch(`${base}/api/reports`);
        const afterData = (await afterRes.json()) as { reports: Array<{ submittedBy: string }> };
        expect(afterData.reports.length).toBe(1);
        expect(afterData.reports[0].submittedBy).toBe('se***r');
        expect(afterData.reports[0].submittedBy).not.toContain('secret_pioneer');
      } finally {
        server.close();
      }
    } finally {
      process.env.NODE_ENV = prevEnv;
    }
  });
});
