import crypto from 'node:crypto';
import express from 'express';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { analyzeUrl } from './engine/urlAnalyzer.js';
import { OFFICIAL_PI_DOMAINS } from './registry/piOfficialRegistry.js';
import { LinkSentryStore, type CommunityReport } from './store/memoryStore.js';
import {
  approvePiPayment,
  assertValidProPayment,
  completePiPayment,
  fetchPiPayment,
  getPiConfig,
  verifyPiAccessToken
} from './pi/piPlatform.js';
import {
  extractBearerPrincipal,
  issueSessionToken,
  requireAuth
} from './auth/session.js';
import { createRateLimiter } from './middleware/rateLimit.js';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const publicDir = path.resolve(__dirname, '../public');

const APP_VERSION = '1.3.0';

function maskUsername(username: string): string {
  const clean = username.trim();
  if (clean.length <= 2) return 'p***';
  return `${clean.slice(0, 2)}***${clean.slice(-1)}`;
}

function isDemoPaymentsAllowed(): boolean {
  return process.env.NODE_ENV !== 'production' && (process.env.PI_SANDBOX ?? 'true').toLowerCase() !== 'false';
}

export interface CreateAppOptions {
  disableRateLimit?: boolean;
  maxConcurrentLiveProbes?: number;
  store?: LinkSentryStore;
}

export function createApp(options: CreateAppOptions = {}) {
  const app = express();
  const store = options.store ?? new LinkSentryStore();

  // Behind Cloudflare -> Render Edge -> Render LB (3 proxy hops on Render; 1 hop locally)
  app.set('trust proxy', process.env.RENDER === 'true' ? 3 : 1);
  app.disable('x-powered-by');
  app.use(express.json({ limit: '64kb' }));

  const noopLimiter: express.RequestHandler = (_req, _res, next) => next();
  const scanLimiter = options.disableRateLimit
    ? noopLimiter
    : createRateLimiter({ windowMs: 60_000, max: 20, name: 'single_scan' });
  const bulkLimiter = options.disableRateLimit
    ? noopLimiter
    : createRateLimiter({ windowMs: 60_000, max: 6, name: 'bulk_scan' });
  const writeLimiter = options.disableRateLimit
    ? noopLimiter
    : createRateLimiter({ windowMs: 60_000, max: 15, name: 'write_api' });

  let activeLiveProbes = 0;
  const MAX_CONCURRENT_LIVE_PROBES = options.maxConcurrentLiveProbes ?? 6;

  function tryAcquireLiveProbes(slots: number): boolean {
    if (activeLiveProbes + slots > MAX_CONCURRENT_LIVE_PROBES) return false;
    activeLiveProbes += slots;
    return true;
  }

  function releaseLiveProbes(slots: number): void {
    activeLiveProbes = Math.max(0, activeLiveProbes - slots);
  }

  // Pi Sandbox & Pi Browser compatible security headers (strict CSP — NO 'unsafe-inline', NO X-Frame-Options)
  app.use((_req, res, next) => {
    res.setHeader(
      'Content-Security-Policy',
      [
        "default-src 'self'",
        "script-src 'self' https://sdk.minepi.com",
        "style-src 'self'",
        "img-src 'self' data:",
        "connect-src 'self' https://socialchain.app https://api.minepi.com",
        "frame-ancestors 'self' https://*.pinet.com https://*.minepi.com"
      ].join('; ')
    );
    res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
    res.setHeader('X-Content-Type-Options', 'nosniff');
    next();
  });

  // Pi domain ownership verification endpoint
  app.get('/validation-key.txt', (_req, res) => {
    const key = process.env.PI_VALIDATION_KEY?.trim();
    if (!key) {
      res.status(404).type('text/plain').send('PI_VALIDATION_KEY not configured yet.');
      return;
    }
    res.type('text/plain').send(key);
  });

  app.get('/api/health', (_req, res) => {
    res.json({
      status: 'ok',
      app: 'LinkSentry',
      version: APP_VERSION,
      pi: getPiConfig(),
      demoPaymentsAllowed: isDemoPaymentsAllowed(),
      persistenceHealthy: store.persistenceHealthy,
      storage: store.storageBackend,
      timestamp: new Date().toISOString()
    });
  });

  // Single URL deterministic scan (ALWAYS FREE, rate-limited + concurrency-capped)
  app.post('/api/scan', scanLimiter, async (req, res) => {
    let acquired = false;
    try {
      const url = typeof req.body?.url === 'string' ? req.body.url : '';
      const liveProbe = req.body?.liveProbe !== false;
      if (!url.trim() || url.length > 2048) {
        res.status(400).json({ error: 'Provide a valid URL (1–2048 chars).' });
        return;
      }
      if (liveProbe) {
        if (!tryAcquireLiveProbes(1)) {
          res.status(503).json({ error: 'Live probe capacity busy. Retry in a few seconds or disable Live Probe.' });
          return;
        }
        acquired = true;
      }
      const report = await analyzeUrl(url, { liveProbe, resolveDns: liveProbe });
      store.recordScan(report);
      res.json(report);
    } catch (err) {
      res.status(400).json({
        error: err instanceof Error ? err.message : 'Unable to parse or inspect URL.'
      });
    } finally {
      if (acquired) releaseLiveProbes(1);
    }
  });

  // Bulk URL scan (Pro entitlement verified ONLY via signed Bearer session UID)
  app.post('/api/scan/bulk', bulkLimiter, async (req, res) => {
    try {
      const urls = Array.isArray(req.body?.urls) ? req.body.urls : [];
      const liveProbe = req.body?.liveProbe === true;

      const cleaned = urls
        .filter((u: unknown): u is string => typeof u === 'string' && u.trim().length > 0 && u.length <= 2048)
        .slice(0, 15);

      if (cleaned.length === 0) {
        res.status(400).json({ error: 'Provide at least 1 URL for bulk inspection.' });
        return;
      }

      const principal = extractBearerPrincipal(req);
      const isPro = principal ? store.isProUid(principal.uid) : false;

      if (cleaned.length > 3 && !isPro) {
        res.status(402).json({
          error: 'Bulk scanning more than 3 URLs requires an authenticated LinkSentry Pro Pass (1.0 Pi).',
          paymentRequired: true,
          sku: 'bulk_pro_pass',
          amountPi: 1.0
        });
        return;
      }

      // Bounded concurrency (3 at a time) and respects global liveProbe semaphore
      const results = [];
      for (let i = 0; i < cleaned.length; i += 3) {
        const slice = cleaned.slice(i, i + 3);
        if (liveProbe && !tryAcquireLiveProbes(slice.length)) {
          res.status(503).json({ error: 'Live probe capacity busy. Retry shortly or disable Live Probe.' });
          return;
        }
        try {
          const batch = await Promise.all(
            slice.map((u: string) => analyzeUrl(u, { liveProbe, resolveDns: liveProbe }))
          );
          results.push(...batch);
        } finally {
          if (liveProbe) releaseLiveProbes(slice.length);
        }
      }
      results.forEach((r) => store.recordScan(r));
      res.json({ count: results.length, isPro, results });
    } catch (err) {
      res.status(400).json({
        error: err instanceof Error ? err.message : 'Bulk scan failed.'
      });
    }
  });

  // Pi Authentication — issues cryptographically signed HMAC session token bound to verified Pi UID
  app.post('/api/pi/auth', writeLimiter, async (req, res) => {
    const mode = req.body?.mode;
    if (mode === 'demo') {
      // Unique isolated UID per demo session so demo visitors cannot see each other's watchlists
      const uid = `demo-uid-${crypto.randomBytes(6).toString('hex')}`;
      const username = 'pioneer_demo';
      const sessionToken = issueSessionToken({ uid, username, mode: 'demo_simulated' });
      res.json({
        uid,
        username,
        mode: 'demo_simulated',
        sessionToken,
        isPro: store.isProUid(uid),
        demoPaymentsAllowed: isDemoPaymentsAllowed(),
        note: 'Demo session active outside Pi Browser. Open via Pi Sandbox or Pi Browser for live Pioneer authentication.'
      });
      return;
    }

    const accessToken = typeof req.body?.accessToken === 'string' ? req.body.accessToken : '';
    if (!accessToken) {
      res.status(400).json({ error: 'Missing Pi accessToken.' });
      return;
    }

    try {
      const profile = await verifyPiAccessToken(accessToken);
      const sessionToken = issueSessionToken({
        uid: profile.uid,
        username: profile.username,
        mode: 'pi_live'
      });
      res.json({
        ...profile,
        sessionToken,
        isPro: store.isProUid(profile.uid)
      });
    } catch (err) {
      res.status(401).json({
        error: err instanceof Error ? err.message : 'Pi token verification failed.'
      });
    }
  });

  // Pi Payments — Server-side Approve (REQUIRES authenticated session; demo disabled in production)
  app.post('/api/pi/payments/approve', requireAuth, writeLimiter, async (req, res) => {
    const principal = req.principal!;
    const paymentId = typeof req.body?.paymentId === 'string' ? req.body.paymentId.trim() : '';
    const demo = req.body?.demo === true;

    if (!paymentId || paymentId.length > 128) {
      res.status(400).json({ error: 'Missing or invalid paymentId.' });
      return;
    }

    const existing = store.getPayment(paymentId);
    if (existing && existing.status === 'completed') {
      res.status(409).json({ error: 'Payment ID already completed (replay rejected).' });
      return;
    }
    if (existing && existing.uid !== principal.uid) {
      res.status(403).json({ error: 'Payment ID belongs to a different authenticated principal.' });
      return;
    }

    if (demo) {
      if (!isDemoPaymentsAllowed() || principal.mode !== 'demo_simulated') {
        res.status(403).json({
          error: 'Simulated demo payments are disabled in production or for non-demo sessions.'
        });
        return;
      }
      store.recordPayment({
        paymentId,
        uid: principal.uid,
        sku: 'bulk_pro_pass',
        amountPi: 1.0,
        status: 'approved',
        mode: 'demo_simulated',
        updatedAt: new Date().toISOString()
      });
      res.json({ approved: true, paymentId, mode: 'demo_simulated' });
      return;
    }

    if (principal.mode !== 'pi_live') {
      res.status(403).json({ error: 'Live Pi payments require a verified Pi Network session.' });
      return;
    }

    try {
      const piPayment = await fetchPiPayment(paymentId);
      assertValidProPayment(piPayment, principal.uid);
      const result = await approvePiPayment(paymentId);
      store.recordPayment({
        paymentId,
        uid: principal.uid,
        sku: 'bulk_pro_pass',
        amountPi: piPayment.amount,
        status: 'approved',
        mode: 'pi_live',
        updatedAt: new Date().toISOString()
      });
      res.json({ approved: true, paymentId, mode: 'pi_live', result });
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Pi payment approval failed.';
      const status = msg.startsWith('Invalid payment') || msg.includes('does not match') ? 400 : 502;
      res.status(status).json({ error: msg });
    }
  });

  // Pi Payments — Server-side Complete (bound to verified principal.uid + replay-protected + approved-lifecycle check)
  app.post('/api/pi/payments/complete', requireAuth, writeLimiter, async (req, res) => {
    const principal = req.principal!;
    const paymentId = typeof req.body?.paymentId === 'string' ? req.body.paymentId.trim() : '';
    const txid = typeof req.body?.txid === 'string' ? req.body.txid.trim() : '';
    const demo = req.body?.demo === true;

    if (!paymentId || !txid || paymentId.length > 128 || txid.length > 128) {
      res.status(400).json({ error: 'Missing or invalid paymentId or txid.' });
      return;
    }

    const existing = store.getPayment(paymentId);
    if (existing?.status === 'completed' || store.isTxidUsed(txid)) {
      res.status(409).json({ error: 'Payment or transaction already completed (replay rejected).' });
      return;
    }

    if (demo) {
      if (!isDemoPaymentsAllowed() || principal.mode !== 'demo_simulated') {
        res.status(403).json({
          error: 'Simulated demo payments are disabled in production or for non-demo sessions.'
        });
        return;
      }
      if (!existing || existing.uid !== principal.uid || existing.status !== 'approved') {
        res.status(400).json({ error: 'Demo payment must be approved by the same session before completion.' });
        return;
      }
      store.recordPayment({
        paymentId,
        uid: principal.uid,
        sku: 'bulk_pro_pass',
        amountPi: 1.0,
        status: 'completed',
        txid,
        mode: 'demo_simulated',
        updatedAt: new Date().toISOString()
      });
      res.json({ completed: true, isPro: true, paymentId, mode: 'demo_simulated' });
      return;
    }

    if (principal.mode !== 'pi_live') {
      res.status(403).json({ error: 'Live Pi payment completion requires a verified Pi Network session.' });
      return;
    }
    if (existing && existing.uid !== principal.uid) {
      res.status(403).json({ error: 'Payment belongs to a different authenticated principal.' });
      return;
    }

    try {
      const piPayment = await fetchPiPayment(paymentId);
      assertValidProPayment(piPayment, principal.uid);
      const result = await completePiPayment(paymentId, txid);
      store.recordPayment({
        paymentId,
        uid: principal.uid,
        sku: 'bulk_pro_pass',
        amountPi: piPayment.amount,
        status: 'completed',
        txid,
        mode: 'pi_live',
        updatedAt: new Date().toISOString()
      });
      res.json({ completed: true, isPro: true, paymentId, mode: 'pi_live', result });
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Pi payment completion failed.';
      const status = msg.startsWith('Invalid payment') || msg.includes('does not match') ? 400 : 502;
      res.status(status).json({ error: msg });
    }
  });

  // Personal Watchlist (STRICTLY bound to req.principal.uid — zero client-controlled owner!)
  app.get('/api/watchlist', requireAuth, (req, res) => {
    res.json({ items: store.getWatchlist(req.principal!.uid) });
  });

  app.post('/api/watchlist', requireAuth, writeLimiter, async (req, res) => {
    try {
      const uid = req.principal!.uid;
      const url = typeof req.body?.url === 'string' ? req.body.url.trim() : '';
      const label = typeof req.body?.label === 'string' ? req.body.label : '';
      if (!url || url.length > 2048) {
        res.status(400).json({ error: 'Provide a valid URL (1–2048 chars).' });
        return;
      }
      const existing = store.getWatchlist(uid);
      const isPro = store.isProUid(uid);
      if (existing.length >= 3 && !isPro) {
        res.status(402).json({
          error: 'Free Watchlist supports up to 3 domains. Unlock Pro Pass (1.0 Pi) for unlimited monitoring.',
          paymentRequired: true
        });
        return;
      }
      const report = await analyzeUrl(url, { liveProbe: false, resolveDns: false });
      const item = store.addWatchlistItem(uid, label, report);
      res.status(201).json({ item, report });
    } catch (err) {
      res.status(400).json({ error: err instanceof Error ? err.message : 'Failed to add watchlist item.' });
    }
  });

  app.post('/api/watchlist/:id/recheck', requireAuth, scanLimiter, async (req, res) => {
    let acquired = false;
    try {
      const uid = req.principal!.uid;
      const items = store.getWatchlist(uid);
      const target = items.find((i) => i.id === req.params.id);
      if (!target) {
        res.status(404).json({ error: 'Watchlist item not found.' });
        return;
      }
      if (!tryAcquireLiveProbes(1)) {
        res.status(503).json({ error: 'Live probe capacity busy. Retry in a few seconds.' });
        return;
      }
      acquired = true;
      const report = await analyzeUrl(target.url, { liveProbe: true, resolveDns: true });
      store.recordScan(report);
      const updated = store.updateWatchlistCheck(target.id, uid, report);
      res.json({ item: updated, report });
    } catch (err) {
      res.status(400).json({ error: err instanceof Error ? err.message : 'Recheck failed.' });
    } finally {
      if (acquired) releaseLiveProbes(1);
    }
  });

  app.delete('/api/watchlist/:id', requireAuth, writeLimiter, (req, res) => {
    const ok = store.removeWatchlistItem(req.params.id, req.principal!.uid);
    if (!ok) {
      res.status(404).json({ error: 'Watchlist item not found.' });
      return;
    }
    res.json({ deleted: true });
  });

  // Community Evidence Reports (auth-bound submitter — masked public handle, zero UID exposure!)
  app.get('/api/reports', (_req, res) => {
    res.json({
      reports: store.getReports().map(({ submittedByUid: _hidden, submittedBy, ...publicFields }) => ({
        ...publicFields,
        submittedBy: maskUsername(submittedBy)
      }))
    });
  });

  app.post('/api/reports', requireAuth, writeLimiter, async (req, res) => {
    try {
      const principal = req.principal!;
      const url = typeof req.body?.url === 'string' ? req.body.url.trim() : '';
      const evidenceNote = typeof req.body?.evidenceNote === 'string' ? req.body.evidenceNote.trim() : '';
      const allowedChannels = new Set(['Telegram', 'X / Twitter', 'Discord', 'WhatsApp', 'Email', 'Other']);
      const channel = (allowedChannels.has(req.body?.channel) ? req.body.channel : 'Other') as CommunityReport['channel'];

      if (!url || url.length > 2048 || evidenceNote.length < 12 || evidenceNote.length > 500) {
        res.status(400).json({
          error: 'Provide a valid URL and a concrete evidence note (12–500 chars).'
        });
        return;
      }

      const report = await analyzeUrl(url, { liveProbe: false, resolveDns: false });
      store.recordScan(report);
      const saved = store.addReport(
        principal.uid,
        principal.username,
        principal.mode === 'demo_simulated',
        channel,
        evidenceNote,
        report
      );
      const { submittedByUid: _hidden, ...publicEntry } = saved;
      res.status(201).json({ entry: publicEntry, scan: report });
    } catch (err) {
      res.status(400).json({ error: err instanceof Error ? err.message : 'Failed to submit report.' });
    }
  });

  // Public Proof Center API (PRIVACY-SAFE: aggregates only — zero usernames, paymentIds, or txids!)
  app.get('/api/proof', (_req, res) => {
    res.json({
      app: 'LinkSentry',
      version: APP_VERSION,
      pi: getPiConfig(),
      demoPaymentsAllowed: isDemoPaymentsAllowed(),
      persistenceHealthy: store.persistenceHealthy,
      storage: store.storageBackend,
      officialRegistry: OFFICIAL_PI_DOMAINS,
      securityControls: [
        'Deterministic rule engine (zero LLM hallucination in phishing verdict)',
        'Pinned-IP HTTP/HTTPS fetch closing DNS-rebinding TOCTOU on every redirect hop',
        'SSRF guard blocking localhost, RFC1918, CGNAT, link-local, IPv6 ULA/mapped, and cloud metadata IPs',
        'Static HTML-only inspection capped at exact 128 KB slice with ZERO JavaScript execution',
        'Signed HMAC-SHA256 Bearer sessions bound to verified Pi UID (zero client-controlled ownership)',
        'Strict Pi Sandbox & Pi Browser CSP (no X-Frame-Options, no style-src unsafe-inline)',
        'Zero passphrase collection & anonymized public Proof Center (no PII or raw txids exposed)'
      ],
      paymentStats: store.getCompletedPaymentStats(),
      recentScansCount: store.getRecentScans(50).length,
      recentReceipts: store.getRecentScans(10).map((s) => ({
        verdict: s.verdict,
        riskScore: s.riskScore,
        scannedAt: s.scannedAt,
        receiptSha256: s.receiptSha256
      }))
    });
  });

  // Static SPA + clean routes (/proof, /privacy)
  app.use(express.static(publicDir));
  app.get(['/proof', '/privacy'], (_req, res) => {
    res.sendFile(path.join(publicDir, 'index.html'));
  });

  return app;
}

if (process.argv[1] && path.resolve(process.argv[1]) === __filename) {
  const port = Number(process.env.PORT ?? 4173);
  const store = new LinkSentryStore();
  store.initPersistence().then(() => {
    const app = createApp({ store });
    app.listen(port, () => {
      console.log(
        `[LinkSentry v${APP_VERSION}] Listening on http://localhost:${port} (${getPiConfig().network}, storage=${store.storageBackend})`
      );
    });
  });
}
