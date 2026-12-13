import express from 'express';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { analyzeUrl } from './engine/urlAnalyzer.js';
import { OFFICIAL_PI_DOMAINS } from './registry/piOfficialRegistry.js';
import { LinkSentryStore, type CommunityReport } from './store/memoryStore.js';
import {
  approvePiPayment,
  completePiPayment,
  getPiConfig,
  verifyPiAccessToken
} from './pi/piPlatform.js';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const publicDir = path.resolve(__dirname, '../public');

export function createApp() {
  const app = express();
  const store = new LinkSentryStore();

  app.disable('x-powered-by');
  app.use(express.json({ limit: '64kb' }));

  // Pi Sandbox & Pi Browser compatible security headers (per developers.minepi.com/agents.md):
  // - Never send X-Frame-Options
  // - Restrict frame-ancestors to 'self', https://*.pinet.com, https://*.minepi.com
  // - Allow connect-src to 'self', https://socialchain.app, https://api.minepi.com
  app.use((_req, res, next) => {
    res.setHeader(
      'Content-Security-Policy',
      [
        "default-src 'self'",
        "script-src 'self' https://sdk.minepi.com",
        "style-src 'self' 'unsafe-inline'",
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
      version: '1.0.0',
      pi: getPiConfig(),
      timestamp: new Date().toISOString()
    });
  });

  // Single URL deterministic scan (ALWAYS FREE)
  app.post('/api/scan', async (req, res) => {
    try {
      const url = typeof req.body?.url === 'string' ? req.body.url : '';
      const liveProbe = req.body?.liveProbe !== false;
      if (!url.trim() || url.length > 2048) {
        res.status(400).json({ error: 'Provide a valid URL (1–2048 chars).' });
        return;
      }
      const report = await analyzeUrl(url, { liveProbe, resolveDns: liveProbe });
      store.recordScan(report);
      res.json(report);
    } catch (err) {
      res.status(400).json({
        error: err instanceof Error ? err.message : 'Unable to parse or inspect URL.'
      });
    }
  });

  // Bulk URL scan (Pi Payment unlocked — or 3 URLs preview in demo)
  app.post('/api/scan/bulk', async (req, res) => {
    try {
      const urls = Array.isArray(req.body?.urls) ? req.body.urls : [];
      const username = typeof req.body?.username === 'string' ? req.body.username : '';
      const liveProbe = req.body?.liveProbe === true;

      const cleaned = urls
        .filter((u: unknown): u is string => typeof u === 'string' && u.trim().length > 0)
        .slice(0, 15);

      if (cleaned.length === 0) {
        res.status(400).json({ error: 'Provide at least 1 URL for bulk inspection.' });
        return;
      }

      const isPro = username ? store.isProUser(username) : false;
      if (cleaned.length > 3 && !isPro) {
        res.status(402).json({
          error: 'Bulk scanning more than 3 URLs requires LinkSentry Pro Pass (1.0 Pi).',
          paymentRequired: true,
          sku: 'bulk_pro_pass',
          amountPi: 1.0
        });
        return;
      }

      const results = await Promise.all(
        cleaned.map((u: string) => analyzeUrl(u, { liveProbe, resolveDns: liveProbe }))
      );
      results.forEach((r) => store.recordScan(r));
      res.json({ count: results.length, isPro, results });
    } catch (err) {
      res.status(400).json({
        error: err instanceof Error ? err.message : 'Bulk scan failed.'
      });
    }
  });

  // Pi Authentication (Live Pi SDK token verification + transparent Demo Mode outside Pi Browser)
  app.post('/api/pi/auth', async (req, res) => {
    const mode = req.body?.mode;
    if (mode === 'demo') {
      const username = 'pioneer_demo';
      res.json({
        uid: 'demo-uid-linksentry',
        username,
        mode: 'demo_simulated',
        isPro: store.isProUser(username),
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
      res.json({
        ...profile,
        isPro: store.isProUser(profile.username)
      });
    } catch (err) {
      res.status(401).json({
        error: err instanceof Error ? err.message : 'Pi token verification failed.'
      });
    }
  });

  // Pi Payments — Server-side Approve
  app.post('/api/pi/payments/approve', async (req, res) => {
    const paymentId = typeof req.body?.paymentId === 'string' ? req.body.paymentId : '';
    const username = typeof req.body?.username === 'string' ? req.body.username : 'pioneer_user';
    const demo = req.body?.demo === true;

    if (!paymentId) {
      res.status(400).json({ error: 'Missing paymentId.' });
      return;
    }

    if (demo) {
      store.recordPayment({
        paymentId,
        username,
        sku: 'bulk_pro_pass',
        amountPi: 1.0,
        status: 'approved',
        mode: 'demo_simulated',
        updatedAt: new Date().toISOString()
      });
      res.json({ approved: true, paymentId, mode: 'demo_simulated' });
      return;
    }

    try {
      const result = await approvePiPayment(paymentId);
      store.recordPayment({
        paymentId,
        username,
        sku: 'bulk_pro_pass',
        amountPi: 1.0,
        status: 'approved',
        mode: 'pi_live',
        updatedAt: new Date().toISOString()
      });
      res.json({ approved: true, paymentId, mode: 'pi_live', result });
    } catch (err) {
      res.status(502).json({
        error: err instanceof Error ? err.message : 'Pi payment approval failed.'
      });
    }
  });

  // Pi Payments — Server-side Complete
  app.post('/api/pi/payments/complete', async (req, res) => {
    const paymentId = typeof req.body?.paymentId === 'string' ? req.body.paymentId : '';
    const txid = typeof req.body?.txid === 'string' ? req.body.txid : '';
    const username = typeof req.body?.username === 'string' ? req.body.username : 'pioneer_user';
    const demo = req.body?.demo === true;

    if (!paymentId || !txid) {
      res.status(400).json({ error: 'Missing paymentId or txid.' });
      return;
    }

    if (demo) {
      store.recordPayment({
        paymentId,
        username,
        sku: 'bulk_pro_pass',
        amountPi: 1.0,
        status: 'completed',
        txid,
        mode: 'demo_simulated',
        updatedAt: new Date().toISOString()
      });
      res.json({ completed: true, isPro: true, paymentId, txid, mode: 'demo_simulated' });
      return;
    }

    try {
      const result = await completePiPayment(paymentId, txid);
      store.recordPayment({
        paymentId,
        username,
        sku: 'bulk_pro_pass',
        amountPi: 1.0,
        status: 'completed',
        txid,
        mode: 'pi_live',
        updatedAt: new Date().toISOString()
      });
      res.json({ completed: true, isPro: true, paymentId, txid, mode: 'pi_live', result });
    } catch (err) {
      res.status(502).json({
        error: err instanceof Error ? err.message : 'Pi payment completion failed.'
      });
    }
  });

  // Personal Watchlist
  app.get('/api/watchlist', (req, res) => {
    const owner = typeof req.query.owner === 'string' ? req.query.owner : '';
    if (!owner) {
      res.json({ items: [] });
      return;
    }
    res.json({ items: store.getWatchlist(owner) });
  });

  app.post('/api/watchlist', async (req, res) => {
    try {
      const owner = typeof req.body?.owner === 'string' ? req.body.owner.trim() : '';
      const url = typeof req.body?.url === 'string' ? req.body.url.trim() : '';
      const label = typeof req.body?.label === 'string' ? req.body.label : '';
      if (!owner || !url) {
        res.status(400).json({ error: 'Sign in with Pi (or Demo) and provide a URL.' });
        return;
      }
      const existing = store.getWatchlist(owner);
      const isPro = store.isProUser(owner);
      if (existing.length >= 3 && !isPro) {
        res.status(402).json({
          error: 'Free Watchlist supports up to 3 domains. Unlock Pro Pass (1.0 Pi) for unlimited monitoring.',
          paymentRequired: true
        });
        return;
      }
      const report = await analyzeUrl(url, { liveProbe: false, resolveDns: false });
      const item = store.addWatchlistItem(owner, label, report);
      res.status(201).json({ item, report });
    } catch (err) {
      res.status(400).json({ error: err instanceof Error ? err.message : 'Failed to add watchlist item.' });
    }
  });

  app.post('/api/watchlist/:id/recheck', async (req, res) => {
    try {
      const owner = typeof req.body?.owner === 'string' ? req.body.owner.trim() : '';
      const items = store.getWatchlist(owner);
      const target = items.find((i) => i.id === req.params.id);
      if (!target) {
        res.status(404).json({ error: 'Watchlist item not found.' });
        return;
      }
      const report = await analyzeUrl(target.url, { liveProbe: true, resolveDns: true });
      store.recordScan(report);
      const updated = store.updateWatchlistCheck(target.id, owner, report);
      res.json({ item: updated, report });
    } catch (err) {
      res.status(400).json({ error: err instanceof Error ? err.message : 'Recheck failed.' });
    }
  });

  app.delete('/api/watchlist/:id', (req, res) => {
    const owner = typeof req.query.owner === 'string' ? req.query.owner : '';
    const ok = store.removeWatchlistItem(req.params.id, owner);
    res.json({ deleted: ok });
  });

  // Community Evidence Reports
  app.get('/api/reports', (_req, res) => {
    res.json({ reports: store.getReports() });
  });

  app.post('/api/reports', async (req, res) => {
    try {
      const submittedBy = typeof req.body?.username === 'string' ? req.body.username.trim() : '';
      const demoSession = req.body?.demoSession !== false;
      const url = typeof req.body?.url === 'string' ? req.body.url.trim() : '';
      const evidenceNote = typeof req.body?.evidenceNote === 'string' ? req.body.evidenceNote.trim() : '';
      const channel = (req.body?.channel ?? 'Telegram') as CommunityReport['channel'];

      if (!submittedBy) {
        res.status(401).json({ error: 'Authenticate with Pi (or Demo) before submitting evidence.' });
        return;
      }
      if (!url || evidenceNote.length < 12) {
        res.status(400).json({
          error: 'Provide both a suspicious URL and a concrete evidence note (min 12 chars).'
        });
        return;
      }

      const report = await analyzeUrl(url, { liveProbe: false, resolveDns: false });
      store.recordScan(report);
      const saved = store.addReport(submittedBy, demoSession, channel, evidenceNote, report);
      res.status(201).json({ entry: saved, scan: report });
    } catch (err) {
      res.status(400).json({ error: err instanceof Error ? err.message : 'Failed to submit report.' });
    }
  });

  // Public Proof Center API
  app.get('/api/proof', (_req, res) => {
    res.json({
      app: 'LinkSentry',
      pi: getPiConfig(),
      officialRegistry: OFFICIAL_PI_DOMAINS,
      securityControls: [
        'Deterministic rule engine (zero LLM hallucination in phishing verdict)',
        'SSRF & DNS-rebinding guard blocking localhost, RFC1918, CGNAT, link-local, and cloud metadata IPs on every hop',
        'Static HTML-only inspection capped at 128 KB with ZERO JavaScript execution on inspected targets',
        'Punycode (xn--), homoglyph/confusable normalization, Levenshtein typosquatting, and userinfo (@) spoofing detection',
        'Pi Sandbox & Pi Browser CSP frame-ancestors headers with zero X-Frame-Options blocking',
        'Zero passphrase collection: LinkSentry never asks for your 24-word Pi Wallet Passphrase'
      ],
      recentScans: store.getRecentScans(10),
      recentPayments: store.getPayments(10)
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
  const app = createApp();
  app.listen(port, () => {
    console.log(`[LinkSentry] Listening on http://localhost:${port} (${getPiConfig().network})`);
  });
}
