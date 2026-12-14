import type { Request, Response, NextFunction } from 'express';

interface Bucket {
  timestamps: number[];
}

function extractSingleHeader(val: string | string[] | undefined): string {
  if (typeof val === 'string') return val.split(',')[0].trim();
  if (Array.isArray(val) && val.length > 0) return String(val[0]).split(',')[0].trim();
  return '';
}

function resolveClientKey(req: Request): string {
  if (req.principal?.uid) return `uid:${req.principal.uid}`;
  // On Render (behind Cloudflare -> Render Edge -> Render LB), prefer edge-overwritten client IP headers
  // when present, then fall back to Express req.ip (configured with trust proxy: 3 on Render).
  if (process.env.RENDER === 'true') {
    const cfIp = extractSingleHeader(req.headers['cf-connecting-ip']);
    const trueClientIp = extractSingleHeader(req.headers['true-client-ip']);
    const fastlyIp = extractSingleHeader(req.headers['fastly-client-ip']);
    if (cfIp) return `cf:${cfIp}`;
    if (trueClientIp) return `tci:${trueClientIp}`;
    if (fastlyIp) return `fc:${fastlyIp}`;
  }
  return `ip:${req.ip || req.socket?.remoteAddress || 'unknown'}`;
}

export function createRateLimiter(options: { windowMs: number; max: number; name: string }) {
  const buckets = new Map<string, Bucket>();
  let loggedProxyShape = false;

  return (req: Request, res: Response, next: NextFunction): void => {
    const now = Date.now();
    if (!loggedProxyShape && process.env.RENDER === 'true') {
      loggedProxyShape = true;
      const xff = typeof req.headers['x-forwarded-for'] === 'string' ? req.headers['x-forwarded-for'] : '';
      const xffCount = xff ? xff.split(',').length : 0;
      const hasCf = Boolean(req.headers['cf-connecting-ip']);
      const hasTci = Boolean(req.headers['true-client-ip']);
      console.log(`[LinkSentry RateLimit] proxy shape: xffHops=${xffCount}, hasCf=${hasCf}, hasTci=${hasTci}, ipsLen=${req.ips?.length ?? 0}`);
    }
    const key = resolveClientKey(req);

    let bucket = buckets.get(key);
    if (!bucket) {
      bucket = { timestamps: [] };
      buckets.set(key, bucket);
    }

    const cutoff = now - options.windowMs;
    bucket.timestamps = bucket.timestamps.filter((t) => t > cutoff);

    res.setHeader('X-RateLimit-Limit', String(options.max));
    if (bucket.timestamps.length >= options.max) {
      res.setHeader('X-RateLimit-Remaining', '0');
      res.setHeader('Retry-After', String(Math.ceil(options.windowMs / 1000)));
      res.status(429).json({
        error: `Rate limit exceeded for ${options.name}. Please wait before retrying.`
      });
      return;
    }

    bucket.timestamps.push(now);
    res.setHeader('X-RateLimit-Remaining', String(Math.max(0, options.max - bucket.timestamps.length)));
    // Periodic cleanup to avoid unbounded map growth
    if (buckets.size > 2000) {
      for (const [k, b] of buckets.entries()) {
        if (b.timestamps.length === 0 || b.timestamps[b.timestamps.length - 1] <= cutoff) {
          buckets.delete(k);
        }
      }
    }
    next();
  };
}
