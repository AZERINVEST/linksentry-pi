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
  // On Render (behind Cloudflare + Render edge), Cloudflare overwrites cf-connecting-ip / true-client-ip
  // with the real TCP client IP so external callers cannot spoof it via X-Forwarded-For, and it avoids
  // rotating Cloudflare edge proxy IPs that occur under single-hop trust proxy.
  if (process.env.RENDER === 'true') {
    const cfIp = extractSingleHeader(req.headers['cf-connecting-ip']);
    const trueClientIp = extractSingleHeader(req.headers['true-client-ip']);
    if (cfIp) return `cf:${cfIp}`;
    if (trueClientIp) return `tci:${trueClientIp}`;
  }
  return `ip:${req.ip || req.socket?.remoteAddress || 'unknown'}`;
}

export function createRateLimiter(options: { windowMs: number; max: number; name: string }) {
  const buckets = new Map<string, Bucket>();

  return (req: Request, res: Response, next: NextFunction): void => {
    const now = Date.now();
    const key = resolveClientKey(req);

    let bucket = buckets.get(key);
    if (!bucket) {
      bucket = { timestamps: [] };
      buckets.set(key, bucket);
    }

    const cutoff = now - options.windowMs;
    bucket.timestamps = bucket.timestamps.filter((t) => t > cutoff);

    if (bucket.timestamps.length >= options.max) {
      res.setHeader('Retry-After', String(Math.ceil(options.windowMs / 1000)));
      res.status(429).json({
        error: `Rate limit exceeded for ${options.name}. Please wait before retrying.`
      });
      return;
    }

    bucket.timestamps.push(now);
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
