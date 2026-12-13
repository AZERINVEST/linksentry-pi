import type { Request, Response, NextFunction } from 'express';

interface Bucket {
  timestamps: number[];
}

export function createRateLimiter(options: { windowMs: number; max: number; name: string }) {
  const buckets = new Map<string, Bucket>();

  return (req: Request, res: Response, next: NextFunction): void => {
    const now = Date.now();
    // Key strictly on verified principal UID or Express req.ip (respects trust proxy; ignores spoofed leftmost XFF)
    const key = req.principal?.uid || req.ip || 'unknown';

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
