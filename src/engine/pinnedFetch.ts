import http from 'node:http';
import https from 'node:https';
import net from 'node:net';

export interface PinnedResponse {
  status: number;
  location?: string;
  contentType: string;
  bodyText: string;
}

/**
 * Performs an HTTP/HTTPS GET pinned to a single pre-validated IP address.
 * - Supports Node >=20 lookup({ all: true }) AND autoSelectFamily: false (fixes ERR_INVALID_IP_ADDRESS).
 * - Enforces BOTH socket idle timeout AND hard wall-clock deadline (prevents Slowloris drip-feed).
 * - Destroys 3xx streams immediately without draining unbounded redirect bodies.
 * - Slices response body strictly at maxBytes.
 */
export function pinnedHttpGet(
  targetUrl: URL,
  pinnedIp: string,
  options: { timeoutMs: number; maxBytes: number }
): Promise<PinnedResponse> {
  return new Promise((resolve, reject) => {
    const isHttps = targetUrl.protocol === 'https:';
    const family = net.isIP(pinnedIp) === 6 ? 6 : 4;
    const mod = isHttps ? https : http;
    let settled = false;

    const finishOk = (val: PinnedResponse) => {
      if (settled) return;
      settled = true;
      clearTimeout(hardDeadline);
      resolve(val);
    };

    const finishErr = (err: Error) => {
      if (settled) return;
      settled = true;
      clearTimeout(hardDeadline);
      reject(err);
    };

    const req = mod.request(
      {
        protocol: targetUrl.protocol,
        hostname: targetUrl.hostname,
        port: targetUrl.port || (isHttps ? 443 : 80),
        path: `${targetUrl.pathname}${targetUrl.search}`,
        method: 'GET',
        timeout: options.timeoutMs,
        servername: isHttps && !net.isIP(targetUrl.hostname) ? targetUrl.hostname : undefined,
        headers: {
          Host: targetUrl.host,
          'User-Agent': 'LinkSentry-PiGuard/1.2 (+https://developers.minepi.com)',
          Accept: 'text/html,application/xhtml+xml;q=0.9,*/*;q=0.5',
          Connection: 'close'
        },
        lookup: (_hostname, lookupOpts, cb) => {
          if (lookupOpts && typeof lookupOpts === 'object' && lookupOpts.all) {
            cb(null, [{ address: pinnedIp, family }]);
          } else {
            cb(null, pinnedIp, family);
          }
        }
      },
      (res) => {
        const status = res.statusCode ?? 0;
        const location = typeof res.headers.location === 'string' ? res.headers.location : undefined;
        const contentType =
          typeof res.headers['content-type'] === 'string' ? res.headers['content-type'] : '';

        if (status >= 300 && status < 400 && location) {
          res.destroy();
          finishOk({ status, location, contentType, bodyText: '' });
          return;
        }

        const chunks: Buffer[] = [];
        let bytesRead = 0;

        res.on('data', (chunk: Buffer) => {
          if (settled) return;
          const remaining = options.maxBytes - bytesRead;
          if (remaining <= 0) {
            res.destroy();
            finishOk({
              status,
              location,
              contentType,
              bodyText: Buffer.concat(chunks).toString('utf8')
            });
            return;
          }
          if (chunk.byteLength > remaining) {
            chunks.push(chunk.subarray(0, remaining));
            bytesRead += remaining;
            res.destroy();
            finishOk({
              status,
              location,
              contentType,
              bodyText: Buffer.concat(chunks).toString('utf8')
            });
          } else {
            chunks.push(chunk);
            bytesRead += chunk.byteLength;
          }
        });

        res.on('end', () =>
          finishOk({
            status,
            location,
            contentType,
            bodyText: Buffer.concat(chunks).toString('utf8')
          })
        );
        res.on('close', () =>
          finishOk({
            status,
            location,
            contentType,
            bodyText: Buffer.concat(chunks).toString('utf8')
          })
        );
        res.on('error', (err) => finishErr(err));
      }
    );

    // Hard wall-clock deadline (defeats Slowloris drip-feed)
    const hardDeadline = setTimeout(() => {
      req.destroy(new Error('timeout_deadline'));
      finishErr(new Error('timeout_deadline'));
    }, options.timeoutMs);

    req.on('timeout', () => {
      req.destroy(new Error('timeout'));
    });
    req.on('error', (err) => finishErr(err));
    req.end();
  });
}
