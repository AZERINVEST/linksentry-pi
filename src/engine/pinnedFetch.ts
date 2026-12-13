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
 * Prevents DNS-rebinding TOCTOU because no second DNS lookup is performed.
 * Enforces strict byte cap (exact slice) and socket timeout.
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
          'User-Agent': 'LinkSentry-PiGuard/1.1 (+https://developers.minepi.com)',
          Accept: 'text/html,application/xhtml+xml;q=0.9,*/*;q=0.5',
          Connection: 'close'
        },
        // Custom lookup returns ONLY the already-validated IP (closes DNS TOCTOU)
        lookup: (_hostname, _opts, cb) => {
          cb(null, pinnedIp, family);
        }
      },
      (res) => {
        const status = res.statusCode ?? 0;
        const location = typeof res.headers.location === 'string' ? res.headers.location : undefined;
        const contentType =
          typeof res.headers['content-type'] === 'string' ? res.headers['content-type'] : '';

        if (status >= 300 && status < 400 && location) {
          res.resume();
          resolve({ status, location, contentType, bodyText: '' });
          return;
        }

        const chunks: Buffer[] = [];
        let bytesRead = 0;
        let settled = false;

        const finish = () => {
          if (settled) return;
          settled = true;
          resolve({
            status,
            location,
            contentType,
            bodyText: Buffer.concat(chunks).toString('utf8')
          });
        };

        res.on('data', (chunk: Buffer) => {
          if (settled) return;
          const remaining = options.maxBytes - bytesRead;
          if (remaining <= 0) {
            res.destroy();
            finish();
            return;
          }
          if (chunk.byteLength > remaining) {
            chunks.push(chunk.subarray(0, remaining));
            bytesRead += remaining;
            res.destroy();
            finish();
          } else {
            chunks.push(chunk);
            bytesRead += chunk.byteLength;
          }
        });

        res.on('end', finish);
        res.on('close', finish);
        res.on('error', (err) => {
          if (!settled) {
            settled = true;
            reject(err);
          }
        });
      }
    );

    req.on('timeout', () => {
      req.destroy(new Error('timeout'));
    });
    req.on('error', reject);
    req.end();
  });
}
