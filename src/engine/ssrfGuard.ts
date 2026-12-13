import dns from 'node:dns/promises';
import net from 'node:net';

export interface SsrfCheckResult {
  allowed: boolean;
  reason?: string;
  resolvedIps: string[];
}

const BLOCKED_HOSTNAMES = new Set([
  'localhost',
  'localhost.localdomain',
  'ip6-localhost',
  'ip6-loopback',
  'metadata.google.internal',
  'metadata.goog',
  'instance-data'
]);

const BLOCKED_SUFFIXES = ['.localhost', '.local', '.internal', '.home.arpa', '.lan'];

export function isPrivateOrReservedIpv4(ip: string): boolean {
  const parts = ip.split('.').map(Number);
  if (parts.length !== 4 || parts.some((n) => Number.isNaN(n) || n < 0 || n > 255)) {
    return true;
  }
  const [a, b] = parts;
  if (a === 0) return true; // 0.0.0.0/8
  if (a === 10) return true; // 10.0.0.0/8
  if (a === 100 && b >= 64 && b <= 127) return true; // 100.64.0.0/10 CGNAT
  if (a === 127) return true; // 127.0.0.0/8 loopback
  if (a === 169 && b === 254) return true; // 169.254.0.0/16 link-local & cloud metadata
  if (a === 172 && b >= 16 && b <= 31) return true; // 172.16.0.0/12
  if (a === 192 && b === 168) return true; // 192.168.0.0/16
  if (a === 192 && b === 0 && (parts[2] === 0 || parts[2] === 2)) return true; // IETF / TEST-NET-1
  if (a === 198 && (b === 18 || b === 19)) return true; // Benchmarking
  if (a >= 224) return true; // Multicast & reserved
  return false;
}

export function isPrivateOrReservedIpv6(ip: string): boolean {
  const normalized = ip.toLowerCase().split('%')[0];
  if (normalized === '::' || normalized === '::1') return true;
  if (normalized.startsWith('fc') || normalized.startsWith('fd')) return true; // ULA fc00::/7
  if (/^fe[89ab]/.test(normalized)) return true; // Link-local fe80::/10
  if (normalized.startsWith('ff')) return true; // Multicast
  if (normalized.startsWith('64:ff9b:')) return true; // NAT64 well-known & local prefix (64:ff9b::/96, 64:ff9b:1::/48)
  if (normalized.startsWith('2002:')) return true; // 6to4 embedded IPv4 (2002::/16)
  if (normalized.startsWith('2001:0:') || normalized.startsWith('2001:0000:')) return true; // Teredo
  if (normalized.startsWith('2001:db8:')) return true; // Documentation
  if (normalized.startsWith('100::')) return true; // Discard-Only RFC 6666
  // IPv4-mapped IPv6 (e.g. ::ffff:127.0.0.1 or ::ffff:7f00:1)
  if (normalized.startsWith('::ffff:')) {
    const rest = normalized.slice(7);
    if (net.isIPv4(rest)) return isPrivateOrReservedIpv4(rest);
    const hexMatch = rest.match(/^([0-9a-f]{1,4}):([0-9a-f]{1,4})$/);
    if (hexMatch) {
      const hi = parseInt(hexMatch[1], 16);
      const lo = parseInt(hexMatch[2], 16);
      const mapped = `${(hi >> 8) & 255}.${hi & 255}.${(lo >> 8) & 255}.${lo & 255}`;
      return isPrivateOrReservedIpv4(mapped);
    }
    return true;
  }
  return false;
}

export function isPrivateOrReservedIp(ip: string): boolean {
  const ipVersion = net.isIP(ip);
  if (ipVersion === 4) return isPrivateOrReservedIpv4(ip);
  if (ipVersion === 6) return isPrivateOrReservedIpv6(ip);
  return true;
}

export function checkHostnameStaticSsrf(rawHost: string): { allowed: boolean; reason?: string } {
  const host = rawHost.toLowerCase().replace(/^\[|\]$/g, '').replace(/\.$/, '');
  if (!host) return { allowed: false, reason: 'Empty hostname is not allowed.' };
  if (BLOCKED_HOSTNAMES.has(host)) {
    return { allowed: false, reason: `Blocked internal/metadata hostname: ${host}` };
  }
  for (const suffix of BLOCKED_SUFFIXES) {
    if (host.endsWith(suffix)) {
      return { allowed: false, reason: `Blocked private network suffix (${suffix}).` };
    }
  }
  if (net.isIP(host)) {
    if (isPrivateOrReservedIp(host)) {
      return { allowed: false, reason: `Blocked private/reserved IP address: ${host}` };
    }
  }
  return { allowed: true };
}

/**
 * Performs static hostname checks + live DNS resolution check to prevent SSRF & DNS rebinding.
 */
export async function checkUrlSsrfSafe(
  parsedUrl: URL,
  resolveDns = true
): Promise<SsrfCheckResult> {
  if (parsedUrl.protocol !== 'http:' && parsedUrl.protocol !== 'https:') {
    return {
      allowed: false,
      reason: `Unsupported protocol "${parsedUrl.protocol}". Only http: and https: are permitted.`,
      resolvedIps: []
    };
  }

  const staticCheck = checkHostnameStaticSsrf(parsedUrl.hostname);
  if (!staticCheck.allowed) {
    return { allowed: false, reason: staticCheck.reason, resolvedIps: [] };
  }

  const host = parsedUrl.hostname.replace(/^\[|\]$/g, '');
  if (net.isIP(host)) {
    return { allowed: true, resolvedIps: [host] };
  }

  if (!resolveDns) {
    return { allowed: true, resolvedIps: [] };
  }

  try {
    const records = await dns.lookup(host, { all: true });
    const ips = records.map((r) => r.address);
    for (const ip of ips) {
      if (isPrivateOrReservedIp(ip)) {
        return {
          allowed: false,
          reason: `DNS resolved "${host}" to private/reserved IP ${ip} (SSRF / DNS-rebinding blocked).`,
          resolvedIps: ips
        };
      }
    }
    return { allowed: true, resolvedIps: ips };
  } catch {
    // Non-existent / NXDOMAIN host is safe from SSRF (no internal IP), analyzer will record DNS NXDOMAIN.
    return { allowed: true, resolvedIps: [] };
  }
}
