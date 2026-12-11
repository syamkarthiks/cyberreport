import dns from 'node:dns/promises';
import net from 'node:net';
import tls from 'node:tls';

const DEFAULT_TIMEOUT_MS = 6500;

/**
 * Checks whether an IPv4/IPv6 address is private, loopback, or link-local (SSRF guard).
 */
export function isPrivateIp(ip) {
  if (!ip || typeof ip !== 'string') return true;
  const normalized = ip.trim().toLowerCase();

  if (normalized === '::1' || normalized === '::' || normalized.startsWith('fe80:') || normalized.startsWith('fc') || normalized.startsWith('fd')) {
    return true;
  }

  // Handle IPv4-mapped IPv6 like ::ffff:127.0.0.1
  const v4 = normalized.startsWith('::ffff:') ? normalized.slice(7) : normalized;
  if (!net.isIPv4(v4)) return false;

  const parts = v4.split('.').map(Number);
  const [a, b] = parts;
  if (a === 10) return true;
  if (a === 127) return true;
  if (a === 0) return true;
  if (a === 169 && b === 254) return true;
  if (a === 172 && b >= 16 && b <= 31) return true;
  if (a === 192 && b === 168) return true;
  if (a === 100 && b >= 64 && b <= 127) return true;
  return false;
}

/**
 * Resolves a hostname and verifies it does not point to a private/local IP.
 */
export async function assertPublicHost(hostname) {
  if (!hostname) throw new Error('Empty hostname');
  const lower = hostname.toLowerCase();
  if (lower === 'localhost' || lower.endsWith('.local') || lower.endsWith('.internal')) {
    throw new Error('Local or internal hostnames cannot be scanned');
  }
  if (net.isIP(lower)) {
    if (isPrivateIp(lower)) throw new Error('Private or loopback IP addresses cannot be scanned');
    return [lower];
  }
  const records = await dns.lookup(lower, { all: true });
  if (!records.length) throw new Error('Domain did not resolve to any IP address');
  for (const rec of records) {
    if (isPrivateIp(rec.address)) {
      throw new Error('Domain resolves to a private or reserved IP address');
    }
  }
  return records.map((r) => r.address);
}

/**
 * Fetch wrapper with timeout and safe JSON/text parsing.
 */
export async function fetchWithTimeout(url, options = {}, timeoutMs = DEFAULT_TIMEOUT_MS) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const res = await fetch(url, {
      ...options,
      signal: controller.signal,
      headers: {
        'User-Agent': 'CyberReport-Security-Scanner/1.0',
        ...(options.headers || {}),
      },
    });
    return res;
  } finally {
    clearTimeout(timer);
  }
}

export async function fetchJsonSafe(url, options = {}, timeoutMs = DEFAULT_TIMEOUT_MS) {
  try {
    const res = await fetchWithTimeout(url, options, timeoutMs);
    if (!res.ok) {
      return { ok: false, status: res.status, data: null, error: `HTTP ${res.status}` };
    }
    const data = await res.json();
    return { ok: true, status: res.status, data, error: null };
  } catch (err) {
    return {
      ok: false,
      status: 0,
      data: null,
      error: err?.name === 'AbortError' ? 'Request timed out' : (err?.message || 'Network error'),
    };
  }
}

/**
 * Inspects TLS certificate for an HTTPS host.
 */
export function inspectTlsCertificate(hostname, port = 443, timeoutMs = 4500) {
  return new Promise((resolve) => {
    let settled = false;
    const done = (result) => {
      if (!settled) {
        settled = true;
        resolve(result);
      }
    };

    const socket = tls.connect(
      {
        host: hostname,
        port,
        servername: hostname,
        rejectUnauthorized: false,
        timeout: timeoutMs,
      },
      () => {
        try {
          const cert = socket.getPeerCertificate(false);
          const authorized = socket.authorized;
          const authError = socket.authorizationError || null;
          socket.end();

          if (!cert || !Object.keys(cert).length) {
            return done({ available: false, error: 'No certificate presented' });
          }

          const validFrom = cert.valid_from ? new Date(cert.valid_from) : null;
          const validTo = cert.valid_to ? new Date(cert.valid_to) : null;
          const now = new Date();
          const daysRemaining = validTo ? Math.floor((validTo - now) / (1000 * 60 * 60 * 24)) : null;

          done({
            available: true,
            authorized,
            authorizationError: authError ? String(authError) : null,
            subject: cert.subject?.CN || null,
            issuer: cert.issuer?.O || cert.issuer?.CN || null,
            validFrom: validFrom ? validFrom.toISOString() : null,
            validTo: validTo ? validTo.toISOString() : null,
            daysRemaining,
            expired: validTo ? validTo < now : false,
          });
        } catch (err) {
          socket.destroy();
          done({ available: false, error: err?.message || 'TLS inspection failed' });
        }
      }
    );

    socket.on('timeout', () => {
      socket.destroy();
      done({ available: false, error: 'TLS handshake timed out' });
    });

    socket.on('error', (err) => {
      done({ available: false, error: err?.message || 'TLS connection failed' });
    });
  });
}

const PAGE_SIGNAL_RULES = [
  { id: 'camera', regex: /getUserMedia|mediaDevices/i, label: 'Requests camera/microphone access (getUserMedia)', weight: 32 },
  { id: 'battery', regex: /getBattery|navigator\.battery/i, label: 'Reads device battery/charge status (getBattery)', weight: 18 },
  { id: 'geolocation', regex: /navigator\.geolocation|getCurrentPosition/i, label: 'Requests precise GPS/location (geolocation)', weight: 18 },
  { id: 'telegram', regex: /api\.telegram\.org|sendMessage|sendPhoto/i, label: 'References Telegram Bot API exfiltration', weight: 40 },
  { id: 'ip_harvest', regex: /api\.ipify\.org|ipinfo\.io|ip-api\.com|RTCPeerConnection/i, label: 'Collects visitor IP address via external lookup/WebRTC', weight: 20 },
  { id: 'password_form', regex: /<input[^>]+type=["']?password["']?/i, label: 'Contains a password input form', weight: 10 },
];

export function inspectHtmlSignals(html) {
  if (!html || typeof html !== 'string') return [];
  const sample = html.slice(0, 120000);
  const hits = [];
  for (const rule of PAGE_SIGNAL_RULES) {
    if (rule.regex.test(sample)) {
      hits.push({ id: rule.id, label: rule.label, weight: rule.weight });
    }
  }
  return hits;
}

/**
 * Follows up to 5 HTTP redirects manually to trace URL shorteners or open redirects.
 */
export async function traceHttpRedirects(startUrl, maxRedirects = 5) {
  const chain = [];
  let currentUrl = startUrl;
  let pageTitle = null;
  let pageSignals = [];
  let securityHeaders = {};

  for (let i = 0; i <= maxRedirects; i++) {
    let parsed;
    try {
      parsed = new URL(currentUrl);
    } catch {
      break;
    }

    try {
      await assertPublicHost(parsed.hostname);
    } catch (err) {
      chain.push({ url: currentUrl, status: null, error: err.message });
      break;
    }

    try {
      const res = await fetchWithTimeout(
        currentUrl,
        { method: 'GET', redirect: 'manual' },
        5000
      );
      chain.push({ url: currentUrl, status: res.status });

      if (res.status >= 300 && res.status < 400) {
        const loc = res.headers.get('location');
        if (!loc) break;
        currentUrl = new URL(loc, currentUrl).toString();
        continue;
      }

      const contentType = res.headers.get('content-type') || '';
      securityHeaders = {
        hsts: Boolean(res.headers.get('strict-transport-security')),
        csp: Boolean(res.headers.get('content-security-policy')),
        xFrameOptions: Boolean(res.headers.get('x-frame-options')),
      };
      if (contentType.includes('text/html') || contentType.includes('application/xhtml')) {
        const text = await res.text();
        const match = text.match(/<title[^>]*>([^<]{1,140})<\/title>/i);
        if (match) {
          pageTitle = match[1].replace(/\s+/g, ' ').trim();
        }
        pageSignals = inspectHtmlSignals(text);
      }
      break;
    } catch (err) {
      chain.push({
        url: currentUrl,
        status: null,
        error: err?.name === 'AbortError' ? 'Timed out' : (err?.message || 'Request failed'),
      });
      break;
    }
  }

  return {
    chain,
    finalUrl: chain.length ? chain[chain.length - 1].url : startUrl,
    redirectCount: Math.max(0, chain.length - 1),
    pageTitle,
    pageSignals,
    securityHeaders,
  };
}
