import http from 'node:http';
import crypto from 'node:crypto';
import fs from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { analyzeUrl } from './lib/urlAnalyzer.js';
import { analyzeEmail } from './lib/emailAnalyzer.js';

const WHATSAPP_QUEUE_MAX = 100;
const WHATSAPP_JOB_TTL_MS = 15 * 60 * 1000;
const whatsappQueue = [];

function constantTimeEquals(a, b) {
  const bufA = Buffer.from(String(a || ''), 'utf8');
  const bufB = Buffer.from(String(b || ''), 'utf8');
  if (bufA.length !== bufB.length || bufA.length === 0) return false;
  return crypto.timingSafeEqual(bufA, bufB);
}

function pruneExpiredJobs() {
  const now = Date.now();
  while (whatsappQueue.length > 0 && whatsappQueue[0].expiresAt <= now) {
    whatsappQueue.shift();
  }
}

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const PUBLIC_DIR = path.join(__dirname, 'public');

const MIME_TYPES = {
  '.html': 'text/html; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.png': 'image/png',
  '.ico': 'image/x-icon',
};

function sendJson(res, statusCode, payload) {
  const body = JSON.stringify(payload);
  res.writeHead(statusCode, {
    'Content-Type': 'application/json; charset=utf-8',
    'Content-Length': Buffer.byteLength(body),
  });
  res.end(body);
}

function readJsonBody(req, maxBytes = 64 * 1024) {
  return new Promise((resolve, reject) => {
    let total = 0;
    const chunks = [];
    req.on('data', (chunk) => {
      total += chunk.length;
      if (total > maxBytes) {
        reject(new Error('Request body too large'));
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => {
      try {
        const raw = Buffer.concat(chunks).toString('utf8');
        resolve(raw ? JSON.parse(raw) : {});
      } catch {
        reject(new Error('Invalid JSON request body'));
      }
    });
    req.on('error', (err) => reject(err));
  });
}

async function serveStatic(req, res, pathname) {
  const relPath = pathname === '/' ? 'index.html' : pathname.replace(/^\/+/, '');
  const resolved = path.resolve(PUBLIC_DIR, relPath);
  if (!resolved.startsWith(PUBLIC_DIR)) {
    sendJson(res, 403, { error: 'Forbidden' });
    return;
  }

  try {
    const data = await fs.readFile(resolved);
    const ext = path.extname(resolved).toLowerCase();
    res.writeHead(200, {
      'Content-Type': MIME_TYPES[ext] || 'application/octet-stream',
      'Content-Length': data.length,
    });
    res.end(data);
  } catch {
    sendJson(res, 404, { error: 'Not found' });
  }
}

export function createServer() {
  return http.createServer(async (req, res) => {
    const reqUrl = new URL(req.url || '/', `http://${req.headers.host || 'localhost'}`);
    const pathname = reqUrl.pathname;

    if (req.method === 'GET' && pathname === '/api/health') {
      sendJson(res, 200, { status: 'ok', service: 'CyberReport', timestamp: new Date().toISOString() });
      return;
    }

    if (req.method === 'POST' && pathname === '/api/analyze/url') {
      try {
        const body = await readJsonBody(req);
        const result = await analyzeUrl(body.url);
        sendJson(res, 200, result);
      } catch (err) {
        sendJson(res, 400, { error: err?.message || 'Failed to analyze URL' });
      }
      return;
    }

    if (req.method === 'POST' && pathname === '/api/analyze/email') {
      try {
        const body = await readJsonBody(req);
        const result = await analyzeEmail(body.email, body.content || '');
        sendJson(res, 200, result);
      } catch (err) {
        sendJson(res, 400, { error: err?.message || 'Failed to analyze email' });
      }
      return;
    }

    if (req.method === 'POST' && pathname === '/api/whatsapp/send') {
      try {
        const body = await readJsonBody(req);
        const name = String(body.name || '').trim().slice(0, 60);
        const digits = String(body.whatsappNumber || '').replace(/[^\d]/g, '');
        const report = body.report;

        if (!name || digits.length < 10 || digits.length > 15 || !report || typeof report !== 'object') {
          sendJson(res, 400, { success: false, message: 'Valid name, WhatsApp number (with country code), and scan report are required.' });
          return;
        }

        const botApiUrl = String(process.env.RAGANORK_API_URL || '').trim();
        const apiKey = String(process.env.CYBERSCAN_API_KEY || '').trim();

        const target = report.type === 'email' ? report.target?.email : report.target?.normalizedUrl;
        const details = Array.isArray(report.findings)
          ? report.findings.slice(0, 6).map((f) => `${f.title}: ${f.detail}`)
          : [];

        const techDetails = [];
        if (report.type === 'url' && report.intelligence) {
          const { rdap, tls, ipGeo, urlscan } = report.intelligence;
          if (rdap?.available && rdap.ageDays !== null) techDetails.push(`Domain Age: ${rdap.ageDays} days`);
          if (tls?.available) techDetails.push(`SSL: ${tls.authorized && !tls.expired ? 'Valid' : 'Untrusted/Expired'}`);
          if (ipGeo?.available) techDetails.push(`Server: ${[ipGeo.city, ipGeo.country].filter(Boolean).join(', ')} (${ipGeo.isp || 'ISP N/A'})`);
          if (urlscan?.available) techDetails.push(`urlscan.io: ${urlscan.total} scan(s)`);
        } else if (report.type === 'email' && report.intelligence) {
          const { mxRecords, spf, dmarc } = report.intelligence;
          techDetails.push(`MX Records: ${mxRecords?.length || 0}`);
          techDetails.push(`SPF: ${spf ? 'Configured' : 'Missing'} • DMARC: ${dmarc ? 'Configured' : 'Missing'}`);
        }

        const reportPayload = {
          name,
          whatsappNumber: digits,
          target,
          type: report.type,
          status: report.verdict,
          riskLevel: report.level,
          score: report.score,
          details,
          technicalDetails: techDetails,
          scannedAt: report.scannedAt,
        };

        // Mode A: Direct push to Raganork-MD HTTP endpoint if RAGANORK_API_URL is configured
        if (botApiUrl) {
          if (!apiKey) {
            sendJson(res, 503, { success: false, message: 'CYBERSCAN_API_KEY is required when RAGANORK_API_URL is set.' });
            return;
          }
          const controller = new AbortController();
          const timer = setTimeout(() => controller.abort(), 15000);
          try {
            const upstream = await fetch(botApiUrl, {
              method: 'POST',
              signal: controller.signal,
              headers: {
                'Content-Type': 'application/json',
                'x-api-key': apiKey,
              },
              body: JSON.stringify(reportPayload),
            });
            const data = await upstream.json().catch(() => ({}));
            sendJson(res, upstream.status, {
              success: Boolean(data.success),
              message: data.message || (upstream.ok ? 'Security report sent successfully' : 'Failed to send WhatsApp report'),
              recipient: data.recipient || undefined,
            });
          } finally {
            clearTimeout(timer);
          }
          return;
        }

        // Mode B: Queue for Raganork-MD .install Gist plugin polling (GET /api/whatsapp/pending)
        if (!apiKey) {
          sendJson(res, 503, { success: false, message: 'Set CYBERSCAN_API_KEY on the server to enable WhatsApp report delivery.' });
          return;
        }

        pruneExpiredJobs();
        const duplicate = whatsappQueue.some(
          (j) => j.payload.whatsappNumber === digits && j.payload.target === target && j.payload.scannedAt === report.scannedAt
        );
        if (duplicate) {
          sendJson(res, 409, { success: false, message: 'This report is already queued for WhatsApp delivery.' });
          return;
        }

        if (whatsappQueue.length >= WHATSAPP_QUEUE_MAX) {
          whatsappQueue.shift();
        }
        whatsappQueue.push({
          id: crypto.randomUUID(),
          expiresAt: Date.now() + WHATSAPP_JOB_TTL_MS,
          payload: reportPayload,
        });

        sendJson(res, 200, {
          success: true,
          queued: true,
          message: 'Report queued for WhatsApp delivery',
          recipient: digits,
        });
      } catch (err) {
        sendJson(res, 502, {
          success: false,
          message: err?.name === 'AbortError' ? 'WhatsApp bot request timed out' : 'Failed to reach WhatsApp bot server',
        });
      }
      return;
    }

    if (req.method === 'GET' && pathname === '/api/whatsapp/pending') {
      const configuredKey = String(process.env.CYBERSCAN_API_KEY || '').trim();
      const providedKey = String(req.headers['x-api-key'] || '').trim();
      if (!configuredKey || !constantTimeEquals(providedKey, configuredKey)) {
        sendJson(res, 401, { success: false, message: 'Unauthorized' });
        return;
      }
      pruneExpiredJobs();
      const jobs = whatsappQueue.splice(0, 5).map((j) => ({ id: j.id, ...j.payload }));
      sendJson(res, 200, { success: true, jobs });
      return;
    }

    if (req.method === 'GET') {
      await serveStatic(req, res, pathname);
      return;
    }

    sendJson(res, 405, { error: 'Method not allowed' });
  });
}

const isMain = process.argv[1] && path.resolve(process.argv[1]) === __filename;
if (isMain) {
  const port = Number(process.env.PORT) || 3000;
  const host = process.env.HOST || '0.0.0.0';
  const server = createServer();
  server.listen(port, host, () => {
    console.log(`CyberReport server running at http://${host}:${port}`);
  });

  const shutdown = () => {
    server.close(() => process.exit(0));
  };
  process.on('SIGTERM', shutdown);
  process.on('SIGINT', shutdown);
}
