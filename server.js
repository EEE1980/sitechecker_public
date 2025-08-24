// server.js (Node 16 対応版)
import express from 'express';
import fetch from 'node-fetch';
import cors from 'cors';
import path from 'path';
import { fileURLToPath } from 'url';
import dns from 'dns';
import net from 'net';

const __filename = fileURLToPath(import.meta.url);
const __dirname  = path.dirname(__filename);

const app = express();

/* ===========================================
 * 1) 静的配信（/ = public/index.html）
 * =========================================== */
app.use(express.static(path.join(__dirname, 'public')));

/* ===========================================
 * 2) CORS（preflight含む）
 * =========================================== */
app.use(cors({
  origin: true,
  methods: ['GET','HEAD','OPTIONS'],
  allowedHeaders: ['x-basic-auth']
}));
app.options('*', cors());

/* ===========================================
 * 3) ヘルスチェック
 * =========================================== */
app.get('/proxy/health', (_, res) => res.status(200).send('ok'));

/* ===========================================
 * Basic 認証ヘッダー生成
 * =========================================== */
function buildAuthHeader(req) {
  const auth = req.header('x-basic-auth'); // "user:pass"
  if (!auth) return {};
  return { Authorization: 'Basic ' + Buffer.from(auth, 'utf8').toString('base64') };
}

/* ===========================================
 * SSRF 対策（内部ネットワーク等をブロック）
 * =========================================== */
function isBadIPv4(ip) {
  const parts = ip.split('.').map(n => Number(n));
  if (parts.length !== 4 || parts.some(n => Number.isNaN(n) || n < 0 || n > 255)) return true;
  const [a,b] = parts;
  if (a === 127) return true;                 // loopback 127.0.0.0/8
  if (a === 169 && b === 254) return true;    // link-local 169.254.0.0/16
  if (a === 10) return true;                  // private 10.0.0.0/8
  if (a === 172 && b >= 16 && b <= 31) return true; // private 172.16.0.0/12
  if (a === 192 && b === 168) return true;    // private 192.168.0.0/16
  if (a === 100 && b >= 64 && b <= 127) return true; // CGNAT 100.64.0.0/10
  if (a >= 224 && a <= 239) return true;      // multicast 224.0.0.0/4
  if (a === 0 || a >= 240) return true;       // reserved-ish
  return false;
}
function isBadIPv6(ip) {
  const lower = ip.toLowerCase();
  if (lower === '::1') return true;                 // loopback
  if (lower.startsWith('fe80:')) return true;       // link-local
  if (lower.startsWith('fc00:') || lower.startsWith('fd00:')) return true; // unique-local
  if (lower.startsWith('ff')) return true;          // multicast
  return false;
}

async function assertNotPrivateHost(targetUrl) {
  if (targetUrl.protocol !== 'http:' && targetUrl.protocol !== 'https:') {
    throw new Error('only http/https allowed');
  }
  const hostname = targetUrl.hostname;
  if (hostname === 'localhost' || hostname.endsWith('.local')) {
    throw new Error('blocked host');
  }
  const ipFamily = net.isIP(hostname);
  if (ipFamily === 4) { if (isBadIPv4(hostname)) throw new Error('blocked private IPv4'); return; }
  if (ipFamily === 6) { if (isBadIPv6(hostname)) throw new Error('blocked private IPv6'); return; }

  const addrs = await dns.promises.lookup(hostname, { all: true, verbatim: true });
  if (!addrs?.length) throw new Error('dns resolve failed');
  for (const a of addrs) {
    if (a.family === 4 && isBadIPv4(a.address)) throw new Error('blocked private IPv4');
    if (a.family === 6 && isBadIPv6(a.address)) throw new Error('blocked private IPv6');
  }
}

/* ===========================================
 * node-fetch 用：自前タイムアウト (Node 16)
 * - AbortController は Node 16 でも利用可
 * =========================================== */
function fetchWithTimeout(url, options = {}, timeoutMs = 10000) {
  const controller = new AbortController();
  const id = setTimeout(() => controller.abort(), timeoutMs);
  const opts = { ...options, signal: controller.signal };
  return fetch(url, opts)
    .finally(() => clearTimeout(id));
}

/* ===========================================
 * 4) プロキシ本体
 *   - /proxy?url=...&method=GET|HEAD
 * =========================================== */
app.get('/proxy', async (req, res) => {
  try {
    const raw = req.query.url;
    const method = (req.query.method || 'GET').toUpperCase(); // GET | HEAD
    if (!raw) return res.status(400).json({ error: 'url required' });

    let target;
    try {
      target = new URL(raw);
    } catch {
      return res.status(400).json({ error: 'invalid url' });
    }

    await assertNotPrivateHost(target);

    const headers = {
      'User-Agent': 'Site-Quality-Checker/1.0 (+https://example.com)',
      ...buildAuthHeader(req),
    };

    const r = await fetchWithTimeout(target.toString(), {
      method: method === 'HEAD' ? 'HEAD' : 'GET',
      headers,
      redirect: 'follow',
    }, 10000); // 10s

    let bodyBase64 = undefined;
    let length = Number(r.headers.get('content-length')) || undefined;

    if (method !== 'HEAD') {
      const buf = await r.arrayBuffer();
      if (!length) length = buf.byteLength;
      bodyBase64 = Buffer.from(buf).toString('base64');
    }

    res.json({
      status: {
        code: r.status,
        finalUrl: r.url,
        contentType: r.headers.get('content-type') || '',
        length: Number.isFinite(length) ? Number(length) : null
      },
      body: method === 'HEAD' ? undefined : bodyBase64
    });
  } catch (e) {
    // タイムアウトは 504 に寄せる
    if (e && (e.name === 'AbortError' || String(e).includes('aborted'))) {
      return res.status(504).json({ error: 'fetch timeout' });
    }
    res.status(500).json({ error: String(e && e.message ? e.message : e) });
  }
});

/* ===========================================
 * 5) ポート起動
 * =========================================== */
const PORT = process.env.PORT || 8787;
app.listen(PORT, () => {
  console.log(`Server running on http://localhost:${PORT}`);
});