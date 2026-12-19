const express = require('express');
const crypto = require('crypto');
const geoip = require('geoip-lite');
const UAParser = require('ua-parser-js');

const app = express();

// In-memory storage (demo only)
const links = Object.create(null);

app.set('trust proxy', true);
app.use(express.json());
app.use(express.urlencoded({ extended: true }));

function normalizeIp(ip) {
  if (!ip) return '';
  const v = String(ip).trim();
  if (!v) return '';
  if (v.startsWith('::ffff:')) return v.slice(7);
  return v;
}

function getIp(req) {
  // Collect candidate IPs from common proxy headers.
  const headerCandidates = [
    req.headers['cf-connecting-ip'],
    req.headers['true-client-ip'],
    req.headers['x-real-ip'],
    req.headers['x-forwarded-for'],
    req.ip,
    req.socket && req.socket.remoteAddress,
  ];

  const all = [];
  for (const c of headerCandidates) {
    if (!c) continue;
    const parts = Array.isArray(c) ? c : String(c).split(',');
    for (const p of parts) {
      const ip = normalizeIp(p);
      if (ip && ip !== 'unknown' && !all.includes(ip)) all.push(ip);
    }
  }

  const ipv4 = all.find((ip) => /^[0-9.]+$/.test(ip)) || null;
  const ipv6 = all.find((ip) => ip.includes(':')) || null;
  // Prefer IPv4 when available (easier to read), otherwise use the first IP.
  const ip = ipv4 || all[0] || 'unknown';
  return { ip, ipv4, ipv6, all };
}

function isPrivateIp(ip) {
  return (
    !ip ||
    ip === 'unknown' ||
    ip === '::1' ||
    ip === '127.0.0.1' ||
    ip.startsWith('10.') ||
    ip.startsWith('192.168.') ||
    /^172\.(1[6-9]|2\d|3[0-1])\./.test(ip) ||
    ip.startsWith('fc') ||
    ip.startsWith('fd') ||
    ip.startsWith('fe80:')
  );
}

function safeUrl(input) {
  try {
    const u = new URL(String(input).trim());
    if (u.protocol !== 'http:' && u.protocol !== 'https:') return null;
    return u.toString();
  } catch {
    return null;
  }
}

function escapeHtml(str) {
  return String(str)
    .replace(/&/g, '&amp;')
    .replace(/"/g, '&quot;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;');
}

app.post('/create', (req, res) => {
  const { url } = req.body || {};
  const originalUrl = safeUrl(url);
  if (!originalUrl) {
    return res.status(400).json({ error: 'Provide a valid http(s) URL in "url".' });
  }

  let shortCode;
  do {
    shortCode = crypto.randomBytes(3).toString('hex');
  } while (links[shortCode]);

  links[shortCode] = {
    originalUrl,
    created: new Date().toISOString(),
    hits: [],
  };

  const base = `${req.protocol}://${req.get('host')}`;
  res.json({
    message: 'Link created',
    code: shortCode,
    shortLink: `${base}/${shortCode}`,
    logLink: `${base}/log/${shortCode}`,
  });
});

app.get('/:code', (req, res) => {
  const code = req.params.code;
  const linkData = links[code];

  if (!linkData) return res.status(404).send('Link not found');

  // --- LOGGING ---
  const ipInfo = getIp(req);
  const ip = ipInfo.ip;
  const uaString = req.headers['user-agent'] || '';
  const ua = UAParser(uaString); // ua-parser-js v2 returns result object
  const geo = isPrivateIp(ip) ? null : geoip.lookup(ip);

  const logEntry = {
    ip, // preferred IP (IPv4 when available)
    ipv4: ipInfo.ipv4,
    ipv6: ipInfo.ipv6,
    ips: ipInfo.all, // all IPs seen from headers (for debugging)
    country: geo ? geo.country : 'Unknown',
    region: geo ? geo.region : 'Unknown',
    city: geo ? geo.city : 'Unknown',
    timezone: geo ? geo.timezone : 'Unknown',
    ll: geo ? geo.ll : null, // [lat, lon]
    // Note: geoip-lite does not provide ISP/org. Use a MaxMind DB for ISP accuracy.
    browser: (ua.browser && ua.browser.name) || 'Unknown',
    browserVersion: (ua.browser && ua.browser.version) || 'Unknown',
    os: (ua.os && ua.os.name) || 'Unknown',
    osVersion: (ua.os && ua.os.version) || 'Unknown',
    deviceType: (ua.device && ua.device.type) || 'Desktop',
    device: [ua.device && ua.device.vendor, ua.device && ua.device.model].filter(Boolean).join(' ') || 'Unknown',
    referrer: req.headers['referer'] || 'Direct',
    acceptLanguage: req.headers['accept-language'] || null,
    timestamp: new Date().toISOString(),
  };

  linkData.hits.push(logEntry);
  // --- END LOGGING ---

  const target = escapeHtml(linkData.originalUrl);
  const targetJs = JSON.stringify(linkData.originalUrl);

  const html = `<!DOCTYPE html>
<html>
<head>
  <meta charset="utf-8" />
  <meta http-equiv="refresh" content="0;url=${target}" />
  <script>window.location.replace(${targetJs});</script>
</head>
<body>Redirecting... <a href="${target}">Click here</a></body>
</html>`;

  res.type('html').send(html);
});

app.get('/log/:code', (req, res) => {
  const linkData = links[req.params.code];
  if (!linkData) return res.status(404).json({ error: 'Link not found' });
  res.json({
    code: req.params.code,
    originalUrl: linkData.originalUrl,
    created: linkData.created,
    count: linkData.hits.length,
    hits: linkData.hits,
  });
});

app.get('/', (_req, res) => {
  res.type('text').send('Link logger running. POST /create with {"url":"https://example.com"}');
});

const PORT = process.env.PORT || 3000;
app.listen(PORT, () => console.log(`Link logger running on port ${PORT}`));
