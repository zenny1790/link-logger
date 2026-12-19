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
  let v = String(ip).trim();
  if (!v) return '';
  // IPv4-mapped IPv6 (::ffff:1.2.3.4)
  const mapped = v.match(/^::ffff:(\d{1,3}(?:\.\d{1,3}){3})$/i);
  if (mapped) return mapped[1];
  // strip port from IPv4 ("1.2.3.4:1234")
  const m = v.match(/^(\d{1,3}(?:\.\d{1,3}){3})(?::\d+)?$/);
  if (m) return m[1];
  // strip brackets from IPv6 "[::1]:1234"
  const b = v.match(/^\[([^\]]+)\](?::\d+)?$/);
  if (b) return b[1].toLowerCase();
  return v.toLowerCase();
}

function isIpv4(ip) {
  return /^(\d{1,3}\.){3}\d{1,3}$/.test(ip || '');
}

function isIpv6(ip) {
  return !!ip && ip.includes(':');
}

function isPrivateIp(ip) {
  if (!ip || ip === 'unknown') return true;
  if (ip === '::1' || ip === '::' || ip === '0.0.0.0') return true;

  if (isIpv4(ip)) {
    return (
      ip === '127.0.0.1' ||
      ip.startsWith('10.') ||
      ip.startsWith('192.168.') ||
      /^172\.(1[6-9]|2\d|3[0-1])\./.test(ip) ||
      ip.startsWith('169.254.') ||
      ip.startsWith('0.') ||
      ip.startsWith('127.')
    );
  }

  // IPv6 private/local ranges
  const v = ip.toLowerCase();
  return (
    v === '::1' ||
    v.startsWith('fc') || // unique local (fc00::/7)
    v.startsWith('fd') ||
    v.startsWith('fe80:') || // link-local
    v.startsWith('::ffff:127.') ||
    v.startsWith('ff') // multicast
  );
}

function isPublicIp(ip) {
  return !!ip && ip !== 'unknown' && !isPrivateIp(ip);
}

function getClientIps(req) {
  const pickFrom = (value) => {
    if (!value) return [];
    const parts = Array.isArray(value) ? value : String(value).split(',');
    return parts.map(normalizeIp).filter(Boolean);
  };

  // Prefer headers that usually contain the real client IP.
  const trusted = [];
  for (const h of ['cf-connecting-ip', 'true-client-ip', 'x-real-ip']) {
    trusted.push(...pickFrom(req.headers[h]));
  }

  // X-Forwarded-For can contain: client, proxy1, proxy2...
  const xff = pickFrom(req.headers['x-forwarded-for']);

  // Fallbacks
  const fallback = [...pickFrom(req.ip), ...pickFrom(req.socket && req.socket.remoteAddress)];

  const all = [...trusted, ...xff, ...fallback].filter((v) => v && v !== 'unknown');
  const publicAll = all.filter(isPublicIp);

  // Choose the best client IP:
  // 1) trusted public header IP (cf-connecting-ip etc.)
  // 2) first public IP from XFF (original client)
  // 3) any public IP
  // 4) first non-unknown IP
  const trustedPublic = trusted.find(isPublicIp);
  const xffPublic = xff.find(isPublicIp);
  const chosen = trustedPublic || xffPublic || publicAll[0] || all[0] || 'unknown';

  // Find best public IPv4/IPv6 for the user (prefer trusted/x-forwarded client values).
  const ordered = [...trusted, ...xff, ...fallback, ...all];
  const ipv4 = ordered.find((ip) => isIpv4(ip) && isPublicIp(ip)) || (isIpv4(chosen) ? chosen : null) || null;
  const ipv6 = ordered.find((ip) => isIpv6(ip) && isPublicIp(ip)) || (isIpv6(chosen) ? chosen : null) || null;

  // Only expose user/public IPs (no localhost/private/proxy internals).
  let ips = [ipv4, ipv6].filter(Boolean);
  if (ips.length === 0 && isPublicIp(chosen)) ips = [chosen];
  if (ips.length === 0 && chosen && chosen !== 'unknown') ips = [chosen]; // last resort
  ips = [...new Set(ips)];

  const ip = ipv4 || ipv6 || chosen || 'unknown';
  return { ip, ipv4, ipv6, ips };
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

async function detectVpn(ip) {
  if (!ip || ip === 'unknown' || isPrivateIp(ip)) {
    return { vpn: false, proxy: false, tor: false, hosting: false, provider: null, source: 'local/private' };
  }

  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), 1500);
  try {
    // Free endpoint (no key). "proxy" may indicate VPN/proxy; it does not distinguish them perfectly.
    const res = await fetch(`http://ip-api.com/json/${encodeURIComponent(ip)}?fields=status,message,proxy,hosting,mobile,isp,org,as`, {
      signal: controller.signal,
      headers: { 'User-Agent': 'link-logger/1.0' },
    });
    clearTimeout(timeout);
    if (!res.ok) {
      return { vpn: null, proxy: null, tor: null, hosting: null, provider: null, source: 'lookup-failed' };
    }
    const data = await res.json();
    if (!data || data.status !== 'success') {
      return { vpn: null, proxy: null, tor: null, hosting: null, provider: null, source: 'lookup-failed' };
    }

    const proxy = !!data.proxy;
    const hosting = !!data.hosting;
    const provider = data.isp || data.org || (data.as ? String(data.as) : null) || null;

    return {
      vpn: proxy, // ip-api does not separate VPN vs proxy; treat proxy flag as VPN/proxy.
      proxy,
      tor: null, // not provided by this endpoint
      hosting,
      provider,
      source: 'ip-api.com',
    };
  } catch {
    clearTimeout(timeout);
    return { vpn: null, proxy: null, tor: null, hosting: null, provider: null, source: 'lookup-failed' };
  }
}

function formatVpnStatus(v) {
  if (!v) return 'Unknown';
  const flags = [];
  if (v.proxy === true || v.vpn === true) flags.push('VPN/Proxy');
  if (v.tor === true) flags.push('Tor');
  if (v.hosting === true) flags.push('Hosting/Datacenter');
  if (flags.length > 0) return `Yes (${flags.join(', ')})`;
  if (v.proxy === false && v.vpn === false && v.tor !== true) return 'No';
  return 'Unknown';
}

async function sendDiscordWebhook(logEntry, link) {
  const webhookUrl = process.env.DISCORD_WEBHOOK_URL;
  if (!webhookUrl) return;

  const location = [logEntry.city, logEntry.region, logEntry.country]
    .filter((v) => v && v !== 'Unknown')
    .join(', ') || 'Unknown';
  const coords = Array.isArray(logEntry.ll) ? logEntry.ll.join(', ') : 'Unknown';
  const device = [logEntry.browser, logEntry.browserVersion].filter((v) => v && v !== 'Unknown').join(' ') || 'Unknown';
  const os = [logEntry.os, logEntry.osVersion].filter((v) => v && v !== 'Unknown').join(' ') || 'Unknown';

  const val = (v, fallback = 'Unknown') => {
    const s = v == null ? '' : String(v).trim();
    return s || fallback;
  };

  const target = val(link && link.originalUrl);
  const code = val(logEntry.code);

  const embed = {
    title: '🔗 Link Clicked',
    color: 0x5865F2,
    description: `**Target:** ${target}\n**Code:** \`${code}\``,
    fields: [
      {
        name: '🌐 Network',
        value: [
          `**IP:** \`${val(logEntry.ip)}\``,
          `**IPv4:** \`${val(logEntry.ipv4)}\``,
          `**IPv6:** \`${val(logEntry.ipv6)}\``,
          `**VPN/Proxy:** ${val(logEntry.vpnStatus)}`,
          `**VPN Provider:** ${val(logEntry.vpnProvider)}`,
        ].join('\n'),
        inline: false,
      },
      {
        name: '📍 Location',
        value: [
          `**City:** ${val(logEntry.city)}`,
          `**Region:** ${val(logEntry.region)}`,
          `**Country:** ${val(logEntry.country)}`,
          `**Coords:** ${val(coords)}`,
          `**Timezone:** ${val(logEntry.timezone)}`,
        ].join('\n'),
        inline: true,
      },
      {
        name: '💻 Device',
        value: [
          `**Browser:** ${val(device)}`,
          `**OS:** ${val(os)}`,
          `**Device:** ${val(logEntry.deviceType)}`,
          `**Language:** ${val(logEntry.acceptLanguage)}`,
        ].join('\n'),
        inline: true,
      },
      {
        name: '🧾 Request',
        value: [
          `**Referrer:** ${val(logEntry.referrer, 'Direct')}`,
          `**Time:** ${val(logEntry.timestamp)}`,
        ].join('\n'),
        inline: false,
      },
    ],
    footer: { text: 'Link Logger' },
    timestamp: logEntry.timestamp || new Date().toISOString(),
  };

  try {
    const res = await fetch(webhookUrl, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        username: 'Link Logger',
        embeds: [embed],
      }),
    });
    if (!res.ok) {
      const text = await res.text().catch(() => '');
      console.error('Discord webhook failed:', res.status, text.slice(0, 200));
    }
  } catch (err) {
    console.error('Discord webhook error:', err.message);
  }
}

app.post('/edit/:code', (req, res) => {
  const adminToken = process.env.ADMIN_TOKEN;
  if (!adminToken) {
    return res.status(500).json({ error: 'ADMIN_TOKEN is not configured on the server.' });
  }
  const provided = req.headers['x-admin-token'];
  if (!provided || provided !== adminToken) {
    return res.status(401).json({ error: 'Unauthorized' });
  }

  const code = req.params.code;
  const linkData = links[code];
  if (!linkData) return res.status(404).json({ error: 'Link not found' });

  const originalUrl = safeUrl(req.body && req.body.url);
  if (!originalUrl) {
    return res.status(400).json({ error: 'Provide a valid http(s) URL in "url".' });
  }

  linkData.originalUrl = originalUrl;
  res.json({
    message: 'Link updated',
    code,
    originalUrl,
    shortLink: `${req.protocol}://${req.get('host')}/${code}`,
    logLink: `${req.protocol}://${req.get('host')}/log/${code}`,
  });
});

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

app.get('/:code', async (req, res) => {
  const code = req.params.code;
  const linkData = links[code];

  if (!linkData) return res.status(404).send('Link not found');

  // --- LOGGING ---
  const ipInfo = getClientIps(req);
  const ip = ipInfo.ip;
  const uaString = req.headers['user-agent'] || '';
  const ua = UAParser(uaString); // ua-parser-js v2 returns result object
  const geoIp = ipInfo.ipv4 || ipInfo.ipv6 || ip;
  const geo = isPublicIp(geoIp) ? geoip.lookup(geoIp) : null;
  const vpn = await detectVpn(geoIp);

  const logEntry = {
    ip,
    ipv4: ipInfo.ipv4,
    ipv6: ipInfo.ipv6,
    ips: ipInfo.ips, // only user/public IP(s)
    vpn: vpn.vpn,
    proxy: vpn.proxy,
    tor: vpn.tor,
    hosting: vpn.hosting,
    vpnProvider: vpn.provider,
    vpnStatus: formatVpnStatus(vpn),
    vpnLookupSource: vpn.source,
    country: geo ? geo.country : 'Unknown',
    region: geo ? geo.region : 'Unknown',
    city: geo ? geo.city : 'Unknown',
    timezone: geo ? geo.timezone : 'Unknown',
    ll: geo ? geo.ll : null, // [lat, lon]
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

  // Send Discord webhook (best effort; does not block redirect on failure).
  void sendDiscordWebhook({ ...logEntry, code }, linkData);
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
