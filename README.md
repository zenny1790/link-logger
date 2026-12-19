# link-logger

Small Express app that creates short redirect links and logs visits (IP, user-agent, approximate GeoIP).

## Run locally

```bash
npm install
npm start
```

Server listens on `PORT` (default `3000`).

## API

Create a link:

```bash
curl -X POST https://YOUR_HOST/create \
  -H "Content-Type: application/json" \
  -d '{"url":"https://example.com"}'
```

Open the returned `shortLink`, then view logs:

```bash
curl https://YOUR_HOST/log/<CODE>
```

## Deploy (no local hosting)

This repo can be deployed to a Node host (Render/Railway/Fly/etc).

### Render (free tier)
1. Push this folder to a GitHub repo.
2. In Render: **New +** → **Web Service** → connect the repo.
3. Settings:
   - Build Command: `npm install`
   - Start Command: `npm start`
4. Deploy. Use the Render URL as `YOUR_HOST`.

## Notes
- Logs are stored in memory and reset on restart/redeploy.
- GeoIP uses `geoip-lite` (approximate, IP-based; no ISP/org). Local/private IPs show as unknown.
- Only log/track traffic you have permission to track.
