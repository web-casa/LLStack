# Uptime Monitor Plugin

Monitor site availability and response time.

## Install

```bash
cp -r examples/plugins/uptime-monitor /opt/llstack/plugins/
systemctl restart llstack
```

## Features

- Auto-registers new sites via `site_created` hook
- HEAD request check with response time measurement
- Status: up / degraded / down
- History tracking (last 100 checks per site)
- API endpoints for status and manual check trigger

## API

- `GET /api/plugins/uptime-monitor/status` — all monitored sites
- `POST /api/plugins/uptime-monitor/check` — run check now

## Hooks Used

- `site_created` — register new site
- `site_deleted` — remove site from monitoring
