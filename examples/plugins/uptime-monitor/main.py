"""Uptime Monitor Plugin — checks site availability and response time."""
import time
import urllib.request
import json
import logging

from flask import jsonify

logger = logging.getLogger(__name__)

# In-memory store (use DB in production plugin)
_sites: dict[str, dict] = {}  # domain → {url, last_check, status, response_time, history}


def on_site_created(domain: str, **kwargs):
    """Hook: register new site for monitoring."""
    _sites[domain] = {
        "url": f"https://{domain}",
        "status": "unknown",
        "response_time": 0,
        "last_check": 0,
        "history": [],
    }
    logger.info("[uptime-monitor] Registered: %s", domain)


def on_site_deleted(domain: str, **kwargs):
    """Hook: remove site from monitoring."""
    _sites.pop(domain, None)
    logger.info("[uptime-monitor] Removed: %s", domain)


def _check_site(domain: str) -> dict:
    """Check a single site's availability."""
    site = _sites.get(domain, {"url": f"https://{domain}", "history": []})
    url = site["url"]

    start = time.time()
    try:
        req = urllib.request.Request(url, method="HEAD")
        req.add_header("User-Agent", "LLStack-Uptime/1.0")
        with urllib.request.urlopen(req, timeout=10) as resp:
            status_code = resp.status
            response_time = round((time.time() - start) * 1000)
            status = "up" if 200 <= status_code < 400 else "degraded"
    except Exception:
        status_code = 0
        response_time = round((time.time() - start) * 1000)
        status = "down"

    result = {
        "domain": domain,
        "status": status,
        "status_code": status_code,
        "response_time": response_time,
        "checked_at": int(time.time()),
    }

    site["status"] = status
    site["response_time"] = response_time
    site["last_check"] = int(time.time())
    site["history"] = (site.get("history", []) + [result])[-100:]  # keep last 100
    _sites[domain] = site

    return result


# ── API Handlers ──

def get_status():
    """GET /api/plugins/uptime-monitor/status — return all monitored sites."""
    sites = []
    for domain, info in _sites.items():
        sites.append({
            "domain": domain,
            "status": info.get("status", "unknown"),
            "response_time": info.get("response_time", 0),
            "last_check": info.get("last_check", 0),
            "history_count": len(info.get("history", [])),
        })
    return jsonify(code=0, data=sites)


def run_check():
    """POST /api/plugins/uptime-monitor/check — run check on all sites."""
    results = []
    for domain in list(_sites.keys()):
        result = _check_site(domain)
        results.append(result)
    return jsonify(code=0, data=results)
