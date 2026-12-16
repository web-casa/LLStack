import http from 'k6/http';
import { check } from 'k6';

const PANEL_BASE = __ENV.PANEL_BASE || 'http://127.0.0.1:8080';
const SITE_BASE = __ENV.SITE_BASE || 'http://127.0.0.1:80';
const SITE_HOST = __ENV.SITE_HOST || 'perf.llstack.test';
const PAT_TOKEN = __ENV.PAT_TOKEN || '';

export const options = {
  scenarios: {
    panel_api: {
      executor: 'constant-vus',
      vus: Number(__ENV.PANEL_VUS || 10),
      duration: __ENV.DURATION || '20s',
      exec: 'panelScenario',
    },
    litehttpd_php: {
      executor: 'constant-vus',
      vus: Number(__ENV.SITE_VUS || 20),
      duration: __ENV.DURATION || '20s',
      exec: 'siteScenario',
    },
  },
  thresholds: {
    'http_req_failed{scenario:panel_api}': ['rate==0'],
    'http_req_duration{scenario:panel_api}': ['p(95)<250'],
    'http_req_failed{scenario:litehttpd_php}': ['rate==0'],
    'http_req_duration{scenario:litehttpd_php}': ['p(95)<200'],
  },
};

export function panelScenario() {
  const headers = { Authorization: `Bearer ${PAT_TOKEN}` };
  const r1 = http.get(`${PANEL_BASE}/api/v1/status`, { headers, tags: { endpoint: 'status' } });
  check(r1, { 'status 200': (r) => r.status === 200 });

  const r2 = http.get(`${PANEL_BASE}/api/v1/sites`, { headers, tags: { endpoint: 'sites' } });
  check(r2, { 'sites 200': (r) => r.status === 200 });

  const r3 = http.get(`${PANEL_BASE}/api/v1/system/stats`, { headers, tags: { endpoint: 'stats' } });
  check(r3, { 'stats 200': (r) => r.status === 200 });
}

export function siteScenario() {
  const r = http.get(`${SITE_BASE}/index.php`, {
    headers: { Host: SITE_HOST },
    tags: { endpoint: 'php_site' },
  });
  check(r, {
    'php 200': (res) => res.status === 200,
    'php json ok': (res) => res.body && res.body.indexOf('"ok":true') !== -1,
  });
}
