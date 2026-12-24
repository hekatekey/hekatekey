// Shared helpers for the benchmark scenarios. CONFIG is the JSON written by
// bench/setup.py; TARGET, VUS and DURATION come from bench/run.sh.
import http from 'k6/http';
import crypto from 'k6/crypto';
import encoding from 'k6/encoding';
import { check, fail } from 'k6';

export const cfg = JSON.parse(open(__ENV.CONFIG));
export const BASIC = 'Basic ' + encoding.b64encode(
  `${encodeURIComponent(cfg.client_id)}:${encodeURIComponent(cfg.client_secret)}`);

export function options(extra = {}) {
  return Object.assign({
    scenarios: {
      load: {
        executor: 'constant-vus',
        vus: Number(__ENV.VUS || 1),
        duration: __ENV.DURATION || '20s',
      },
    },
    // Sub-metrics for the measured scenario only (setup() sign-ins excluded).
    thresholds: {
      'http_req_duration{scenario:load}': ['max>=0'],
      'http_reqs{scenario:load}': ['count>=0'],
      'http_req_failed{scenario:load}': ['rate>=0'],
      'iteration_duration{scenario:load}': ['max>=0'],
      'checks{scenario:load}': ['rate>=0'],
    },
    setupTimeout: '300s',
    discardResponseBodies: false,
    noConnectionReuse: false,
  }, extra);
}

export function url(path) {
  return path.startsWith('http') ? path : cfg.base + path;
}

export function form(obj) {
  return Object.keys(obj).map((k) => `${encodeURIComponent(k)}=${encodeURIComponent(obj[k])}`).join('&');
}

export function token(params, tags = {}) {
  return http.post(url(cfg.token), form(params), {
    headers: { authorization: BASIC, 'content-type': 'application/x-www-form-urlencoded' },
    tags,
  });
}

export function ok(res, name) {
  const passed = check(res, { [name]: (r) => r.status === 200 });
  return passed;
}

function absolute(location, current) {
  if (location.startsWith('http')) return location;
  const origin = current.match(/^https?:\/\/[^/]+/)[0];
  if (location.startsWith('/')) return origin + location;
  return current.replace(/[^/]*(\?.*)?$/, '') + location;
}

// One metric series per path, not per URL (codes and states are unique).
function named(tags, target) {
  return Object.assign({}, tags, { name: target.split('?')[0] });
}

function follow(res, tags, jar) {
  for (let i = 0; i < 20; i++) {
    if (res.status < 300 || res.status >= 400) return res;
    const loc = absolute(res.headers.Location || res.headers.location, res.url);
    if (loc.startsWith(cfg.redirect_uri)) return res;
    res = http.get(loc, { redirects: 0, tags: named(tags, loc), jar });
  }
  fail('too many redirects');
}

function submit(page, fields, button, tags, jar) {
  const doc = page.html();
  let formSel = null;
  doc.find('form').each((_, f) => {
    if (formSel) return;
    const sel = doc.find('form').eq(_);
    const names = [];
    sel.find('input').each((__, el) => names.push(el.getAttribute('name')));
    sel.find('button').each((__, el) => names.push(el.getAttribute('name')));
    if (Object.keys(fields).some((k) => names.includes(k)) || (button && names.includes(button[0]))) formSel = sel;
  });
  if (!formSel) fail(`no matching form on ${page.url} (${page.status})`);
  const data = {};
  formSel.find('input[type=hidden]').each((_, el) => {
    data[el.getAttribute('name')] = el.getAttribute('value') || '';
  });
  Object.assign(data, fields);
  if (button) data[button[0]] = button[1];
  const action = absolute(formSel.attr('action') || page.url, page.url);
  const res = http.post(action, form(data), {
    redirects: 0,
    headers: { 'content-type': 'application/x-www-form-urlencoded', 'sec-fetch-site': 'same-origin', origin: cfg.base },
    tags: named(tags, action),
    jar,
  });
  return follow(res, tags, jar);
}

// The whole authorization-code + PKCE flow with a fresh browser session:
// authorize -> login page -> credentials -> (consent) -> code -> token.
export function authCodeFlow(tags = {}) {
  const jar = new http.CookieJar();
  const verifier = encoding.b64encode(crypto.randomBytes(32), 'rawurl');
  const challenge = crypto.sha256(verifier, 'base64rawurl');
  const state = encoding.b64encode(crypto.randomBytes(12), 'rawurl');
  const q = {
    response_type: 'code', client_id: cfg.client_id, redirect_uri: cfg.redirect_uri,
    scope: cfg.scope, state, nonce: state, code_challenge: challenge, code_challenge_method: 'S256',
  };
  let page = follow(http.get(url(cfg.authorize) + '?' + form(q), { redirects: 0, tags: named(tags, url(cfg.authorize)), jar }), tags, jar);
  if (page.status !== 200 || !page.body) {
    check(page, { 'login page shown': () => false });
    return null;
  }
  const userField = page.body.includes('name="email"') ? 'email' : 'username';
  page = submit(page, { [userField]: cfg.username, password: cfg.password }, null, tags, jar);
  if (page.status === 200 && page.body && page.body.includes('name="decision"')) {
    page = submit(page, {}, ['decision', 'approve'], tags, jar);
  }
  const loc = (page.headers.Location || page.headers.location || '');
  const m = loc.match(/[?&]code=([^&]+)/);
  if (!m) {
    check(page, { 'authorization code issued': () => false });
    return null;
  }
  const res = token({
    grant_type: 'authorization_code', code: decodeURIComponent(m[1]),
    redirect_uri: cfg.redirect_uri, code_verifier: verifier,
  }, tags);
  if (!ok(res, 'code exchanged')) return null;
  return res.json();
}

// Sign in once per VU in setup(): fresh access and refresh tokens.
export function sessions(n) {
  const out = [];
  for (let i = 0; i < n; i++) {
    const t = authCodeFlow({ phase: 'setup' });
    if (!t || !t.refresh_token) fail('setup sign-in failed');
    out.push(t);
  }
  return out;
}
