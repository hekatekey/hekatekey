// client_credentials with a wrong client secret: what a guessing client
// (or an attacker) costs the server. Every request must be refused (401).
import http from 'k6/http';
import encoding from 'k6/encoding';
import { check } from 'k6';
import { cfg, options as o, url } from './lib.js';
export const options = o();
const WRONG = 'Basic ' + encoding.b64encode(`${encodeURIComponent(cfg.client_id)}:wrong-secret-${'x'.repeat(32)}`);
export default function () {
  const res = http.post(url(cfg.token), 'grant_type=client_credentials', {
    headers: { authorization: WRONG, 'content-type': 'application/x-www-form-urlencoded' },
  });
  check(res, { 'refused with 401': (r) => r.status === 401 });
}
