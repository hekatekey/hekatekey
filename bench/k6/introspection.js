import http from 'k6/http';
import { check } from 'k6';
import { cfg, options as o, url, form, BASIC, sessions } from './lib.js';
export const options = o();
export function setup() { return sessions(1)[0]; }
export default function (t) {
  const res = http.post(url(cfg.introspect), form({ token: t.access_token }), {
    headers: { authorization: BASIC, 'content-type': 'application/x-www-form-urlencoded' },
  });
  if (!check(res, { introspection: (r) => r.status === 200 && r.json('active') === true }) && __ITER < 2) console.log(res.status, res.body);
}
