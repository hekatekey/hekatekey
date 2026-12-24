import http from 'k6/http';
import { cfg, options as o, url, ok, sessions } from './lib.js';
export const options = o();
export function setup() { return sessions(1)[0]; }
export default function (t) {
  ok(http.get(url(cfg.userinfo), { headers: { authorization: `Bearer ${t.access_token}` } }), 'userinfo');
}
