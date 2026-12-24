// One sign-in per VU in setup(); each iteration redeems the VU's latest
// refresh token (Hekatekey rotates it; Keycloak returns one too).
import { options as o, token, ok, sessions } from './lib.js';
export const options = o();
export function setup() { return sessions(Number(__ENV.VUS || 1)).map((t) => t.refresh_token); }
let current = null;
export default function (tokens) {
  if (current === null) current = tokens[__VU - 1];
  const res = token({ grant_type: 'refresh_token', refresh_token: current });
  if (ok(res, 'refresh')) current = res.json('refresh_token') || current;
}
