import { cfg, options as o, token, ok } from './lib.js';
export const options = o();
export default function () {
  const p = { grant_type: 'client_credentials' };
  if (cfg.cc_scope) p.scope = cfg.cc_scope;
  ok(token(p), 'client_credentials');
}
