import http from 'k6/http';
import { cfg, options as o, url, ok } from './lib.js';
export const options = o();
export default function () { ok(http.get(url(cfg.discovery)), 'discovery'); }
