// The full browser-less authorization-code + PKCE flow per iteration; the
// iteration duration is the flow's latency.
import { options as o, authCodeFlow } from './lib.js';
export const options = o();
export default function () { authCodeFlow(); }
