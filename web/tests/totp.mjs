// TOTP (RFC 6238, SHA-1, 6 digits, 30 s) for the demo accounts.
//   node tests/totp.mjs owner      prints the code to type now
import { createHmac } from 'node:crypto';
import { fileURLToPath } from 'node:url';

export const DEMO = {
  owner: { password: 'demo-owner-password', secret: 'firstboot-demo-owner' },
  dev: { password: 'demo-deployer-password', secret: 'firstboot-demo-deployer' },
  viewer: { password: 'demo-viewer-password', secret: 'firstboot-demo-viewer' },
};

export function totp(secret, now = Date.now()) {
  const counter = Buffer.alloc(8);
  counter.writeBigUInt64BE(BigInt(Math.floor(now / 1000 / 30)));
  const h = createHmac('sha1', secret).update(counter).digest();
  const o = h[19] & 15;
  const n = ((h[o] & 0x7f) << 24) | (h[o + 1] << 16) | (h[o + 2] << 8) | h[o + 3];
  return String(n % 1_000_000).padStart(6, '0');
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  const user = process.argv[2] ?? 'owner';
  if (!DEMO[user]) throw new Error('users: ' + Object.keys(DEMO).join(', '));
  console.log(totp(DEMO[user].secret));
}
