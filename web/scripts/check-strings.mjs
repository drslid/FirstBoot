// Every UI string lives in the catalogue (src/lib/en/*.ts). This fails when the code asks for a key the
// catalogue does not have, and warns about keys nothing uses.
import { readdirSync, readFileSync, statSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';

const root = join(dirname(fileURLToPath(import.meta.url)), '../src');
const files = [];
(function walk(d) {
  for (const f of readdirSync(d)) {
    const p = join(d, f);
    if (statSync(p).isDirectory()) walk(p);
    else if (/\.(ts|svelte)$/.test(f)) files.push(p);
  }
})(root);

const defined = new Set();
for (const f of files.filter((f) => f.includes('/lib/en/'))) {
  for (const m of readFileSync(f, 'utf8').matchAll(/(?:^|[{,])\s*'([^']+)':/gm)) defined.add(m[1]);
}

const used = new Map();
const note = (k, f) => used.set(k, f);
for (const f of files.filter((f) => !f.includes('/lib/en/'))) {
  const src = readFileSync(f, 'utf8');
  for (const m of src.matchAll(/\b(t|tn)\(\s*'([^']+)'/g)) {
    if (m[2].endsWith('.')) continue;
    if (m[1] === 'tn') {
      note(m[2] + '.one', f);
      note(m[2] + '.other', f);
    } else note(m[2], f);
  }
  for (const m of src.matchAll(/\b(?:label|title|group|text|msg|hint|why|placeholder):\s*'((?:[a-z_]+)\.[a-z_.-]+)'/g)) note(m[1], f);
  for (const m of src.matchAll(/t\('([a-z_]+\.)'\s*\+/g)) for (const k of defined) if (k.startsWith(m[1])) note(k, f);
}

let bad = 0;
for (const [k, f] of used) {
  if (!defined.has(k)) {
    console.error(`missing string "${k}" (used in ${f.replace(root, 'src')})`);
    bad++;
  }
}
const unused = [...defined].filter((k) => !used.has(k) && !/^(cmd|undo|action|role)\./.test(k));
if (unused.length) console.warn(`${unused.length} catalogue strings not referenced directly: ${unused.slice(0, 8).join(', ')}${unused.length > 8 ? ', …' : ''}`);
if (bad) process.exit(1);
console.log(`strings ok: ${defined.size} defined, ${used.size} used`);
