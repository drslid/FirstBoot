// After vite: write a brotli copy of every text file (the server hands it out when the browser accepts it),
// and enforce the budget: at most 150 KB of gzipped JavaScript, all chunks together.
import { readdirSync, readFileSync, statSync, writeFileSync } from 'node:fs';
import { brotliCompressSync, gzipSync, constants } from 'node:zlib';
import { fileURLToPath } from 'node:url';
import { dirname, join, extname } from 'node:path';

const dist = join(dirname(fileURLToPath(import.meta.url)), '../dist');
const BUDGET_KB = 150;
const text = new Set(['.html', '.js', '.css', '.svg', '.json', '.webmanifest', '.txt']);

const files = [];
(function walk(d) {
  for (const f of readdirSync(d)) {
    const p = join(d, f);
    if (statSync(p).isDirectory()) walk(p);
    else files.push(p);
  }
})(dist);

let js = 0;
let css = 0;
let fonts = 0;
const rows = [];
for (const f of files) {
  const ext = extname(f);
  const buf = readFileSync(f);
  if (ext === '.br') continue;
  if (ext === '.woff2') fonts += buf.length;
  if (!text.has(ext)) continue;
  const gz = gzipSync(buf, { level: 9 }).length;
  const br = brotliCompressSync(buf, { params: { [constants.BROTLI_PARAM_QUALITY]: 11 } });
  writeFileSync(f + '.br', br);
  if (ext === '.js') js += gz;
  if (ext === '.css') css += gz;
  rows.push([f.replace(dist + '/', ''), buf.length, gz, br.length]);
}
for (const [name, raw, gz, br] of rows.filter((r) => /\.(js|css)$/.test(r[0]))) {
  console.log(`${name.padEnd(36)} ${(raw / 1024).toFixed(1).padStart(7)} KB  gzip ${(gz / 1024).toFixed(1).padStart(6)} KB  brotli ${(br / 1024).toFixed(1).padStart(6)} KB`);
}
console.log(`JavaScript ${(js / 1024).toFixed(1)} KB gzip (budget ${BUDGET_KB}) · CSS ${(css / 1024).toFixed(1)} KB gzip · fonts ${(fonts / 1024).toFixed(1)} KB`);
if (js / 1024 > BUDGET_KB) {
  console.error(`JavaScript is over the ${BUDGET_KB} KB gzip budget`);
  process.exit(1);
}
