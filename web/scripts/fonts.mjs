// Rebuilds the Latin woff2 subsets in public/fonts from the SIL OFL fonts of the brand study.
// Needs fonttools and brotli (pip install fonttools brotli).
import { execFileSync } from 'node:child_process';
import { statSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';

const here = dirname(fileURLToPath(import.meta.url));
const src = join(here, '../../_studio/brand/fonts');
const out = join(here, '../public/fonts');
const unicodes = 'U+0020-007E,U+00A0-00FF,U+2013,U+2014,U+2018,U+2019,U+201C,U+201D,U+2022,U+2026,U+2190-2193,U+2212,U+00D7,U+00B7,U+2192';
const faces = ['Geist-Regular', 'Geist-Medium', 'Geist-SemiBold', 'GeistMono-Regular', 'GeistMono-SemiBold'];
for (const face of faces) {
  const dest = join(out, `${face}.woff2`);
  execFileSync('pyftsubset', [
    join(src, `${face}.ttf`), `--unicodes=${unicodes}`, '--flavor=woff2', '--no-hinting', '--desubroutinize', '--layout-features=kern,tnum,zero',
    `--output-file=${dest}`,
  ]);
  console.log(face, statSync(dest).size, 'bytes');
}
