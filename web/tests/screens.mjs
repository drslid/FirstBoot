// Starts the server in demo mode, signs in the way a person would (password and a TOTP code computed here),
// then visits every screen at phone (390x844) and computer (1440x900) size in Night and Day.
// It saves a screenshot of each into docs/assets/screens/ and asserts: no console errors, no horizontal
// overflow, a visible keyboard focus ring, enough contrast on the boot tags and secondary text, no layout shift.
//
//   node tests/screens.mjs                 all screens
//   SCREENS=home,apps node tests/screens.mjs   only those (comma list, prefix match)
//   FB_URL=http://127.0.0.1:8480 node ...   use a server that is already running
import { spawn } from 'node:child_process';
import { createHmac } from 'node:crypto';
import { mkdirSync, existsSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { dirname, join, resolve } from 'node:path';
import puppeteer from 'puppeteer-core';
import { createRequire } from 'node:module';
import { totp, DEMO } from './totp.mjs';

const axeSource = createRequire(import.meta.url)('axe-core').source;

const here = dirname(fileURLToPath(import.meta.url));
const repo = resolve(here, '../..');
const out = join(repo, 'docs/assets/screens');
mkdirSync(out, { recursive: true });

const PORT = process.env.FB_PORT ?? '8481';
const BASE = process.env.FB_URL ?? `http://127.0.0.1:${PORT}`;
const TARGET = process.env.CARGO_TARGET_DIR ?? `${process.env.HOME}/.cache/fb-target-panel`;
const BIN = process.env.FB_SERVER_BIN ?? join(TARGET, 'release/firstboot-server');
const CHROME = process.env.CHROME ?? '/usr/bin/google-chrome';
const only = (process.env.SCREENS ?? '').split(',').filter(Boolean);

const SIZES = { phone: { width: 390, height: 844, deviceScaleFactor: 2, isMobile: true, hasTouch: true }, desktop: { width: 1440, height: 900, deviceScaleFactor: 1 } };
const THEMES = ['night', 'day'];

// name, path, what to do before the picture
const SCREENS = [
  { name: 'home', path: '/' },
  { name: 'home-advanced', path: '/', advanced: true },
  { name: 'apps', path: '/apps' },
  { name: 'app-detail', path: '/apps/shop' },
  { name: 'app-deploy', path: '/apps?do=deploy', wait: 'dialog[open]' },
  { name: 'network-devices', path: '/network' },
  { name: 'network-device-add', path: '/network?do=add-device', wait: 'dialog[open]' },
  { name: 'network-device-activity', path: '/network', click: 'button[data-activity="laptop"]', wait: 'dialog[open]' },
  { name: 'network-ad-blocking', path: '/network/ad-blocking' },
  { name: 'network-ad-blocking-advanced', path: '/network/ad-blocking', advanced: true },
  { name: 'network-activity', path: '/network/activity', wait: '.qrow:not(.head)' },
  { name: 'security-internet', path: '/security' },
  { name: 'security-addresses', path: '/security/addresses' },
  { name: 'security-check', path: '/security/check' },
  { name: 'system-updates', path: '/system' },
  { name: 'system-backups', path: '/system/backups' },
  { name: 'system-alerts', path: '/system/alerts' },
  { name: 'system-profile', path: '/system/profile' },
  { name: 'system-access', path: '/system/access', advanced: true },
  { name: 'palette', path: '/', keys: ['Control+k'], wait: 'dialog.palette[open]', desktopOnly: true },
];

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const failures = [];
const fail = (where, msg) => {
  failures.push(`${where}: ${msg}`);
  console.error(`  ✗ ${where}: ${msg}`);
};

async function waitForServer() {
  for (let i = 0; i < 120; i++) {
    try {
      const r = await fetch(`${BASE}/api/session`);
      if (r.ok) return;
    } catch {
      /* not yet */
    }
    await sleep(250);
  }
  throw new Error(`the server did not answer on ${BASE}`);
}

function luminance([r, g, b]) {
  const f = (c) => ((c /= 255) <= 0.03928 ? c / 12.92 : ((c + 0.055) / 1.055) ** 2.4);
  return 0.2126 * f(r) + 0.7152 * f(g) + 0.0722 * f(b);
}
const ratio = (a, b) => {
  const [hi, lo] = [luminance(a), luminance(b)].sort((x, y) => y - x);
  return (hi + 0.05) / (lo + 0.05);
};

/** Runs in the page: the lowest contrast among the boot tags and the secondary text. */
const CONTRAST = () => {
  const parse = (s) => {
    const n = (s.match(/[\d.]+/g) ?? []).map(Number);
    return s.startsWith('color(') ? n.map((v, i) => (i < 3 ? v * 255 : v)) : n;
  };
  const bgOf = (el) => {
    for (let e = el; e; e = e.parentElement) {
      const c = parse(getComputedStyle(e).backgroundColor);
      if (c.length >= 3 && (c.length === 3 || c[3] > 0.95)) return c.slice(0, 3);
    }
    return parse(getComputedStyle(document.body).backgroundColor).slice(0, 3);
  };
  const lum = ([r, g, b]) => {
    const f = (c) => ((c /= 255) <= 0.03928 ? c / 12.92 : ((c + 0.055) / 1.055) ** 2.4);
    return 0.2126 * f(r) + 0.7152 * f(g) + 0.0722 * f(b);
  };
  const res = { tag: 21, text: 21, tagWorst: '', textWorst: '' };
  for (const [sel, key] of [['.tag', 'tag'], ['.ev, .muted, .since, .sub, .hint, .chip, .tbl th', 'text']]) {
    for (const el of document.querySelectorAll(sel)) {
      if (!el.offsetParent || !el.textContent.trim()) continue;
      const fg = parse(getComputedStyle(el).color).slice(0, 3);
      const [hi, lo] = [lum(fg), lum(bgOf(el))].sort((a, b) => b - a);
      const r = (hi + 0.05) / (lo + 0.05);
      if (r < res[key]) {
        res[key] = r;
        res[key + 'Worst'] = `${el.className} "${el.textContent.trim().slice(0, 24)}"`;
      }
    }
  }
  return res;
};

async function checks(page, label, size) {
  const m = await page.evaluate(() => ({ sw: document.documentElement.scrollWidth, iw: window.innerWidth }));
  if (m.sw > m.iw + 1) fail(label, `horizontal overflow (${m.sw} > ${m.iw})`);

  const c = await page.evaluate(CONTRAST);
  if (c.tag < 4.5) fail(label, `boot tag contrast ${c.tag.toFixed(2)} (${c.tagWorst})`);
  if (c.text < 4.5) fail(label, `text contrast ${c.text.toFixed(2)} (${c.textWorst})`);

  // WCAG 2 A and AA rules of axe-core: anything serious or critical fails.
  await page.evaluate(axeSource);
  const axe = await page.evaluate(() =>
    window.axe.run(document, { runOnly: { type: 'tag', values: ['wcag2a', 'wcag2aa', 'wcag21aa'] }, resultTypes: ['violations', 'passes'] }).then((r) => ({
      passes: r.passes.length,
      bad: r.violations.filter((v) => v.impact === 'serious' || v.impact === 'critical').map((v) => `${v.id} (${v.nodes.length}): ${v.nodes[0].target.join(' ')}`),
    })),
  );
  for (const v of axe.bad) fail(label, `accessibility ${v}`);

  const cls = await page.evaluate(() => window.__cls ?? 0);
  if (cls > 0.05) fail(label, `layout shift ${cls.toFixed(3)}`);
  return { ...c, rules: axe.passes };
}

async function focusRing(page, label) {
  await page.evaluate(() => document.activeElement?.blur());
  await page.keyboard.press('Tab');
  await page.keyboard.press('Tab');
  const ring = await page.evaluate(() => {
    const el = document.activeElement;
    if (!el || el === document.body) return null;
    const s = getComputedStyle(el);
    return { tag: el.tagName, style: s.outlineStyle, width: parseFloat(s.outlineWidth), color: s.outlineColor };
  });
  if (!ring) fail(label, 'Tab did not reach any control');
  else if (ring.style === 'none' || ring.width < 2) fail(label, `focus ring not visible on ${ring.tag}`);
}

/** A picture of the whole page: the window is made as tall as the page so fixed bars sit at the bottom. */
async function shoot(page, path, vp) {
  const height = await page.evaluate(() => Math.max(document.documentElement.scrollHeight, window.innerHeight));
  await page.setViewport({ ...vp, height: Math.min(Math.max(height, vp.height), 5000) });
  await sleep(250);
  await page.screenshot({ path });
  await page.setViewport(vp);
}

/** What a deployer and a viewer see: the same panel, with less in it. */
async function roleChecks(browser) {
  for (const user of ['dev', 'viewer']) {
    const ctx = await browser.createBrowserContext();
    const page = await ctx.newPage();
    await page.setViewport(SIZES.desktop);
    await page.goto(BASE + '/', { waitUntil: 'networkidle2' });
    const status = await page.evaluate(
      (u, p, c) => fetch('/api/auth/login', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ username: u, password: p, code: c }) }).then((r) => r.status),
      user,
      DEMO[user].password,
      totp(DEMO[user].secret),
    );
    if (status !== 200) fail(`role-${user}`, `sign-in answered ${status}`);
    await page.goto(BASE + '/apps', { waitUntil: 'networkidle2' });
    await page.waitForSelector('main h1');
    const deploy = await page.$$eval('button', (b) => b.some((x) => x.textContent.includes('Deploy an app')));
    if (deploy !== (user === 'dev')) fail(`role-${user}`, `the Deploy button should be ${user === 'dev' ? 'shown' : 'hidden'}`);
    const names = await page.$$eval('.tbl .name b', (e) => e.map((x) => x.textContent));
    if (user === 'dev' && names.join() !== 'uptime-kuma,shop') fail('role-dev', `a deployer sees only its apps, got ${names}`);
    await page.goto(BASE + '/network', { waitUntil: 'networkidle2' });
    await page.waitForSelector('main h1');
    const notice = await page.$('main .notice');
    if (user === 'dev' && !notice) fail('role-dev', 'a deployer should not get the Network screen');
    if (user === 'viewer' && (await page.$$eval('button', (b) => b.some((x) => x.textContent.includes('Add a device'))))) fail('role-viewer', 'a viewer must not see Add a device');
    console.log(`  role ${user}: ok`);
    await ctx.close();
  }
}

async function main() {
  let server;
  if (!process.env.FB_URL) {
    if (!existsSync(BIN)) throw new Error(`build the server first: cargo build --release -p firstboot-server (${BIN})`);
    server = spawn(BIN, ['--demo', '--listen', `127.0.0.1:${PORT}`], { stdio: ['ignore', 'inherit', 'inherit'] });
  }
  try {
    await waitForServer();
    const browser = await puppeteer.launch({ executablePath: CHROME, headless: 'new', args: ['--no-sandbox', '--font-render-hinting=none', '--hide-scrollbars'] });
    let cookies = null;
    let shots = 0;

    for (const theme of THEMES) {
      for (const [sizeName, vp] of Object.entries(SIZES)) {
        const ctx = await browser.createBrowserContext();
        const page = await ctx.newPage();
        await page.setViewport(vp);
        await page.setUserAgent(vp.isMobile ? 'Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X) AppleWebKit/605.1.15 Mobile/15E148' : await browser.userAgent());
        await page.emulateTimezone('Europe/Paris');
        await page.emulateMediaFeatures([{ name: 'prefers-reduced-motion', value: 'reduce' }]);
        await page.evaluateOnNewDocument((t) => {
          localStorage.setItem('fb-theme', t);
          window.__cls = 0;
          new PerformanceObserver((l) => {
            for (const e of l.getEntries()) if (!e.hadRecentInput) window.__cls += e.value;
          }).observe({ type: 'layout-shift', buffered: true });
        }, theme);
        const errors = [];
        page.on('console', (m) => m.type() === 'error' && errors.push(m.text()));
        page.on('pageerror', (e) => errors.push(String(e)));
        page.on('requestfailed', (r) => !r.url().includes('/stream') && errors.push(`request failed: ${r.url()}`));
        page.on('response', (r) => r.status() >= 400 && r.status() !== 401 && errors.push(`HTTP ${r.status()}: ${r.url()}`));

        const tag = `${sizeName}-${theme}`;
        // The sign-in screen first, then a session: signed in through the screen once, reused for the rest.
        await page.goto(BASE + '/', { waitUntil: 'networkidle2' });
        await page.waitForSelector('#u');
        if (!only.length || only.some((o) => 'login'.startsWith(o))) {
          await shoot(page, join(out, `login-${tag}.png`), vp);
          shots++;
          if (errors.length) fail(`login-${tag}`, `console: ${errors.join(' | ')}`);
        }
        if (!cookies) {
          await page.type('#u', 'owner');
          await page.type('#p', 'demo-owner-password');
          await page.type('#c', totp('firstboot-demo-owner'));
          await Promise.all([page.waitForSelector('.rail, .tabbar', { timeout: 15000 }), page.keyboard.press('Enter')]);
          cookies = await page.cookies();
          const cookie = cookies.find((c) => c.name === 'fb_session');
          if (!cookie?.httpOnly || cookie.sameSite !== 'Strict') fail('login', 'the session cookie must be HttpOnly and SameSite=Strict');
        } else {
          await page.setCookie(...cookies.map(({ name, value, path }) => ({ name, value, path, url: BASE })));
        }

        for (const s of SCREENS) {
          if (s.desktopOnly && sizeName !== 'desktop') continue;
          if (only.length && !only.some((o) => s.name.startsWith(o))) continue;
          const label = `${s.name}-${tag}`;
          errors.length = 0;
          await page.goto(BASE + '/', { waitUntil: 'networkidle2' });
          await page.evaluate((adv) => fetch('/api/me/mode', { method: 'PUT', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ mode: adv ? 'advanced' : 'simple' }) }).then((r) => r.json()), !!s.advanced);
          await page.goto(BASE + s.path, { waitUntil: 'networkidle2' });
          await page.waitForSelector('main', { timeout: 10000 });
          if (s.click) {
            await page.waitForSelector(s.click);
            await page.evaluate((sel) => [...document.querySelectorAll(sel)].find((e) => e.offsetParent)?.click(), s.click);
          }
          if (s.keys) {
            for (const k of s.keys) {
              const parts = k.split('+');
              const key = parts.pop();
              for (const m of parts) await page.keyboard.down(m);
              await page.keyboard.press(key.length === 1 ? `Key${key.toUpperCase()}` : key);
              for (const m of parts.reverse()) await page.keyboard.up(m);
            }
          }
          if (s.wait) await page.waitForSelector(s.wait, { timeout: 10000 });
          await sleep(500);
          await page.evaluate(() => window.__cls = 0);
          await sleep(200);
          const c = await checks(page, label, sizeName);
          if (errors.length) fail(label, `console: ${[...new Set(errors)].join(' | ')}`);
          if (s.name === 'home' || s.name === 'apps') await focusRing(page, label);
          await shoot(page, join(out, `${s.name}-${tag}.png`), vp);
          shots++;
          console.log(`  ${label.padEnd(40)} tags ${c.tag.toFixed(1)}:1  text ${c.text.toFixed(1)}:1  axe rules passed ${c.rules}`);
        }
        await ctx.close();
      }
    }
    await roleChecks(browser);
    await browser.close();
    console.log(`\n${shots} screenshots in docs/assets/screens/`);
  } finally {
    server?.kill();
  }
}

main()
  .then(() => {
    if (failures.length) {
      console.error(`\n${failures.length} problem(s):\n- ${failures.join('\n- ')}`);
      process.exit(1);
    }
    console.log('all assertions passed');
  })
  .catch((e) => {
    console.error(e);
    process.exit(1);
  });
