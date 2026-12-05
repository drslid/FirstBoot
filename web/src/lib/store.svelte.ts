import { api, ApiError, setExpiredHandler, type Done } from './api';
import { t } from './i18n';
import type { Home, UndoOffer, User } from './types';
import { navigate } from './router.svelte';

export const session = $state({
  ready: false,
  authenticated: false,
  needsSetup: false,
  demo: false,
  user: null as User | null,
});

export const ui = $state({
  /** Bumped after a change so every open screen reloads. */
  version: 0,
  undo: null as (UndoOffer & { key: number }) | null,
  /** A change that cannot be undone waits here until the person says yes. */
  confirm: null as { title: string; text: string; button: string; run: () => void } | null,
  toast: null as { key: number; text: string } | null,
  palette: false,
  theme: ((): 'system' | 'night' | 'day' => {
    try {
      const v = localStorage.getItem('fb-theme');
      return v === 'night' || v === 'day' ? v : 'system';
    } catch {
      return 'system';
    }
  })(),
});

export const home = $state({ data: null as Home | null, error: null as string | null });

let key = 0;
let undoTimer: ReturnType<typeof setTimeout> | undefined;
let toastTimer: ReturnType<typeof setTimeout> | undefined;

export function isAdvanced(): boolean {
  return session.user?.mode === 'advanced';
}

export function can(action: 'change' | 'apps' | 'owner'): boolean {
  const r = session.user?.role;
  if (action === 'owner' || action === 'change') return r === 'owner';
  return r === 'owner' || r === 'deployer';
}

export function reload() {
  ui.version++;
}

export function setTheme(v: 'system' | 'night' | 'day') {
  ui.theme = v;
  try {
    if (v === 'system') localStorage.removeItem('fb-theme');
    else localStorage.setItem('fb-theme', v);
  } catch {
    /* private mode */
  }
  if (v === 'system') document.documentElement.removeAttribute('data-theme');
  else document.documentElement.setAttribute('data-theme', v);
}

export function showToast(text: string) {
  const k = ++key;
  ui.toast = { key: k, text };
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => {
    if (ui.toast?.key === k) ui.toast = null;
  }, 7000);
}

export function offerUndo(u: UndoOffer) {
  ui.undo = { ...u, key: ++key };
  clearTimeout(undoTimer);
  undoTimer = setTimeout(() => (ui.undo = null), u.ttl * 1000);
}

export function dismissUndo() {
  clearTimeout(undoTimer);
  ui.undo = null;
}

export async function doUndo() {
  const u = ui.undo;
  if (!u) return;
  dismissUndo();
  try {
    await api.post('/undo', { id: u.id });
    reload();
  } catch (e) {
    showToast(errorText(e));
  }
}

export function errorText(e: unknown): string {
  if (e instanceof ApiError) {
    if (e.code === 'offline') return t('error.offline');
    return e.message || t('error.generic');
  }
  return t('error.generic');
}

/** Ask first, then run a change that has no Undo. */
export function confirmFirst(c: { title: string; text: string; button: string }, run: () => void) {
  ui.confirm = { ...c, run };
}

/** Run a change. The result may carry an Undo offer; an error becomes a message. */
export async function act<T = any>(run: () => Promise<Done<T>>): Promise<Done<T> | null> {
  try {
    const r = await run();
    if (r.undo) offerUndo(r.undo);
    else dismissUndo();
    reload();
    return r;
  } catch (e) {
    showToast(errorText(e));
    return null;
  }
}

export async function loadHome() {
  try {
    home.data = await api.get<Home>('/home');
    home.error = null;
  } catch (e) {
    home.error = errorText(e);
  }
}

export async function loadSession() {
  const s = await api.get('/session').catch(() => null);
  if (s) applySession(s);
  session.ready = true;
}

export function applySession(s: any) {
  session.authenticated = !!s.authenticated;
  session.needsSetup = !!s.needs_setup;
  session.demo = !!s.demo;
  session.user = s.user ?? null;
}

export async function setMode(mode: 'simple' | 'advanced') {
  if (!session.user) return;
  session.user.mode = mode;
  await api.put('/me/mode', { mode }).catch(() => {});
}

export async function signOut() {
  await api.post('/auth/logout').catch(() => {});
  session.authenticated = false;
  session.user = null;
  home.data = null;
  navigate('/', { replace: true });
}

setExpiredHandler(() => {
  session.authenticated = false;
  session.user = null;
  home.data = null;
});
