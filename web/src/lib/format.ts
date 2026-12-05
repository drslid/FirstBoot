import { t, tn } from './i18n';

const NNBSP = '\u202f';

export function num(n: number | null | undefined): string {
  return n == null ? '–' : Math.round(n).toLocaleString('en').replace(/,/g, NNBSP);
}

export function mb(n: number | null | undefined): string {
  return n == null ? '–' : `${num(n)}\u00a0MB`;
}

export function bytes(n: number | null | undefined): string {
  if (n == null) return '–';
  if (n < 1000) return `${n}\u00a0B`;
  const units = ['kB', 'MB', 'GB', 'TB'];
  let v = n / 1000;
  let i = 0;
  while (v >= 1000 && i < units.length - 1) {
    v /= 1000;
    i++;
  }
  const shown = v >= 10 ? String(Math.round(v)) : v.toFixed(1).replace(/\.0$/, '');
  return `${shown}\u00a0${units[i]}`;
}

export function nowSec(): number {
  return Math.floor(Date.now() / 1000);
}

/** "12 s ago", "1 min ago", "5 h ago", "2 days ago". */
export function ago(epoch: number | null | undefined): string {
  if (epoch == null) return t('time.never');
  const s = Math.max(0, nowSec() - epoch);
  if (s < 60) return t('time.s_ago', { n: s });
  if (s < 3600) return t('time.min_ago', { n: Math.floor(s / 60) });
  if (s < 86400) return t('time.h_ago', { n: Math.floor(s / 3600) });
  return tn('time.days_ago', Math.floor(s / 86400));
}

/** "40 seconds ago", "2 hours ago": the long form for sentences. */
export function agoLong(epoch: number | null | undefined): string {
  if (epoch == null) return t('time.never');
  const s = Math.max(0, nowSec() - epoch);
  if (s < 60) return tn('time.seconds_ago', s);
  if (s < 3600) return tn('time.minutes_ago', Math.floor(s / 60));
  if (s < 86400) return tn('time.hours_ago', Math.floor(s / 3600));
  return tn('time.days_ago', Math.floor(s / 86400));
}

/** "3 h", "25 min", the time left until an epoch. */
export function left(epoch: number): string {
  const s = Math.max(0, epoch - nowSec());
  if (s < 3600) return t('time.min', { n: Math.max(1, Math.ceil(s / 60)) });
  if (s < 86400) return t('time.h', { n: Math.round(s / 3600) });
  return tn('time.days', Math.round(s / 86400));
}

export function clock(epoch: number | null | undefined): string {
  if (epoch == null) return '–';
  return new Date(epoch * 1000).toLocaleTimeString('en-GB', { hour: '2-digit', minute: '2-digit' });
}

export function day(epoch: number | null | undefined): string {
  if (epoch == null) return '–';
  return new Date(epoch * 1000).toLocaleDateString('en-GB', { day: 'numeric', month: 'short' });
}

export function dayTime(epoch: number | null | undefined): string {
  return epoch == null ? '–' : `${day(epoch)}, ${clock(epoch)}`;
}

export function uptime(s: number): string {
  const d = Math.floor(s / 86400);
  const h = Math.floor((s % 86400) / 3600);
  return d > 0 ? tn('time.up_days', d, { h }) : t('time.up_hours', { h });
}

export function pct(r: number): string {
  return `${(r * 100).toFixed(r < 0.1 ? 1 : 0)}\u00a0%`;
}
