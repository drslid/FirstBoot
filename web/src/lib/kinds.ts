import { t, tn } from './i18n';
import { ago, clock, dayTime, num } from './format';
import type { Attention } from './types';

/** The message of a boot line and its quieter second half, from a record the server sends. */
export interface Line {
  msg: string;
  why?: string;
}

const raw = (p: Record<string, any>): Line => ({ msg: String(p.message ?? ''), why: p.evidence ? String(p.evidence) : undefined });

export function attention(a: Attention): Line {
  const p = a.params;
  switch (a.kind) {
    case 'backup_failed':
      return { msg: t('attn.backup_failed', { target: p.target }), why: p.reason ? String(p.reason) : undefined };
    case 'updates_waiting':
      return { msg: tn('attn.updates', Number(p.count)), why: String(p.list) };
    case 'unexpected_port':
      return { msg: t('attn.unexpected_port', { port: p.port }), why: t('attn.unexpected_port.why') };
    case 'app_down':
      return { msg: t('attn.app_down', { name: p.name }) };
    default:
      return raw(p);
  }
}

export function evidence(a: Attention): string | null {
  if (a.at == null || a.at_kind === 'none') return null;
  return a.at_kind === 'since' ? t('attn.since', { time: clock(a.at) }) : clock(a.at);
}

/** One step of a deploy, an update or a rollback. */
export function step(s: { kind: string; params: Record<string, any> }): Line {
  const p = s.params ?? {};
  switch (s.kind) {
    case 'pull':
      return { msg: t('step.pull'), why: String(p.image ?? '') };
    case 'limits':
      return { msg: t('step.limits'), why: t('step.limits.why', { mb: p.mem }) };
    case 'start':
      return { msg: t('step.start') };
    case 'health':
      return { msg: t('step.health') };
    case 'certificate':
      return { msg: t('step.certificate', { domain: p.domain }) };
    case 'download':
      return { msg: t('step.download') };
    case 'up_to_date':
      return { msg: t('step.up_to_date') };
    case 'latest_tag':
      return { msg: t('warning.latest_tag'), why: t('warning.latest_tag.why') };
    case 'privileged':
      return { msg: t('warning.privileged'), why: t('warning.privileged.why') };
    default:
      return raw(p);
  }
}

export function warning(w: { kind: string; params: Record<string, any> }): Line {
  switch (w.kind) {
    case 'published_port':
      return { msg: t('warning.published_port', { port: w.params.port }), why: t('warning.published_port.why') };
    default:
      return step(w);
  }
}

export function finding(f: { kind: string; params: Record<string, any> }): Line {
  const p = f.params;
  switch (f.kind) {
    case 'published_port':
      return { msg: t('finding.published_port', { app: p.app, port: p.port }), why: t('finding.published_port.why') };
    case 'restore_test_old':
      return { msg: t('finding.restore_test_old', { days: p.days }), why: t('finding.restore_test_old.why') };
    case 'image_vulns':
      return { msg: t('finding.image_vulns', { app: p.app, n: p.count }), why: t('finding.image_vulns.why') };
    default:
      return raw(p);
  }
}

export function history(h: { kind: string; params: Record<string, any>; at: number }): Line {
  const p = h.params;
  if (h.kind === 'updated') return { msg: t('hist.updated', { name: p.name }), why: `${p.from} → ${p.to}` };
  if (h.kind === 'rolled_back') return { msg: t('hist.rolled_back', { name: p.name }), why: `${p.from} → ${p.to}` };
  return raw(p);
}

export { ago, dayTime, num };
