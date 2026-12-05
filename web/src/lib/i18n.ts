import { en } from './en';

type Params = Record<string, string | number>;

// Every UI string lives in a catalogue (en.ts). A translation is one more file with the same keys.
let catalogue: Record<string, string> = en;

export function useCatalogue(c: Record<string, string>) {
  catalogue = c;
}

export function t(key: string, params?: Params): string {
  const s = catalogue[key] ?? en[key];
  if (s === undefined) return key;
  return params ? s.replace(/\{(\w+)\}/g, (_, k: string) => String(params[k] ?? `{${k}}`)) : s;
}

/** Plural: picks `key.one` for 1 and `key.other` otherwise; `{n}` is filled in. */
export function tn(key: string, n: number, params: Params = {}): string {
  return t(`${key}.${n === 1 ? 'one' : 'other'}`, { ...params, n: n.toLocaleString('en').replace(/,/g, '\u202f') });
}
