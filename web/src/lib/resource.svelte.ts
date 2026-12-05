import { api } from './api';
import { errorText, ui } from './store.svelte';

/** Loads a JSON endpoint, reloads when the path or a change (`ui.version`) says so, optionally polls. */
export function resource<T>(path: () => string | null, opts: { poll?: number } = {}) {
  let data = $state<T | null>(null);
  let error = $state<string | null>(null);
  let loading = $state(true);
  let seq = 0;

  async function load() {
    const p = path();
    if (p === null) return;
    const mine = ++seq;
    try {
      const r = await api.get<T>(p);
      if (mine === seq) {
        data = r;
        error = null;
      }
    } catch (e) {
      if (mine === seq) error = errorText(e);
    } finally {
      if (mine === seq) loading = false;
    }
  }

  $effect(() => {
    path();
    ui.version;
    load();
  });

  $effect(() => {
    if (!opts.poll) return;
    const id = setInterval(() => {
      if (!document.hidden) load();
    }, opts.poll);
    return () => clearInterval(id);
  });

  return {
    get data() {
      return data;
    },
    get error() {
      return error;
    },
    get loading() {
      return loading;
    },
    reload: load,
  };
}
