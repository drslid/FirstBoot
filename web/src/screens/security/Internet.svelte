<script lang="ts">
  import Boot from '../../lib/Boot.svelte';
  import Help from '../../lib/Help.svelte';
  import Switch from '../../lib/Switch.svelte';
  import { api } from '../../lib/api';
  import { t, tn } from '../../lib/i18n';
  import { resource } from '../../lib/resource.svelte';
  import { act, can, isAdvanced } from '../../lib/store.svelte';
  import type { State } from '../../lib/types';

  interface Entry {
    id: string;
    name: string;
    port: number;
    proto: string;
    open: boolean;
    state: State;
    can_close: boolean;
    unexpected: boolean;
    why: string;
    protected_by: string[];
  }

  const res = resource<{ entries: Entry[] }>(() => '/security/exposure');
  const entries = $derived(res.data?.entries ?? []);
  const owner = $derived(can('owner'));
  const adv = $derived(isAdvanced());
  const openCount = $derived(entries.filter((e) => e.open).length);
  const bad = $derived(entries.filter((e) => e.open && e.unexpected).length);
</script>

<section aria-labelledby="i-h">
  <h2 class="h2 mb-2.5" id="i-h">{t('net.sees')} <Help text={t('net.sees_help')} /></h2>
  {#if res.loading}
    <div class="panel"><span class="sk h-[260px]" aria-hidden="true"></span></div>
  {:else}
    <div class="panel tight boots">
      <Boot state={bad ? 'fail' : 'ok'}>{bad ? tn('net.summary_bad', bad) : tn('net.summary_ok', openCount)}</Boot>
    </div>
    <div class="panel tight boots mt-3.5">
      {#each entries as e (e.id)}
        <Boot state={e.unexpected && e.open ? 'fail' : e.state} evidence={`${e.port}/${e.proto}`}>
          <b class="font-medium">{e.name}</b> <em>· {e.why}</em>
          <span class="block mt-1.5 text-[13px] muted">{t('net.protected')}: {e.protected_by.join(', ')}</span>
          {#snippet action()}
            <Switch
              checked={e.open}
              label={e.open ? t('net.open') : t('net.closed')}
              disabled={!owner || (e.open && !e.can_close)}
              onchange={(v) => act(() => api.post(`/security/exposure/${e.id}`, { open: v }))}
            />
          {/snippet}
        </Boot>
      {/each}
    </div>
    {#if adv}<p class="hint mt-2">{t('net.must_stay')}: {entries.filter((e) => !e.can_close).map((e) => e.name).join(', ')}.</p>{/if}
  {/if}
</section>
{#if res.error}<p class="err mt-4" role="alert">{res.error}</p>{/if}
