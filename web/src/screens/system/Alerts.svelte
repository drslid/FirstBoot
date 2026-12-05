<script lang="ts">
  import Boot from '../../lib/Boot.svelte';
  import { api } from '../../lib/api';
  import { t } from '../../lib/i18n';
  import { ago } from '../../lib/format';
  import { resource } from '../../lib/resource.svelte';
  import { act, can, showToast } from '../../lib/store.svelte';

  interface Alerts {
    channels: { id: string; kind: string; enabled: boolean; detail: string }[];
    quiet: { from: string; to: string };
    weekly: boolean;
    heartbeat: { host: string; last_ping_at: number; ok: boolean };
  }

  const res = resource<Alerts>(() => '/system/alerts');
  const owner = $derived(can('owner'));
  let from = $state('');
  let to = $state('');

  $effect(() => {
    if (res.data && !from) {
      from = res.data.quiet.from;
      to = res.data.quiet.to;
    }
  });

  async function test(id: string, name: string) {
    const r = await act(() => api.post(`/system/alerts/${id}/test`));
    if (r) showToast(t('alt.tested', { name }));
  }

  async function save(e: Event) {
    e.preventDefault();
    await act(() => api.put('/system/alerts/quiet', { from, to }));
  }
</script>

{#if !res.data}
  <div class="panel"><span class="sk h-[240px]" aria-hidden="true"></span></div>
{:else}
  {@const a = res.data}
  <section aria-labelledby="al-ch">
    <h2 class="h2 mb-2.5" id="al-ch">{t('alt.channels')}</h2>
    <div class="panel tight boots">
      {#each a.channels as c (c.id)}
        {@const name = t('alt.channel.' + c.id)}
        <Boot state={c.enabled ? 'ok' : 'skip'} evidence={c.enabled ? c.detail : t('alt.channel_off')}>
          {name}
          {#snippet action()}
            {#if owner && c.enabled}<button type="button" class="btn" aria-label={t('alt.test_label', { name })} onclick={() => test(c.id, name)}>{t('alt.test')}</button>{/if}
          {/snippet}
        </Boot>
      {/each}
    </div>
  </section>

  <div class="cols even">
    <section class="panel" aria-labelledby="al-q">
      <h2 class="h2" id="al-q">{t('alt.quiet')}</h2>
      <p class="hint mb-3">{t('alt.quiet_text')}</p>
      <form class="flex flex-wrap items-end gap-3" onsubmit={save}>
        <div class="field !mb-0"><label for="q-from">{t('alt.from')}</label><input id="q-from" class="input sm mono !w-[110px]" type="text" inputmode="numeric" pattern="([01][0-9]|2[0-3]):[0-5][0-9]" placeholder="22:00" maxlength="5" bind:value={from} disabled={!owner} required /></div>
        <div class="field !mb-0"><label for="q-to">{t('alt.to')}</label><input id="q-to" class="input sm mono !w-[110px]" type="text" inputmode="numeric" pattern="([01][0-9]|2[0-3]):[0-5][0-9]" placeholder="22:00" maxlength="5" bind:value={to} disabled={!owner} required /></div>
        {#if owner}<button type="submit" class="btn">{t('alt.save')}</button>{/if}
      </form>
      <p class="hint mt-4">{t('alt.weekly')}</p>
    </section>
    <section class="panel tight boots" aria-labelledby="al-hb">
      <h2 class="h2 pt-3" id="al-hb">{t('alt.heartbeat')}</h2>
      <Boot state={a.heartbeat.ok ? 'ok' : 'fail'} evidence={t('alt.heartbeat_last', { ago: ago(a.heartbeat.last_ping_at) })}>{a.heartbeat.host}</Boot>
      <p class="hint py-3">{t('alt.heartbeat_text')}</p>
    </section>
  </div>
{/if}
{#if res.error}<p class="err mt-4" role="alert">{res.error}</p>{/if}
