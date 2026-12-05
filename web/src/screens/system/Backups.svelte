<script lang="ts">
  import Boot from '../../lib/Boot.svelte';
  import Icon from '../../lib/Icon.svelte';
  import { api } from '../../lib/api';
  import { t } from '../../lib/i18n';
  import { ago } from '../../lib/format';
  import { resource } from '../../lib/resource.svelte';
  import { act, can, isAdvanced } from '../../lib/store.svelte';

  interface Target {
    id: string;
    name: string;
    kind: string;
    schedule: string;
    retention: string;
    last_run: { state: 'ok' | 'fail'; at: number; size_mb: number | null; reason: string | null } | null;
    last_test: { state: 'ok' | 'fail'; at: number } | null;
  }

  const res = resource<{ targets: Target[] }>(() => '/system/backups');
  const owner = $derived(can('owner'));
  const adv = $derived(isAdvanced());
</script>

<div class="flex flex-wrap items-center gap-3 mb-3.5">
  <h2 class="h2">{t('bak.title')}</h2>
  {#if owner}<span class="push ml-auto"><button type="button" class="btn primary" onclick={() => act(() => api.post('/system/backups/now', {}))}><Icon name="database" />{t('bak.now')}</button></span>{/if}
</div>

{#if res.loading}
  <div class="panel"><span class="sk h-[240px]" aria-hidden="true"></span></div>
{:else}
  <div class="stack">
    {#each res.data?.targets ?? [] as tg (tg.id)}
      <section class="panel tight boots" aria-label={tg.name}>
        {#if !tg.last_run}
          <Boot state="skip" evidence={t('bak.not_set')}>{tg.name}</Boot>
        {:else}
          <Boot state={tg.last_run.state} evidence={ago(tg.last_run.at)}>
            <b class="font-medium">{tg.name}</b>
            <em>· {tg.last_run.state === 'ok' ? (tg.last_run.size_mb ? t('bak.size', { mb: tg.last_run.size_mb }) : t('bak.last_ok')) : `${t('bak.last_fail')}: ${tg.last_run.reason}`}</em>
            {#snippet action()}
              {#if owner && tg.last_run?.state === 'fail'}<button type="button" class="btn primary" onclick={() => act(() => api.post('/system/backups/now', { target: tg.id }))}>{t('bak.retry')}</button>{/if}
            {/snippet}
          </Boot>
          <Boot state={tg.last_test ? tg.last_test.state : 'warn'} evidence={tg.last_test ? ago(tg.last_test.at) : null}>
            {tg.last_test ? (tg.last_test.state === 'ok' ? t('bak.restore_ok') : t('bak.restore_fail')) : t('bak.restore_none')}
            {#snippet action()}
              {#if owner}<button type="button" class="btn" aria-label={t('bak.test_label', { name: tg.name })} onclick={() => act(() => api.post(`/system/backups/${tg.id}/test`))}>{t('bak.test')}</button>{/if}
            {/snippet}
          </Boot>
          {#if adv}<p class="hint py-2.5">{t('bak.schedule')}: {tg.schedule} · {t('bak.retention', { what: tg.retention })}</p>{/if}
        {/if}
      </section>
    {/each}
  </div>
  <p class="notice mt-4"><b class="font-medium text-ink">{t('bak.key_title')}.</b> {t('bak.key_text')}</p>
{/if}
{#if res.error}<p class="err mt-4" role="alert">{res.error}</p>{/if}
