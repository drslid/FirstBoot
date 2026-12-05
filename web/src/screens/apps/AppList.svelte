<script lang="ts">
  import Boot from '../../lib/Boot.svelte';
  import Spark from '../../lib/Spark.svelte';
  import Icon from '../../lib/Icon.svelte';
  import DeploySheet from './DeploySheet.svelte';
  import { t } from '../../lib/i18n';
  import { mb } from '../../lib/format';
  import { resource } from '../../lib/resource.svelte';
  import { route, clearQuery } from '../../lib/router.svelte';
  import { can, isAdvanced, session } from '../../lib/store.svelte';
  import { warning } from '../../lib/kinds';
  import type { App } from '../../lib/types';

  const res = resource<{ apps: App[] }>(() => '/apps');
  const apps = $derived(res.data?.apps ?? []);
  const adv = $derived(isAdvanced());
  let deploy = $state(false);
  let source = $state('catalogue');

  $effect(() => {
    if (route.query.get('do') === 'deploy' && can('apps')) {
      source = route.query.get('source') ?? 'catalogue';
      deploy = true;
      clearQuery();
    }
  });

  const TAG = { ok: '[ OK ]', run: '[ .. ]', warn: '[WARN]', fail: '[FAIL]', skip: '[SKIP]' } as const;
</script>

<div class="pagehead">
  <div>
    <h1 class="h1">{t('apps.title')}</h1>
    <p class="lede">{t('apps.lede')}</p>
  </div>
  {#if can('apps')}
    <div class="push"><button type="button" class="btn primary" onclick={() => ((source = 'catalogue'), (deploy = true))}><Icon name="plus" />{t('apps.deploy')}</button></div>
  {/if}
</div>
{#if session.user?.role === 'deployer'}<p class="notice mb-4">{t('apps.deployer_note', { apps: session.user.grants.join(', ') })}</p>{/if}

{#if res.loading}
  <div class="panel"><span class="sk h-[180px]" aria-hidden="true"></span></div>
{:else if apps.length === 0}
  <section class="panel">
    <div class="empty">
      <b>{t('apps.empty_title')}</b>
      {t('apps.empty_text')}
      <div class="btns justify-center mt-4">
        {#if can('apps')}
          {#if can('owner')}<button type="button" class="btn primary" onclick={() => ((source = 'compose'), (deploy = true))}>{t('apps.empty_compose')}</button>{/if}
          <button type="button" class="btn" onclick={() => ((source = 'catalogue'), (deploy = true))}>{t('apps.empty_template')}</button>
        {/if}
      </div>
      <p class="hint mt-3">{t('apps.empty_push')} <span class="mono">{t('apps.empty_push_hint')}</span></p>
    </div>
  </section>
{:else}
  <section class="panel only-wide" aria-label={t('apps.title')}>
    <table class="tbl rows">
      <thead>
        <tr>
          <th>{t('apps.col_name')}</th><th>{t('apps.col_state')}</th><th>{t('apps.col_access')}</th>
          {#if adv}<th>{t('apps.col_image')}</th><th class="r">{t('apps.col_cpu')}</th>{/if}
          <th class="r">{t('apps.col_memory')}</th><th>{t('apps.col_activity')}</th><th></th>
        </tr>
      </thead>
      <tbody>
        {#each apps as a (a.name)}
          <tr>
            <td class="name">
              <a href="/apps/{a.name}"><b>{a.name}</b></a>
              <small>{a.domain ?? t('apps.vpn')}</small>
              {#each a.warnings as w (w.kind)}<span class="warnline">{warning(w).msg}</span>{/each}
            </td>
            <td class="t fit"><span class="tag tag-{a.state}">{TAG[a.state]}</span></td>
            <td class="t fit"><span class="chip" class:sig={a.exposure === 'public'} class:ok={a.exposure === 'vpn'}>{a.exposure === 'public' ? t('apps.public') : t('apps.vpn')}</span>{#if a.update}{' '}<span class="chip warn">{t('apps.update_available', { tag: a.update.tag })}</span>{/if}</td>
            {#if adv}<td class="t sub fit">{a.image.split('/').pop()}:{a.tag}</td><td class="r num fit">{a.cpu_pct.toFixed(1)} %</td>{/if}
            <td class="r num fit">{mb(a.mem_mb)}</td>
            <td class="spk fit"><Spark data={a.spark} marker={a.marker} label={t('apps.activity_label', { name: a.name })} /></td>
            <td class="r fit"><a class="iconbtn bare" href="/apps/{a.name}" aria-label={t('common.open') + ' ' + a.name}><Icon name="chevron" /></a></td>
          </tr>
        {/each}
      </tbody>
    </table>
  </section>
  <section class="panel tight boots only-narrow" aria-label={t('apps.title')}>
    {#each apps as a (a.name)}
      <Boot state={a.state} evidence={mb(a.mem_mb)}>
        <a href="/apps/{a.name}">{a.name}</a>
        <em>· {a.domain ?? t('apps.vpn')}{a.update ? ` · ${t('apps.update_available', { tag: a.update.tag })}` : ''}</em>
      </Boot>
    {/each}
  </section>
{/if}
{#if res.error}<p class="err mt-4" role="alert">{res.error}</p>{/if}

<DeploySheet bind:open={deploy} bind:source />
