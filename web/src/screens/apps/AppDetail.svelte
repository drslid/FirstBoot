<script lang="ts">
  import Boot from '../../lib/Boot.svelte';
  import Icon from '../../lib/Icon.svelte';
  import Spark from '../../lib/Spark.svelte';
  import Switch from '../../lib/Switch.svelte';
  import { api } from '../../lib/api';
  import { t } from '../../lib/i18n';
  import { clock, left, mb, nowSec } from '../../lib/format';
  import { resource } from '../../lib/resource.svelte';
  import { act, can, isAdvanced, session } from '../../lib/store.svelte';
  import { step, warning } from '../../lib/kinds';
  import type { App } from '../../lib/types';

  let { name }: { name: string } = $props();

  const res = resource<App>(() => `/apps/${name}`);
  const logs = resource<{ lines: { at: number; level: string; text: string }[] }>(() => `/apps/${name}/logs?lines=120`);
  const a = $derived(res.data);
  const adv = $derived(isAdvanced());
  let follow = $state(false);
  let steps = $state<{ state: any; kind: string; params: any; evidence?: string }[]>([]);

  const mine = $derived(session.user?.role === 'owner' || (session.user?.role === 'deployer' && (session.user.grants.includes(name) || session.user.grants.includes('*'))));
  const owner = $derived(can('owner'));

  $effect(() => {
    if (!follow) return;
    const id = setInterval(() => logs.reload(), 3000);
    return () => clearInterval(id);
  });

  async function verb(v: string) {
    const r = await act(() => api.post(`/apps/${name}/${v}`));
    if (r?.data?.steps) steps = r.data.steps;
  }

  function age(since: number): string {
    return left(nowSec() + (nowSec() - since));
  }
</script>

<div class="pagehead">
  <div>
    <a class="btn link sm mb-2 -ml-2.5" href="/apps"><Icon name="chevron-left" size="sm" />{t('apps.back')}</a>
    <h1 class="h1 mono">{name}</h1>
    {#if a}<p class="lede">{a.domain ?? t('apps.vpn')}</p>{/if}
  </div>
</div>

{#if res.loading}
  <div class="panel"><span class="sk h-[200px]" aria-hidden="true"></span></div>
{:else if !a}
  <div class="panel"><div class="empty"><b>{t('apps.not_found')}</b><a class="btn mt-3" href="/apps">{t('apps.back')}</a></div></div>
{:else}
  <section class="panel tight boots" aria-labelledby="a-status">
    <h2 class="sr" id="a-status">{t('apps.status')}</h2>
    <Boot state={a.state} evidence={mb(a.mem_mb)}>{t('apps.running_since', { for: age(a.started_at) })}</Boot>
    {#each a.warnings as w (w.kind)}
      {@const l = warning(w)}
      <Boot state="warn">{l.msg}{#if l.why}{' '}<em>· {l.why}</em>{/if}</Boot>
    {/each}
    {#if a.update}
      <Boot state="warn" evidence={a.update.tag}>
        {t('apps.update_available', { tag: a.update.tag })}
        {#snippet action()}
          {#if mine}<button type="button" class="btn primary" onclick={() => verb('update')}>{t('apps.update_to', { tag: a.update?.tag ?? '' })}</button>{/if}
        {/snippet}
      </Boot>
    {/if}
  </section>

  <div class="cols even">
    <section class="panel" aria-labelledby="a-access">
      <h2 class="h2" id="a-access">{t('apps.col_access')}</h2>
      <ul class="rowlist">
        <li>
          <div class="fill"><b>{t('apps.expose')}</b><span class="hint">{t('apps.expose_hint')}</span></div>
          <div class="end"><Switch checked={a.exposure === 'public'} label={a.exposure === 'public' ? t('common.on') : t('common.off')} disabled={!owner} onchange={(v) => verb(v ? 'expose' : 'hide')} /></div>
        </li>
        <li>
          <div class="fill"><b>{t('apps.public_name')}</b><span class="sub">{a.domain ?? t('apps.no_name')}</span></div>
          {#if a.cert}<div class="end"><span class="chip ok">{t('apps.certificate_until', { left: left(a.cert.expires_at) })}</span></div>{/if}
        </li>
      </ul>
    </section>

    <section class="panel" aria-labelledby="a-use">
      <h2 class="h2" id="a-use">{t('apps.memory')} <small class="num">{t('apps.memory_of', { mb: a.mem_mb ?? 0, limit: a.mem_limit_mb })}</small></h2>
      <div class="bar" role="img" aria-label={t('apps.memory_of', { mb: a.mem_mb ?? 0, limit: a.mem_limit_mb })}><i class="bg-signal" style:width="{((a.mem_mb ?? 0) / a.mem_limit_mb) * 100}%"></i></div>
      <h3 class="h2 mt-5 mb-2">{t('apps.activity')}</h3>
      <Spark data={a.spark} marker={a.marker} label={t('apps.activity_label', { name })} />
    </section>
  </div>

  {#if mine}
    <div class="btns mt-4">
      <button type="button" class="btn" onclick={() => verb('restart')}><Icon name="refresh" />{t('apps.restart')}</button>
      {#if a.can_rollback}<button type="button" class="btn" onclick={() => verb('rollback')}><Icon name="rollback" />{t('apps.rollback')}</button>{/if}
      {#if a.update}<button type="button" class="btn" onclick={() => verb('update')}><Icon name="upload" />{t('apps.update')}</button>{/if}
    </div>
  {/if}

  {#if steps.length}
    <section class="panel tight boots mt-4" aria-labelledby="a-steps">
      <h2 class="h2 pt-3" id="a-steps">{t('apps.steps')}</h2>
      {#each steps as s, i (i)}
        {@const l = step(s)}
        <Boot state={s.state} evidence={s.evidence}>{l.msg}{#if l.why}{' '}<em>· {l.why}</em>{/if}</Boot>
      {/each}
    </section>
  {/if}

  {#if adv}
    <section class="panel mt-4" aria-labelledby="a-det">
      <h2 class="h2" id="a-det">{t('apps.details')}</h2>
      <table class="tbl rows">
        <tbody>
          <tr><td class="muted">{t('apps.image')}</td><td class="mono r">{a.image}</td></tr>
          <tr><td class="muted">{t('apps.version')}</td><td class="mono r">{a.tag}</td></tr>
          <tr><td class="muted">{t('apps.digest')}</td><td class="mono r break-all">{a.digest}</td></tr>
          <tr><td class="muted">{t('apps.source')}</td><td class="r">{t('apps.source.' + a.source)}</td></tr>
          <tr><td class="muted">{t('apps.col_cpu')}</td><td class="mono r">{a.cpu_pct.toFixed(1)} %</td></tr>
        </tbody>
      </table>
    </section>
  {/if}

  <section class="section" aria-labelledby="a-logs">
    <div class="h2 mb-2.5" id="a-logs">{t('apps.logs')}{#if follow}<span class="cur small live" aria-hidden="true"></span>{/if}
      <span class="push ml-auto"><Switch checked={follow} label={t('apps.logs_follow')} onchange={(v) => (follow = v)} /></span>
    </div>
    <!-- svelte-ignore a11y_no_noninteractive_tabindex -->
    <div class="logbox" tabindex="0" role="log" aria-label={t('apps.logs')}>
      {#each logs.data?.lines ?? [] as l, i (i)}<div class:w={l.level === 'warn'}>{clock(l.at)}  {l.text}</div>{:else}{t('apps.logs_empty')}{/each}
    </div>
    <p class="hint mt-2">{t('apps.logs_note')}</p>
  </section>
{/if}
