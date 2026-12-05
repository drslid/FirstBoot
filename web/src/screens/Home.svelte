<script lang="ts">
  import Boot from '../lib/Boot.svelte';
  import Spark from '../lib/Spark.svelte';
  import Icon from '../lib/Icon.svelte';
  import { api } from '../lib/api';
  import { t, tn } from '../lib/i18n';
  import { ago, agoLong, bytes, clock, mb, num, left } from '../lib/format';
  import { attention, evidence } from '../lib/kinds';
  import { navigate } from '../lib/router.svelte';
  import { act, home, isAdvanced, can } from '../lib/store.svelte';
  import type { Attention } from '../lib/types';

  const h = $derived(home.data);
  const adv = $derived(isAdvanced());

  const sentence = $derived.by(() => {
    if (!h) return '';
    const fails = h.attention.filter((a) => a.state === 'fail');
    if (fails.length) {
      const first = attention(fails[0]).msg;
      return fails.length === 1 ? t('home.problem.one', { what: first }) : t('home.problem.other', { n: fails.length, what: first });
    }
    const up = h.apps.filter((a) => a.state === 'ok').length;
    return t('home.ok', {
      apps: h.apps.length ? tn('home.apps_up', up) : t('home.no_apps'),
      backup: h.backup.last_at ? t('home.backup_ago', { ago: agoLong(h.backup.last_at) }) : t('home.no_backup'),
      updates: h.updates_waiting ? tn('home.updates', h.updates_waiting) : t('home.updates_none'),
    });
  });

  const online = $derived(h?.devices.filter((d) => d.online).length ?? 0);
  const marked = $derived(h?.apps.find((a) => a.marker));
  const mem = $derived(h?.memory);

  function run(a: Attention) {
    const id = a.action?.id;
    if (id === 'retry_backup') void act(() => api.post('/system/backups/now', { target: a.action?.target }));
    else if (id === 'review_updates') navigate('/system');
    else if (id === 'review_ports') navigate('/security');
    else if (id === 'open_app') navigate('/apps/' + a.action?.name);
  }
</script>

<h1 class="sentence" aria-live="polite">{sentence}{#if h}<span class="cur" aria-hidden="true"></span>{/if}</h1>
{#if h}
  <p class="since">
    {[t('home.checked', { ago: agoLong(h.checked_at) }), h.score != null ? t('home.score', { score: h.score }) : ''].filter(Boolean).join(' · ')}
  </p>

  <h2 class="sr" id="h-attn">{t('home.attention')}</h2>
  <section class="panel tight boots mt-[22px]" aria-labelledby="h-attn">
    {#each h.attention as a (a.id)}
      {@const l = attention(a)}
      <Boot state={a.state} evidence={evidence(a)}>
        {l.msg}{#if l.why}{' '}<em>· {l.why}</em>{/if}
        {#snippet action()}
          {#if a.action && can('owner')}
            <button type="button" class="btn" class:primary={a.action.id === 'retry_backup' || a.state === 'fail'} onclick={() => run(a)}>{t('action.' + a.action.id)}</button>
          {/if}
        {/snippet}
      </Boot>
    {:else}
      <Boot state="ok">{t('home.nothing')}</Boot>
    {/each}
  </section>

  {#if h.apps.length === 0}
    <section class="panel mt-[18px]">
      <div class="empty">
        <b>{t('home.empty_title')}</b>
        {t('home.empty_text')}
        <div class="btns justify-center mt-4">
          <a class="btn primary" href="/apps?do=deploy&source=compose">{t('home.empty_compose')}</a>
          <a class="btn" href="/apps?do=deploy&source=catalogue">{t('home.empty_template')}</a>
          <span class="chip">{t('home.empty_push_hint')}</span>
        </div>
      </div>
    </section>
  {:else}
    <div class="cols">
      <section class="panel" aria-labelledby="h-apps">
        <h2 class="h2" id="h-apps">{t('home.apps')} <small>{t('home.apps_sub', { running: h.apps.filter((a) => a.state === 'ok').length })}</small></h2>
        <table class="tbl only-wide">
          <thead class="sr"><tr><th>{t('apps.col_name')}</th><th>{t('apps.col_state')}</th><th>{t('apps.col_memory')}</th><th>{t('apps.col_activity')}</th></tr></thead>
          <tbody>
            {#each h.apps as a (a.name)}
              <tr>
                <td class="name"><a href="/apps/{a.name}"><b>{a.name}</b></a><small>{a.domain ?? t('home.vpn_only')}</small></td>
                <td class="t fit"><span class="tag tag-{a.state}">{a.state === 'ok' ? '[ OK ]' : a.state === 'warn' ? '[WARN]' : a.state === 'run' ? '[ .. ]' : '[FAIL]'}</span></td>
                <td class="r num fit">{mb(a.mem_mb)}</td>
                <td class="spk fit"><Spark data={a.spark} marker={a.marker} label={t('apps.activity_label', { name: a.name })} /></td>
              </tr>
            {/each}
          </tbody>
        </table>
        {#if marked?.marker}
          <p class="since only-wide mt-2">{t('home.marker', { name: marked.name, time: clock(Math.floor(Date.now() / 1000) - (23 - marked.marker.index) * 3600), pct: marked.marker.pct })}</p>
        {/if}
        <div class="boots only-narrow">
          {#each h.apps as a (a.name)}
            <Boot state={a.state}>
              <a href="/apps/{a.name}">{a.name}</a> <em>· {a.exposure === 'vpn' ? t('home.vpn_only') : mb(a.mem_mb)}</em>
            </Boot>
          {/each}
        </div>
      </section>

      <section class="panel" aria-labelledby="h-dev">
        <h2 class="h2" id="h-dev">{t('home.devices')} <small>{t('home.devices_sub', { on: online, all: h.devices.length })}</small></h2>
        <table class="tbl">
          <tbody>
            {#each h.devices as d (d.id)}
              <tr>
                <td class="name">
                  <span class="dot" class:on={d.online}></span>{d.name}
                  {#if d.guest_ends_at}<span class="warnline ml-[15px]">{t('home.guest_ends', { left: left(d.guest_ends_at) })}</span>{/if}
                </td>
                <td class="r num muted fit">{ago(d.last_handshake)}</td>
                <td class="r num fit">{bytes(d.bytes)}</td>
              </tr>
            {/each}
          </tbody>
        </table>
      </section>
    </div>
  {/if}

  {#if mem}
    <section class="panel mt-[18px]" aria-labelledby="h-mem">
      <h2 class="h2" id="h-mem">{t('home.memory')} <small class="num">{t('home.memory_sub', { used: num(mem.used_mb), total: num(mem.total_mb), stack: mem.stack_mb })}</small></h2>
      <div class="bar" role="img" aria-label={t('home.memory_sub', { used: num(mem.used_mb), total: num(mem.total_mb), stack: mem.stack_mb })}>
        <i class="bg-phosphor" style:width="{(mem.stack_mb / mem.total_mb) * 100}%"></i>
        <i class="bg-signal" style:width="{(mem.apps_mb / mem.total_mb) * 100}%"></i>
        <i class="bg-(--mem-sys)" style:width="{(mem.system_mb / mem.total_mb) * 100}%"></i>
      </div>
      <div class="legend">
        <span><i class="bg-phosphor"></i>{t('home.legend_stack')}</span>
        <span><i class="bg-signal"></i>{t('home.legend_apps')}</span>
        <span><i class="bg-(--mem-sys)"></i>{t('home.legend_system')}</span>
      </div>
    </section>
  {/if}

  {#if adv && h}
    <div class="cols even">
      <section class="panel tight boots" aria-labelledby="h-comp">
        <h2 class="h2 pt-3" id="h-comp">{t('home.components')} <small>{t('home.components_sub')}</small></h2>
        {#each h.components as c (c.name)}
          <Boot state={c.state} evidence={c.mem_mb != null ? mb(c.mem_mb) : null}>{c.name} {#if c.detail}<em>· {c.detail}</em>{/if}</Boot>
        {/each}
      </section>
      <div class="stack">
        {#if h.disk}
          <section class="panel" aria-labelledby="h-disk">
            <h2 class="h2" id="h-disk">{t('home.disk')} <small class="num">{t('home.disk_sub', { used: h.disk.used_gb, total: h.disk.total_gb })}</small></h2>
            <div class="bar" role="img" aria-label={t('home.disk_sub', { used: h.disk.used_gb, total: h.disk.total_gb })}><i class="bg-signal" style:width="{(h.disk.used_gb / h.disk.total_gb) * 100}%"></i></div>
          </section>
        {/if}
        <section class="panel tight boots" aria-labelledby="h-bk">
          <h2 class="h2 pt-3" id="h-bk">{t('home.backups')}</h2>
          <Boot state={h.backup.last_at ? 'ok' : 'warn'} evidence={ago(h.backup.last_at)}>{t('home.last_backup')}</Boot>
          <Boot state={h.backup.last_test_at ? 'ok' : 'warn'} evidence={ago(h.backup.last_test_at)}>{t('home.last_restore')}</Boot>
        </section>
      </div>
    </div>
  {/if}
{:else}
  <div class="mt-[22px] sk h-[96px]" aria-hidden="true"></div>
  {#if home.error}<p class="err mt-4" role="alert">{home.error}</p>{/if}
{/if}
