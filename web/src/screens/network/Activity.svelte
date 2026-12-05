<script lang="ts">
  import { untrack } from 'svelte';
  import Icon from '../../lib/Icon.svelte';
  import Seg from '../../lib/Seg.svelte';
  import { api } from '../../lib/api';
  import { t } from '../../lib/i18n';
  import { clock, num, pct } from '../../lib/format';
  import { resource } from '../../lib/resource.svelte';
  import { act, can, errorText, isAdvanced, showToast, ui } from '../../lib/store.svelte';
  import type { QueryRow } from '../../lib/types';

  interface Stats {
    total: number;
    blocked: number;
    ratio: number;
    avg_ms: number;
    series: { t: number; allowed: number; blocked: number }[];
    busiest_hours: number[];
    top_clients: { id: string; name: string; count: number; blocked: number }[];
    top_domains: { domain: string; count: number }[];
    top_blocked: { domain: string; count: number; list: string }[];
    top_upstreams: { name: string; count: number }[];
    per_list: { name: string; hits: number; enabled: boolean }[];
    new_domains_today: number;
  }

  let range = $state('24h');
  let device = $state('');
  let status = $state('');
  let kind = $state('');
  let text = $state('');
  let live = $state(true);

  const adv = $derived(isAdvanced());
  const owner = $derived(can('owner'));
  const stats = resource<Stats>(() => `/network/stats?range=${range}&device=${encodeURIComponent(device)}`, { poll: 30000 });
  const devices = resource<{ devices: { id: string; name: string }[] }>(() => '/network/devices');
  const s = $derived(stats.data);

  let rows = $state<QueryRow[]>([]);
  let fresh = $state<Set<number>>(new Set());
  let more = $state(false);
  let loadingRows = $state(true);
  let rowsError = $state('');

  const qs = $derived(
    new URLSearchParams({ device, status, q: text, type: kind }).toString(),
  );

  async function loadRows() {
    loadingRows = true;
    try {
      const r = await api.get<{ rows: QueryRow[]; has_more: boolean }>(`/network/queries?${qs}&limit=60`);
      rows = r.rows;
      more = r.has_more;
      rowsError = '';
    } catch (e) {
      rowsError = errorText(e);
    } finally {
      loadingRows = false;
    }
  }

  async function older() {
    const last = rows[rows.length - 1];
    if (!last) return;
    const r = await api.get<{ rows: QueryRow[]; has_more: boolean }>(`/network/queries?${qs}&limit=60&before=${last.id}`);
    rows = [...rows, ...r.rows];
    more = r.has_more;
  }

  $effect(() => {
    qs;
    ui.version;
    const timer = setTimeout(loadRows, text ? 200 : 0);
    return () => clearTimeout(timer);
  });

  // One server-sent-events stream follows the log while this screen is open.
  $effect(() => {
    if (!live || loadingRows) return;
    const after = untrack(() => rows[0]?.id ?? 0);
    const es = new EventSource(`/api/network/queries/stream?${qs}&after=${after}`);
    es.addEventListener('rows', (ev) => {
      const incoming: QueryRow[] = JSON.parse((ev as MessageEvent).data);
      if (!incoming.length) return;
      rows = [...incoming, ...rows].slice(0, 400);
      fresh = new Set(incoming.map((r) => r.id));
      setTimeout(() => (fresh = new Set()), 1500);
    });
    return () => es.close();
  });

  const STATUS = ['allowed', 'blocked', 'cached', 'rewritten', 'error'];
  const maxBar = $derived(Math.max(1, ...(s?.series.map((x) => x.allowed + x.blocked) ?? [1])));
  const bw = $derived(100 / (s?.series.length ?? 24));
  const maxHour = $derived(Math.max(1, ...(s?.busiest_hours ?? [1])));

  const axis = $derived.by(() => {
    if (!s || !s.series.length) return ['', ''];
    const f = (e: number) => (range === '24h' ? clock(e) : new Date(e * 1000).toLocaleDateString('en-GB', { day: 'numeric', month: 'short' }));
    return [f(s.series[0].t), f(s.series[s.series.length - 1].t)];
  });

  function rule(kindName: 'allow' | 'deny', domain: string) {
    void act(() => api.post('/network/rules', { kind: kindName, domain }));
  }

  async function copy(domain: string) {
    try {
      await navigator.clipboard.writeText(domain);
    } catch {
      showToast(t('error.generic'));
    }
  }

  function exportCsv() {
    const head = 'time,device,domain,type,status,list,answer,upstream,ms';
    // A cell a spreadsheet would read as a formula gets a leading quote; the domains come from the network.
    const esc = (v: unknown) => {
      const s = String(v ?? '');
      return `"${(/^[=+\-@\t\r]/.test(s) ? `'${s}` : s).replace(/"/g, '""')}"`;
    };
    const body = rows.map((r) => [new Date(r.at * 1000).toISOString(), r.device_name, r.domain, r.type, r.status, r.list, r.answer, r.upstream, r.ms].map(esc).join(','));
    const a = document.createElement('a');
    a.href = URL.createObjectURL(new Blob([[head, ...body].join('\n')], { type: 'text/csv' }));
    a.download = 'firstboot-dns-log.csv';
    a.click();
    URL.revokeObjectURL(a.href);
  }

  const stColor = (st: string) => (st === 'blocked' ? 'tag-ok' : st === 'error' ? 'tag-fail' : st === 'rewritten' ? 'tag-run' : '');
</script>

<div class="flex flex-wrap gap-3 items-center mb-4">
  <Seg label={t('qa.range')} value={range} onchange={(v) => (range = v)} options={[{ value: '24h', label: t('qa.range_24h') }, { value: '7d', label: t('qa.range_7d') }, { value: '30d', label: t('qa.range_30d') }]} />
  <label class="sr" for="qa-dev">{t('qa.device')}</label>
  <select id="qa-dev" class="select sm !w-auto" bind:value={device}>
    <option value="">{t('qa.all_devices')}</option>
    {#each devices.data?.devices ?? [] as d (d.id)}<option value={d.id}>{d.name}</option>{/each}
  </select>
</div>

{#if !s}
  <div class="panel"><span class="sk h-[220px]" aria-hidden="true"></span></div>
{:else}
  <section class="panel" aria-label={t('qa.title')}>
    <div class="stats">
      <div class="stat"><b>{num(s.total)}</b><span>{t('qa.total')}</span></div>
      <div class="stat"><b>{num(s.blocked)}</b><span>{t('qa.blocked')} · {t('qa.blocked_sub', { pct: pct(s.ratio) })}</span></div>
      <div class="stat"><b>{s.avg_ms.toLocaleString('en')} ms</b><span>{t('qa.avg')}</span></div>
      <div class="stat"><b>{s.new_domains_today}</b><span>{t('qa.new')}</span></div>
    </div>
    <h2 class="h2 mt-5 mb-2">{t('qa.chart')}</h2>
    <svg class="chart" viewBox="0 0 100 40" preserveAspectRatio="none" role="img" aria-label={t('qa.chart_alt', { total: num(s.total), blocked: num(s.blocked) })}>
      <line class="axis" x1="0" y1="39.5" x2="100" y2="39.5" />
      {#each s.series as p, i (p.t)}
        {@const ha = (p.allowed / maxBar) * 38}
        {@const hb = (p.blocked / maxBar) * 38}
        <rect class="a" x={i * bw + bw * 0.14} y={39 - ha - hb} width={bw * 0.72} height={ha} />
        <rect class="b" x={i * bw + bw * 0.14} y={39 - hb} width={bw * 0.72} height={hb} />
      {/each}
    </svg>
    <div class="axislbl"><span class="num">{axis[0]}</span><span class="legend !mt-0"><span><i class="bg-signal"></i>{t('qa.allowed')}</span><span><i class="bg-phosphor"></i>{t('qa.blocked_series')}</span></span><span class="num">{axis[1]}</span></div>
  </section>

  <div class="cols three">
    <section class="panel" aria-labelledby="q-clients">
      <h2 class="h2" id="q-clients">{t('qa.top_clients')}</h2>
      <div class="topbars">
        {#each s.top_clients as c (c.id)}
          <div class="rowb"><span>{c.name}</span><span class="num muted">{num(c.count)}</span><span class="bg"><i style:width="{(c.count / s.top_clients[0].count) * 100}%"></i></span></div>
        {/each}
      </div>
    </section>
    <section class="panel" aria-labelledby="q-domains">
      <h2 class="h2" id="q-domains">{t('qa.top_domains')}</h2>
      <div class="topbars">
        {#each s.top_domains as d (d.domain)}
          <div class="rowb"><span class="mono text-[13px]">{d.domain}</span><span class="num muted">{num(d.count)}</span><span class="bg"><i style:width="{(d.count / s.top_domains[0].count) * 100}%"></i></span></div>
        {/each}
      </div>
    </section>
    <section class="panel" aria-labelledby="q-blocked">
      <h2 class="h2" id="q-blocked">{t('qa.top_blocked')}</h2>
      <div class="topbars">
        {#each s.top_blocked as d (d.domain)}
          <div class="rowb"><span class="mono text-[13px]">{d.domain}</span><span class="num muted">{num(d.count)}</span><span class="bg"><i class="bl" style:width="{(d.count / s.top_blocked[0].count) * 100}%"></i></span></div>
        {/each}
      </div>
    </section>
    {#if adv}
      <section class="panel" aria-labelledby="q-lists">
        <h2 class="h2" id="q-lists">{t('qa.per_list')}</h2>
        <ul class="rowlist">
          {#each s.per_list as l (l.name)}
            <li><span class="fill">{l.name}</span><span class="num muted">{l.hits ? num(l.hits) : t('qa.per_list_dead')}</span></li>
          {/each}
        </ul>
        <h2 class="h2 mt-4 mb-2">{t('qa.top_upstreams')}</h2>
        <ul class="rowlist">{#each s.top_upstreams as u (u.name)}<li><span class="fill">{u.name}</span><span class="num muted">{num(u.count)}</span></li>{/each}</ul>
      </section>
    {/if}
  </div>
  {#if adv}
    <section class="panel mt-[18px]" aria-labelledby="q-hours">
      <h2 class="h2" id="q-hours">{t('qa.busiest')}</h2>
      <div class="grid grid-cols-24 grid-rows-[56px] gap-[3px] items-end mt-3" role="img" aria-label={t('qa.busiest')}>
        {#each s.busiest_hours as h, i (i)}<div class="bg-signal rounded-[2px] min-h-[2px]" style:height="{(h / maxHour) * 100}%"></div>{/each}
      </div>
      <div class="axislbl"><span class="num">00</span><span class="num">12</span><span class="num">23</span></div>
    </section>
  {/if}
{/if}

<section class="section" aria-labelledby="q-log">
  <div class="h2 mb-2.5" id="q-log">
    {t('qa.live')}
    {#if live}<span class="cur small live" aria-hidden="true"></span>{/if}
    <small>{live ? t('qa.live_on') : t('qa.live_off')} · {t('qa.count', { n: rows.length })}</small>
    <span class="push ml-auto btns">
      <button type="button" class="btn sm" onclick={() => (live = !live)} aria-pressed={live}><Icon name={live ? 'pause' : 'play'} />{live ? t('qa.live_off') : t('qa.live_on')}</button>
      <button type="button" class="btn sm" onclick={exportCsv}><Icon name="download" />{t('qa.export')}</button>
    </span>
  </div>
  <div class="flex flex-wrap gap-2 mb-3">
    <label class="sr" for="f-status">{t('qa.filter_status')}</label>
    <select id="f-status" class="select sm !w-auto" bind:value={status}>
      <option value="">{t('qa.filter_status')}: {t('qa.filter_all')}</option>
      {#each STATUS as st (st)}<option value={st}>{t('qa.status.' + st)}</option>{/each}
    </select>
    {#if adv}
      <label class="sr" for="f-type">{t('qa.filter_type')}</label>
      <select id="f-type" class="select sm !w-auto" bind:value={kind}>
        <option value="">{t('qa.filter_type')}: {t('qa.filter_all')}</option>
        {#each ['A', 'AAAA', 'HTTPS'] as k (k)}<option value={k}>{k}</option>{/each}
      </select>
    {/if}
    <label class="sr" for="f-text">{t('qa.search')}</label>
    <input id="f-text" class="input sm !w-auto flex-1 min-w-[160px] mono" type="search" placeholder={t('qa.search')} bind:value={text} spellcheck="false" autocapitalize="none" />
  </div>
  <div class="panel qlog" class:simple={!adv}>
    <div class="qrow head" aria-hidden="true">
      <span>{t('qa.col_time')}</span><span>{t('qa.col_device')}</span><span>{t('qa.col_site')}</span><span class="adv">{t('qa.col_type')}</span><span>{t('qa.col_status')}</span><span class="adv">{t('qa.col_answer')}</span><span class="adv ms">{t('qa.col_ms')}</span><span></span>
    </div>
    {#each rows as r (r.id)}
      <div class="qrow" class:fresh={fresh.has(r.id)}>
        <span class="num muted hide-narrow">{clock(r.at)}</span>
        <span class="hide-narrow truncate">{r.device_name}</span>
        <span class="dom">{r.domain}</span>
        <span class="mono muted adv hide-narrow">{r.type}</span>
        <span class="st {stColor(r.status)}">{t('qa.status.' + r.status)}</span>
        <span class="adv hide-narrow mono muted truncate text-[12px]">{r.list ?? r.answer}{r.upstream !== '-' ? ` · ${r.upstream.split(' ')[0]}` : ''}</span>
        <span class="adv hide-narrow num muted ms">{r.ms}</span>
        <span class="meta only-narrow">{clock(r.at)} · {r.device_name}</span>
        <span class="acts">
          {#if owner}
            {#if r.status === 'blocked'}
              <button type="button" class="btn sm link" onclick={() => rule('allow', r.domain)} aria-label={t('qa.allow_label', { domain: r.domain })}>{t('qa.allow')}</button>
            {:else if r.status !== 'rewritten'}
              <button type="button" class="btn sm link" onclick={() => rule('deny', r.domain)} aria-label={t('qa.block_label', { domain: r.domain })}>{t('qa.block')}</button>
            {/if}
          {/if}
          <button type="button" class="iconbtn bare !w-8 !h-8" onclick={() => copy(r.domain)} aria-label={t('qa.copy_label', { domain: r.domain })}><Icon name="copy" size="sm" /></button>
        </span>
      </div>
    {:else}
      <p class="empty">{loadingRows ? '' : t('qa.empty')}</p>
    {/each}
    {#if more}<div class="text-center pt-3"><button type="button" class="btn sm" onclick={older}>{t('qa.older')}</button></div>{/if}
  </div>
  {#if rowsError}<p class="err mt-2" role="alert">{rowsError}</p>{/if}
</section>
