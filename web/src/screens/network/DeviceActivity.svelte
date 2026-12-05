<script lang="ts">
  import Boot from '../../lib/Boot.svelte';
  import { api } from '../../lib/api';
  import { t } from '../../lib/i18n';
  import { ago, bytes, clock, day, dayTime, num } from '../../lib/format';
  import { resource } from '../../lib/resource.svelte';
  import { act, can } from '../../lib/store.svelte';
  import type { Device } from '../../lib/types';

  let { device }: { device: Device } = $props();

  interface Activity {
    device: Device;
    queries: number;
    blocked: number;
    sessions: { from: number; to: number | null; bytes: number }[];
    traffic_days: { day: number; rx: number; tx: number }[];
    top_domains: { domain: string; count: number }[];
    top_blocked: { domain: string; count: number }[];
    new_domains: { domain: string; first_seen: number }[];
    first_query: number | null;
    last_query: number | null;
    bypass_dns: boolean;
  }

  const res = resource<Activity>(() => `/network/devices/${device.id}/activity`);
  const a = $derived(res.data);
  const maxDay = $derived(Math.max(1, ...(a?.traffic_days.map((d) => d.rx + d.tx) ?? [1])));
  // svelte-ignore state_referenced_locally
  let level = $state(device.level);

  async function setLevel(v: string) {
    level = v as Device['level'];
    await act(() => api.put(`/network/devices/${device.id}/level`, { level: v }));
  }

  const dur = (s: number, e: number | null) => {
    const m = Math.round(((e ?? Date.now() / 1000) - s) / 60);
    return m >= 60 ? `${Math.floor(m / 60)} h ${String(m % 60).padStart(2, '0')} min` : `${m} min`;
  };
</script>

{#if !a}
  <span class="sk h-[240px]" aria-hidden="true"></span>
{:else}
  <div class="boots">
    <Boot state={device.online ? 'ok' : 'skip'} evidence={device.address}>
      {device.name} <em>· {device.online ? t('dev.online') : ago(device.last_handshake)}</em>
    </Boot>
    {#if device.seen_from}
      <Boot state={device.seen_from.new_place ? 'warn' : 'ok'} evidence={device.seen_from.address}>
        {t('act.seen_from', { place: device.seen_from.new_place ? t('act.new_place') : device.seen_from.country })}
        {#if device.seen_from.new_place}<em>· {t('act.new_place_note')}</em>{/if}
      </Boot>
    {/if}
    {#if a.bypass_dns}<Boot state="warn">{t('act.bypass')} <em>· {t('act.bypass_note')}</em></Boot>{/if}
  </div>

  <div class="field mt-4">
    <label for="lvl">{t('act.level')}</label>
    <select id="lvl" class="select" value={level} disabled={!can('owner')} onchange={(e) => setLevel((e.currentTarget as HTMLSelectElement).value)}>
      <option value="off">{t('act.level.off')}</option>
      <option value="counters">{t('act.level.counters')}</option>
      <option value="domains">{t('act.level.domains')}</option>
    </select>
    <span class="hint">{t('act.level_hint')}</span>
  </div>

  <div class="stats !grid-cols-3 mb-5">
    <div class="stat"><b>{num(a.queries)}</b><span>{t('act.queries')}</span></div>
    <div class="stat"><b>{num(a.blocked)}</b><span>{t('act.blocked')}</span></div>
    <div class="stat"><b class="!text-[18px]">{ago(a.last_query)}</b><span>{t('act.last_query')}</span></div>
  </div>

  <h3 class="h2 mb-2">{t('act.traffic')}</h3>
  <div class="grid grid-cols-7 grid-rows-[72px] gap-1.5 items-end mb-1" role="img" aria-label={t('act.traffic')}>
    {#each a.traffic_days as d (d.day)}
      <div class="bg-signal rounded-sm min-h-[2px]" style:height="{Math.max(2, ((d.rx + d.tx) / maxDay) * 100)}%" title={`${day(d.day)} ${bytes(d.rx + d.tx)}`}></div>
    {/each}
  </div>
  <div class="grid grid-cols-7 gap-1.5 text-[11px] muted mb-5">{#each a.traffic_days as d (d.day)}<span class="text-center">{day(d.day)}</span>{/each}</div>

  <div class="cols even !mt-0">
    <div>
      <h3 class="h2 mb-2">{t('act.top_domains')}</h3>
      <ul class="rowlist">{#each a.top_domains as d (d.domain)}<li><span class="mono fill text-[13px]">{d.domain}</span><span class="num muted">{num(d.count)}</span></li>{:else}<li class="muted">{t('act.none')}</li>{/each}</ul>
    </div>
    <div>
      <h3 class="h2 mb-2">{t('act.top_blocked')}</h3>
      <ul class="rowlist">{#each a.top_blocked as d (d.domain)}<li><span class="mono fill text-[13px]">{d.domain}</span><span class="num muted">{num(d.count)}</span></li>{:else}<li class="muted">{t('act.none')}</li>{/each}</ul>
    </div>
  </div>

  <h3 class="h2 mt-5 mb-2">{t('act.new_domains')}</h3>
  <ul class="rowlist">{#each a.new_domains as d (d.domain)}<li><span class="mono fill text-[13px]">{d.domain}</span><span class="num muted">{clock(d.first_seen)}</span></li>{/each}</ul>

  <h3 class="h2 mt-5 mb-2">{t('act.sessions')}</h3>
  <ul class="rowlist">
    {#each a.sessions as s (s.from)}
      <li><span class="fill">{dayTime(s.from)}<span class="sub block">{s.to ? dur(s.from, s.to) : t('act.session_open')}</span></span><span class="num muted">{bytes(s.bytes)}</span></li>
    {/each}
  </ul>
{/if}
