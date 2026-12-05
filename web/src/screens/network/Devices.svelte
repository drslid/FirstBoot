<script lang="ts">
  import Icon from '../../lib/Icon.svelte';
  import Spark from '../../lib/Spark.svelte';
  import Sheet from '../../lib/Sheet.svelte';
  import Help from '../../lib/Help.svelte';
  import Seg from '../../lib/Seg.svelte';
  import Boot from '../../lib/Boot.svelte';
  import { api } from '../../lib/api';
  import { t } from '../../lib/i18n';
  import { ago, bytes, left } from '../../lib/format';
  import { resource } from '../../lib/resource.svelte';
  import { route, clearQuery } from '../../lib/router.svelte';
  import { act, confirmFirst, can, errorText, isAdvanced, showToast } from '../../lib/store.svelte';
  import type { Device } from '../../lib/types';
  import DeviceActivity from './DeviceActivity.svelte';

  const res = resource<{ devices: Device[] }>(() => '/network/devices', { poll: 15000 });
  const devices = $derived(res.data?.devices ?? []);
  const owner = $derived(can('owner'));
  const adv = $derived(isAdvanced());

  let adding = $state(false);
  let created = $state<{ device: Device; config: string; qr_svg: string; filename: string } | null>(null);
  let showFile = $state(false);
  let detail = $state<Device | null>(null);
  let detailOpen = $state(false);
  let busy = $state(false);
  let error = $state('');
  let form = $state({ name: '', owner: '', group: 'default', tunnel: 'split', guest: 'none' });

  $effect(() => {
    if (route.query.get('do') === 'add-device' && owner) {
      openAdd();
      clearQuery();
    }
  });

  function openAdd() {
    form = { name: '', owner: '', group: 'default', tunnel: 'split', guest: 'none' };
    created = null;
    showFile = false;
    error = '';
    adding = true;
  }

  function icon(d: Device): string {
    if (d.guest_ends_at) return 'guest';
    if (/tablet|ipad/i.test(d.name)) return 'tablet';
    if (/laptop|mac|pc|computer/i.test(d.name)) return 'laptop';
    return 'phone';
  }

  async function create(e: Event) {
    e.preventDefault();
    busy = true;
    error = '';
    try {
      const r = await act(() =>
        api.post('/network/devices', { name: form.name, owner: form.owner || undefined, group: form.group, tunnel: form.tunnel, guest_hours: form.guest === 'none' ? undefined : Number(form.guest) }),
      );
      if (r) created = r.data;
    } catch (err) {
      error = errorText(err);
    } finally {
      busy = false;
    }
  }

  function download() {
    if (!created) return;
    const blob = new Blob([created.config], { type: 'text/plain' });
    const a = document.createElement('a');
    a.href = URL.createObjectURL(blob);
    a.download = created.filename;
    a.click();
    URL.revokeObjectURL(a.href);
  }

  const qrSrc = $derived(created ? 'data:image/svg+xml;utf8,' + encodeURIComponent(created.qr_svg) : '');

  function revoke(d: Device) {
    confirmFirst({ title: t('dev.revoke_title', { name: d.name }), text: t('dev.revoke_text', { name: d.name }), button: t('dev.revoke') }, () => void act(() => api.post(`/network/devices/${d.id}/revoke`)));
  }

  function openDetail(d: Device) {
    detail = d;
    detailOpen = true;
  }

  const seen = (d: Device) => (d.last_handshake ? ago(d.last_handshake) : t('dev.never'));
</script>

<div class="pagehead !mt-0">
  <h2 class="h2">{t('net.tab_devices')}</h2>
  {#if owner}<div class="push"><button type="button" class="btn primary" onclick={openAdd}><Icon name="plus" />{t('dev.add')}</button></div>{/if}
</div>

{#if res.loading}
  <div class="panel"><span class="sk h-[200px]" aria-hidden="true"></span></div>
{:else if devices.length === 0}
  <div class="panel"><div class="empty"><b>{t('dev.empty_title')}</b>{t('dev.empty_text')}</div></div>
{:else}
  <section class="panel only-wide" aria-label={t('net.tab_devices')}>
    <table class="tbl rows">
      <thead>
        <tr><th>{t('dev.col_name')}</th><th>{t('dev.col_address')}</th><th>{t('dev.col_seen')}</th><th class="r">{t('dev.col_traffic')}</th><th>{t('dev.col_activity')}</th><th></th></tr>
      </thead>
      <tbody>
        {#each devices as d (d.id)}
          <tr>
            <td class="name">
              <span class="flex items-center gap-2.5"><Icon name={icon(d)} /><span><b>{d.name}</b><small>{d.owner}{d.owner ? ' · ' : ''}{d.tunnel === 'full' ? t('dev.full_tunnel') : t('dev.split_tunnel')}</small></span></span>
              {#if d.guest_ends_at}<span class="warnline ml-[28px]">{t('dev.guest_ends', { left: left(d.guest_ends_at) })}</span>{/if}
            </td>
            <td class="t mono fit">{d.address}</td>
            <td class="t fit"><span class="dot" class:on={d.online}></span><span class="num" class:muted={!d.online}>{d.online ? t('dev.online') : seen(d)}</span></td>
            <td class="r num fit">{bytes(d.rx_bytes + d.tx_bytes)}{#if adv}<small class="block muted">↓ {bytes(d.rx_bytes)} ↑ {bytes(d.tx_bytes)}</small>{/if}</td>
            <td class="spk fit"><Spark data={d.spark} label={t('dev.col_activity')} /></td>
            <td class="r fit">
              <button type="button" class="btn sm" data-activity={d.id} onclick={() => openDetail(d)} aria-label={t('dev.details_label', { name: d.name })}>{t('dev.details')}</button>
              {#if owner}<button type="button" class="btn sm danger" onclick={() => revoke(d)} aria-label={t('dev.revoke_label', { name: d.name })}>{t('dev.revoke')}</button>{/if}
            </td>
          </tr>
        {/each}
      </tbody>
    </table>
  </section>

  <ul class="rowlist panel only-narrow" aria-label={t('net.tab_devices')}>
    {#each devices as d (d.id)}
      <li class="!block">
        <div class="flex items-center gap-2.5">
          <Icon name={icon(d)} />
          <div class="fill min-w-0"><b>{d.name}</b><span class="sub">{d.address}</span></div>
          <span class="end"><span class="dot !mr-0" class:on={d.online}></span><span class="num text-[13px]" class:muted={!d.online}>{d.online ? t('dev.online') : seen(d)}</span></span>
        </div>
        {#if d.guest_ends_at}<span class="warnline ml-[28px]">{t('dev.guest_ends', { left: left(d.guest_ends_at) })}</span>{/if}
        <div class="flex items-center gap-2 mt-2 ml-[28px]">
          <span class="num muted text-[13px]">{bytes(d.rx_bytes + d.tx_bytes)}</span>
          <span class="push ml-auto btns">
            <button type="button" class="btn sm" data-activity={d.id} onclick={() => openDetail(d)} aria-label={t('dev.details_label', { name: d.name })}>{t('dev.details')}</button>
            {#if owner}<button type="button" class="btn sm danger" onclick={() => revoke(d)} aria-label={t('dev.revoke_label', { name: d.name })}>{t('dev.revoke')}</button>{/if}
          </span>
        </div>
      </li>
    {/each}
  </ul>
{/if}
{#if res.error}<p class="err mt-4" role="alert">{res.error}</p>{/if}

<Sheet bind:open={adding} focus="#dv-name" title={created ? t('dev.created_title', { name: created.device.name }) : t('dev.new_title')}>
  {#if created}
    <p class="hint mb-3 text-center">{t('dev.scan')}</p>
    <img class="qr" src={qrSrc} alt={t('dev.qr_alt')} width="220" height="220" />
    <p class="notice mt-4">{t('dev.once')} {t('dev.addr', { address: created.device.address })}</p>
    <div class="btns mt-3">
      <button type="button" class="btn" onclick={download}><Icon name="download" />{t('dev.file')}</button>
      <button type="button" class="btn quiet" aria-expanded={showFile} onclick={() => (showFile = !showFile)}>{t('dev.show_file')}</button>
    </div>
    {#if showFile}<pre class="config mt-3">{created.config}</pre>{/if}
  {:else}
    <form id="dev-form" onsubmit={create}>
      <div class="field">
        <label for="dv-name">{t('dev.name')}</label>
        <input id="dv-name" class="input" bind:value={form.name} maxlength="60" autocomplete="off" required />
        <span class="hint">{t('dev.name_hint')}</span>
      </div>
      <div class="field">
        <label for="dv-owner">{t('dev.owner')}</label>
        <input id="dv-owner" class="input" bind:value={form.owner} maxlength="60" autocomplete="off" />
      </div>
      <div class="field">
        <label for="dv-group">{t('dev.group')}</label>
        <select id="dv-group" class="select" bind:value={form.group}>
          <option value="default">{t('dev.group.default')}</option>
          <option value="kids">{t('dev.group.kids')}</option>
          <option value="guests">{t('dev.group.guests')}</option>
        </select>
      </div>
      <div class="field">
        <span class="lbl">{t('dev.tunnel')} <Help text={t('dev.tunnel_help')} /></span>
        <Seg label={t('dev.tunnel')} value={form.tunnel} onchange={(v) => (form.tunnel = v)} options={[{ value: 'split', label: t('dev.tunnel.split') }, { value: 'full', label: t('dev.tunnel.full') }]} />
      </div>
      <div class="field">
        <label for="dv-guest">{t('dev.guest_access')}</label>
        <select id="dv-guest" class="select" bind:value={form.guest}>
          <option value="none">{t('dev.guest.none')}</option>
          <option value="24">{t('dev.guest.24')}</option>
          <option value="168">{t('dev.guest.168')}</option>
        </select>
        <span class="hint">{t('dev.guest_hint')}</span>
      </div>
      <p class="notice">{t('dev.notice', { days: 30 })}</p>
      {#if error}<div class="boots mt-3" role="alert"><Boot state="fail">{error}</Boot></div>{/if}
    </form>
  {/if}
  {#snippet footer()}
    {#if created}
      <button type="button" class="btn primary" onclick={() => (adding = false)}>{t('dev.done')}</button>
    {:else}
      <button type="button" class="btn quiet" onclick={() => (adding = false)}>{t('common.cancel')}</button>
      <button type="submit" form="dev-form" class="btn primary" disabled={busy}>{t('dev.create')}</button>
    {/if}
  {/snippet}
</Sheet>

<Sheet bind:open={detailOpen} title={detail ? t('act.title', { name: detail.name }) : ''} wide>
  {#if detail}<DeviceActivity device={detail} />{/if}
</Sheet>
