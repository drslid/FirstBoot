<script lang="ts">
  import Help from '../../lib/Help.svelte';
  import Icon from '../../lib/Icon.svelte';
  import Boot from '../../lib/Boot.svelte';
  import { api } from '../../lib/api';
  import { t } from '../../lib/i18n';
  import { ago, left, num } from '../../lib/format';
  import { resource } from '../../lib/resource.svelte';
  import { act, can, errorText, isAdvanced } from '../../lib/store.svelte';

  interface Ban {
    address: string;
    reason: string;
    scenario: string;
    source: string;
    since: number;
    expires_at: number | null;
  }
  interface Trusted {
    address: string;
    reason: string;
    added_at: number;
    expires_at: number | null;
    yours: boolean;
  }

  const bans = resource<{ bans: Ban[]; community: { entries: number; hits_today: number } }>(() => '/security/blocked');
  const trusted = resource<{ trusted: Trusted[] }>(() => '/security/trusted');
  const owner = $derived(can('owner'));
  const adv = $derived(isAdvanced());

  let banAddress = $state('');
  let banMinutes = $state('1440');
  let banReason = $state('');
  let banError = $state('');
  let trustAddress = $state('');
  let trustReason = $state('');
  let trustDays = $state('');
  let trustError = $state('');

  async function ban(e: Event) {
    e.preventDefault();
    banError = '';
    const r = await act(() => api.post('/security/blocked', { address: banAddress, minutes: Number(banMinutes), reason: banReason || undefined }));
    if (r) banAddress = banReason = '';
    else banError = t('error.generic');
  }

  async function trust(e: Event) {
    e.preventDefault();
    trustError = '';
    try {
      const r = await act(() => api.post('/security/trusted', { address: trustAddress, reason: trustReason || undefined, days: trustDays ? Number(trustDays) : undefined }));
      if (r) trustAddress = trustReason = '';
    } catch (err) {
      trustError = errorText(err);
    }
  }
</script>

<div class="cols even !mt-0">
  <section class="panel" aria-labelledby="ad-ban">
    <h2 class="h2" id="ad-ban">{t('ban.title')} <Help text={t('ban.help')} /></h2>
    {#if bans.data}
      <div class="boots mt-1">
        <Boot state="ok" evidence={t('ban.hits', { n: num(bans.data.community.hits_today) })}>{t('ban.community', { n: num(bans.data.community.entries) })}</Boot>
      </div>
    {/if}
    <ul class="rowlist">
      {#each bans.data?.bans ?? [] as b (b.address)}
        <li>
          <div class="fill">
            <b class="mono !font-normal text-[13.5px]">{b.address}</b>
            <span class="desc block">{b.reason} · {ago(b.since)}{#if b.expires_at}{' · '}{t('ban.until', { left: left(b.expires_at) })}{/if}</span>
            {#if adv}<span class="sub block">{b.scenario} · {b.source}</span>{/if}
          </div>
          {#if owner}<button type="button" class="btn sm" aria-label={t('ban.unblock_label', { address: b.address })} onclick={() => act(() => api.post('/security/blocked/remove', { address: b.address }))}>{t('ban.unblock')}</button>{/if}
        </li>
      {:else}
        <li class="muted">{t('ban.empty')}</li>
      {/each}
    </ul>
    {#if owner}
      <h3 class="h2 mt-4 mb-2">{t('ban.add_title')}</h3>
      <form class="grid grid-cols-[minmax(0,1fr)_auto] gap-2" onsubmit={ban}>
        <label class="sr" for="b-addr">{t('ban.address')}</label>
        <input id="b-addr" class="input sm mono" placeholder="203.0.113.9" bind:value={banAddress} spellcheck="false" required />
        <button type="submit" class="btn" disabled={!banAddress}>{t('ban.go')}</button>
        <div class="col-span-2 flex gap-2 items-center">
          <label class="muted text-[13px]" for="b-for">{t('ban.duration')}</label>
          <select id="b-for" class="select sm !w-auto" bind:value={banMinutes}>
            <option value="60">{t('ban.d_1h')}</option><option value="1440">{t('ban.d_1d')}</option><option value="10080">{t('ban.d_7d')}</option><option value="43200">{t('ban.d_30d')}</option>
          </select>
          <label class="sr" for="b-why">{t('ban.reason')}</label>
          <input id="b-why" class="input sm flex-1" placeholder={t('ban.reason')} bind:value={banReason} maxlength="60" />
        </div>
      </form>
      {#if banError}<p class="err mt-2" role="alert">{banError}</p>{/if}
    {/if}
  </section>

  <section class="panel" aria-labelledby="ad-trust">
    <h2 class="h2" id="ad-trust">{t('trust.title')} <Help text={t('trust.help')} /></h2>
    <ul class="rowlist">
      {#each trusted.data?.trusted ?? [] as x (x.address)}
        <li>
          <div class="fill">
            <b class="mono !font-normal text-[13.5px]">{x.address} {#if x.yours}<span class="chip ok ml-1">{t('trust.yours')}</span>{/if}</b>
            <span class="desc block">{x.reason}{x.reason ? ' · ' : ''}{x.expires_at ? t('trust.until', { left: left(x.expires_at) }) : t('trust.forever')}</span>
          </div>
          {#if owner && !x.yours}<button type="button" class="iconbtn bare" aria-label={t('trust.remove_label', { address: x.address })} onclick={() => act(() => api.post('/security/trusted/remove', { address: x.address }))}><Icon name="trash" /></button>{/if}
        </li>
      {/each}
    </ul>
    {#if owner}
      <h3 class="h2 mt-4 mb-2">{t('trust.add_title')}</h3>
      <form class="grid grid-cols-[minmax(0,1fr)_auto] gap-2" onsubmit={trust}>
        <label class="sr" for="t-addr">{t('trust.address')}</label>
        <input id="t-addr" class="input sm mono" placeholder="198.51.100.0/24" bind:value={trustAddress} spellcheck="false" required />
        <button type="submit" class="btn primary" disabled={!trustAddress}>{t('trust.go')}</button>
        <div class="col-span-2 flex gap-2 items-center">
          <label class="muted text-[13px]" for="t-for">{t('trust.days')}</label>
          <select id="t-for" class="select sm !w-auto" bind:value={trustDays}>
            <option value="">{t('trust.d_forever')}</option><option value="7">{t('trust.d_7')}</option><option value="30">{t('trust.d_30')}</option>
          </select>
          <label class="sr" for="t-why">{t('trust.reason')}</label>
          <input id="t-why" class="input sm flex-1" placeholder={t('trust.reason')} bind:value={trustReason} maxlength="60" />
        </div>
      </form>
      {#if trustError}<p class="err mt-2" role="alert">{trustError}</p>{/if}
    {/if}
  </section>
</div>
{#if bans.error}<p class="err mt-4" role="alert">{bans.error}</p>{/if}
