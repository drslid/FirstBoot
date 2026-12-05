<script lang="ts">
  import Boot from '../../lib/Boot.svelte';
  import Icon from '../../lib/Icon.svelte';
  import Help from '../../lib/Help.svelte';
  import Sheet from '../../lib/Sheet.svelte';
  import Seg from '../../lib/Seg.svelte';
  import Switch from '../../lib/Switch.svelte';
  import { api } from '../../lib/api';
  import { t, tn } from '../../lib/i18n';
  import { ago, clock, left, num } from '../../lib/format';
  import { resource } from '../../lib/resource.svelte';
  import { act, confirmFirst, can, errorText, isAdvanced } from '../../lib/store.svelte';

  interface List {
    id: string;
    name: string;
    category: string;
    entries: number;
    enabled: boolean;
    last_refresh: number;
    mem_mb: number;
    hits_24h: number;
  }
  interface Rule {
    id: string;
    kind: 'allow' | 'deny';
    domain: string;
    expires_at: number | null;
  }
  interface Blocking {
    enabled: boolean;
    paused_until: number | null;
    lists: List[];
    rules: Rule[];
    groups: { id: string; name: string; devices: number }[];
    catalogue: { id: string; name: string; category: string; entries: number; description: string }[];
    total_entries: number;
    est_mem_mb: number;
    upstream: { host: string };
  }

  const res = resource<Blocking>(() => '/network/blocking');
  const devices = resource<{ devices: { id: string; name: string }[] }>(() => '/network/devices');
  const b = $derived(res.data);
  const owner = $derived(can('owner'));
  const adv = $derived(isAdvanced());

  let ruleDomain = $state('');
  let ruleKind = $state('allow');
  let ruleFor = $state('');
  let ruleError = $state('');
  let whyDomain = $state('');
  let whyDevice = $state('');
  let why = $state<{ domain: string; blocked: boolean; list: string | null; allowed_by_rule: boolean } | null>(null);
  let whyError = $state('');
  let adding = $state(false);
  let addMode = $state('catalogue');
  let addUrl = $state('');
  let addName = $state('');
  let addPick = $state('');
  let addError = $state('');

  async function addRule(e: Event) {
    e.preventDefault();
    ruleError = '';
    const r = await act(() => api.post('/network/rules', { kind: ruleKind, domain: ruleDomain, minutes: ruleFor ? Number(ruleFor) : undefined }));
    if (r) ruleDomain = '';
    else ruleError = t('error.generic');
  }

  async function ask(e: Event) {
    e.preventDefault();
    whyError = '';
    why = null;
    try {
      why = await api.get(`/network/why?domain=${encodeURIComponent(whyDomain)}&device=${encodeURIComponent(whyDevice)}`);
    } catch (err) {
      whyError = errorText(err);
    }
  }

  async function addList(e: Event) {
    e.preventDefault();
    addError = '';
    const body = addMode === 'catalogue' ? { catalogue_id: addPick, name: b?.catalogue.find((c) => c.id === addPick)?.name } : { url: addUrl, name: addName || undefined };
    const r = await act(() => api.post('/network/lists', body));
    if (r) {
      adding = false;
      addUrl = addName = addPick = '';
    } else addError = t('error.generic');
  }

  const ruleEnd = (r: Rule) => (r.expires_at ? t('blk.rule_ends', { left: left(r.expires_at) }) : '');
</script>

{#if !b}
  <div class="panel"><span class="sk h-[260px]" aria-hidden="true"></span></div>
{:else}
  <section class="panel tight boots" aria-labelledby="b-state">
    <h2 class="sr" id="b-state">{t('blk.title')}</h2>
    {#if b.enabled}
      <Boot state="ok" evidence={null}>
        {t('blk.on')} <em>· {t('blk.on_detail', { n: num(b.total_entries), mb: Math.round(b.est_mem_mb) })}</em>
        {#snippet action()}
          {#if owner}
            <span class="btns">
              <span class="muted text-[13px]">{t('blk.pause')}</span>
              {#each [5, 30, 60] as m (m)}
                <button type="button" class="btn sm" onclick={() => act(() => api.post('/network/blocking/pause', { minutes: m }))}>{t('blk.pause_min', { n: m })}</button>
              {/each}
            </span>
          {/if}
        {/snippet}
      </Boot>
    {:else}
      <Boot state="warn">
        {t('blk.paused')} <em>· {t('blk.paused_until', { time: clock(b.paused_until) })}</em>
        {#snippet action()}
          {#if owner}<button type="button" class="btn primary" onclick={() => act(() => api.post('/network/blocking/resume'))}>{t('blk.resume')}</button>{/if}
        {/snippet}
      </Boot>
    {/if}
  </section>

  <section class="section" aria-labelledby="b-lists">
    <div class="h2" id="b-lists">{t('blk.lists')} <small>{t('blk.lists_sub', { n: b.lists.filter((l) => l.enabled).length })}</small> <Help text={t('blk.lists_help')} />
      {#if owner}
        <span class="push ml-auto btns">
          <button type="button" class="btn sm" onclick={() => act(() => api.post('/network/blocking/refresh'))}><Icon name="refresh" />{t('blk.refresh')}</button>
          <button type="button" class="btn sm primary" onclick={() => ((addMode = 'catalogue'), (adding = true))}><Icon name="plus" />{t('blk.add_list')}</button>
        </span>
      {/if}
    </div>
    <ul class="rowlist panel">
      {#each b.lists as l (l.id)}
        <li>
          <div class="fill">
            <b>{l.name} <span class="chip ml-1 only-wide">{t('blk.cat.' + l.category)}</span></b>
            <span class="sub">{t('blk.entries', { n: num(l.entries) })} · {t('blk.refreshed', { ago: ago(l.last_refresh) })}{#if adv}{' · '}{Math.round(l.mem_mb)} MB{/if}</span>
          </div>
          <div class="end">
            <span class="num muted only-wide text-[13px]">{t('blk.hits', { n: num(l.hits_24h) })}</span>
            <Switch checked={l.enabled} label={l.enabled ? t('common.on') : t('common.off')} disabled={!owner} onchange={(v) => act(() => api.post(`/network/lists/${l.id}/toggle`, { enabled: v }))} />
            {#if owner}<button type="button" class="iconbtn bare" aria-label={t('blk.remove_list', { name: l.name })} onclick={() => confirmFirst({ title: t('blk.remove_list_title', { name: l.name }), text: t('blk.remove_list_text'), button: t('common.remove') }, () => void act(() => api.del(`/network/lists/${l.id}`)))}><Icon name="trash" /></button>{/if}
          </div>
        </li>
      {/each}
    </ul>
  </section>

  <div class="cols even">
    <section class="panel" aria-labelledby="b-rules">
      <h2 class="h2" id="b-rules">{t('blk.rules')} <Help text={t('blk.rules_help')} /></h2>
      {#if owner}
        <form class="grid grid-cols-[minmax(0,1fr)_auto] gap-2 mb-3" onsubmit={addRule}>
          <label class="sr" for="r-domain">{t('blk.rule_domain')}</label>
          <input id="r-domain" class="input sm mono" placeholder="ads.example.net" bind:value={ruleDomain} spellcheck="false" autocapitalize="none" required />
          <button type="submit" class="btn primary" disabled={!ruleDomain}>{t('blk.rule_add')}</button>
          <div class="flex gap-2 col-span-2 items-center">
            <Seg label={t('blk.rules')} value={ruleKind} onchange={(v) => (ruleKind = v)} options={[{ value: 'allow', label: t('blk.rule_allow') }, { value: 'deny', label: t('blk.rule_deny') }]} />
            <label class="muted text-[13px]" for="r-for">{t('blk.rule_for')}</label>
            <select id="r-for" class="select sm !w-auto" bind:value={ruleFor}>
              <option value="">{t('blk.rule_forever')}</option><option value="5">{t('blk.rule_5')}</option><option value="30">{t('blk.rule_30')}</option><option value="60">{t('blk.rule_60')}</option>
            </select>
          </div>
        </form>
        {#if ruleError}<p class="err" role="alert">{ruleError}</p>{/if}
      {/if}
      <ul class="rowlist">
        {#each b.rules as r (r.id)}
          <li>
            <span class="chip" class:ok={r.kind === 'allow'} class:warn={r.kind === 'deny'}>{r.kind === 'allow' ? t('blk.rule_allowed') : t('blk.rule_denied')}</span>
            <div class="fill"><span class="mono text-[13px]">{r.domain}</span>{#if r.expires_at}<span class="sub block">{ruleEnd(r)}</span>{/if}</div>
            {#if owner}<button type="button" class="iconbtn bare" aria-label={t('blk.rule_remove', { domain: r.domain })} onclick={() => act(() => api.del(`/network/rules/${r.id}`))}><Icon name="trash" /></button>{/if}
          </li>
        {:else}
          <li class="muted">{t('blk.rules_empty')}</li>
        {/each}
      </ul>
    </section>

    <section class="panel" aria-labelledby="b-why">
      <h2 class="h2" id="b-why">{t('blk.why')}</h2>
      <p class="hint mb-3">{t('blk.why_hint')}</p>
      <form class="grid grid-cols-[minmax(0,1fr)_auto] gap-2" onsubmit={ask}>
        <label class="sr" for="w-domain">{t('blk.rule_domain')}</label>
        <input id="w-domain" class="input sm mono" placeholder="doubleclick.net" bind:value={whyDomain} spellcheck="false" autocapitalize="none" required />
        <button type="submit" class="btn">{t('blk.why_go')}</button>
        {#if adv}
          <div class="col-span-2 flex items-center gap-2">
            <label class="muted text-[13px]" for="w-dev">{t('blk.test_as')}</label>
            <select id="w-dev" class="select sm !w-auto" bind:value={whyDevice}>
              <option value="">{t('blk.test_default')}</option>
              {#each devices.data?.devices ?? [] as d (d.id)}<option value={d.id}>{d.name}</option>{/each}
            </select>
          </div>
        {/if}
      </form>
      {#if whyError}<p class="err mt-2" role="alert">{whyError}</p>{/if}
      {#if why}
        <div class="boots mt-3" aria-live="polite">
          {#if why.blocked}
            <Boot state="fail">
              {t('blk.why_blocked', { domain: why.domain })} <em>· {t('blk.why_list', { list: why.list ?? '' })}</em>
              {#snippet action()}
                {#if owner}<button type="button" class="btn" onclick={() => act(() => api.post('/network/rules', { kind: 'allow', domain: why?.domain }))}>{t('blk.why_allow')}</button>{/if}
              {/snippet}
            </Boot>
          {:else}
            <Boot state="ok">{t('blk.why_ok', { domain: why.domain })}{#if why.allowed_by_rule}{' '}<em>· {t('blk.why_rule')}</em>{/if}</Boot>
          {/if}
        </div>
      {/if}
    </section>
  </div>

  {#if adv}
    <section class="panel mt-[18px]" aria-labelledby="b-adv">
      <h2 class="h2" id="b-adv">{t('blk.advanced')}</h2>
      <table class="tbl rows">
        <tbody>
          <tr><td class="muted">{t('blk.upstream')}</td><td class="r mono">{t('blk.upstream_value', { host: b.upstream.host })}</td></tr>
          {#each b.groups as g (g.id)}
            <tr><td class="muted">{t('blk.groups')} · {g.name}</td><td class="r">{tn('blk.group_devices', g.devices)}</td></tr>
          {/each}
        </tbody>
      </table>
    </section>
  {/if}
{/if}
{#if res.error}<p class="err mt-4" role="alert">{res.error}</p>{/if}

<Sheet bind:open={adding} title={t('blk.add_title')}>
  <form id="list-form" onsubmit={addList}>
    <div class="field">
      <Seg label={t('blk.add_title')} value={addMode} onchange={(v) => (addMode = v)} options={[{ value: 'catalogue', label: t('blk.catalogue') }, { value: 'url', label: t('blk.by_url') }]} />
    </div>
    {#if addMode === 'catalogue'}
      <fieldset class="field">
        <legend class="sr">{t('blk.catalogue')}</legend>
        <ul class="rowlist">
          {#each b?.catalogue ?? [] as c (c.id)}
            <li>
              <label class="fill cursor-pointer flex items-center gap-3">
                <input type="radio" name="lst" value={c.id} checked={addPick === c.id} onchange={() => (addPick = c.id)} />
                <span><b>{c.name}</b><span class="hint block">{c.description}</span></span>
              </label>
              <span class="chip end">{t('blk.entries', { n: num(c.entries) })}</span>
            </li>
          {/each}
        </ul>
      </fieldset>
    {:else}
      <div class="field">
        <label for="l-url">{t('blk.url')}</label>
        <input id="l-url" class="input mono" type="url" placeholder="https://" bind:value={addUrl} required />
        <span class="hint">{t('blk.url_hint')}</span>
      </div>
      <div class="field">
        <label for="l-name">{t('blk.list_name')}</label>
        <input id="l-name" class="input" bind:value={addName} maxlength="60" />
      </div>
    {/if}
    {#if addError}<p class="err" role="alert">{addError}</p>{/if}
  </form>
  {#snippet footer()}
    <button type="button" class="btn quiet" onclick={() => (adding = false)}>{t('common.cancel')}</button>
    <button type="submit" form="list-form" class="btn primary" disabled={addMode === 'catalogue' ? !addPick : !addUrl}>{t('common.add')}</button>
  {/snippet}
</Sheet>
