<script lang="ts">
  import Boot from '../../lib/Boot.svelte';
  import Seg from '../../lib/Seg.svelte';
  import Sheet from '../../lib/Sheet.svelte';
  import Icon from '../../lib/Icon.svelte';
  import { api } from '../../lib/api';
  import { t } from '../../lib/i18n';
  import { resource } from '../../lib/resource.svelte';
  import { act, can, errorText, isAdvanced, session, setMode, setTheme, showToast, signOut, ui } from '../../lib/store.svelte';

  interface Option {
    id: string;
    ram: string;
    memory_mb: number;
    summary: string;
    changes: { op: 'install' | 'remove' | 'reconfigure'; what: string }[];
  }

  const res = resource<{ current: string; ram_mb: number; options: Option[] }>(() => (session.user?.role === 'deployer' ? null : '/system/profile'));
  const owner = $derived(can('owner'));
  const adv = $derived(isAdvanced());
  let target = $state<Option | null>(null);
  let confirming = $state(false);
  let current = $state('');
  let next = $state('');
  let pwError = $state('');

  async function apply() {
    if (!target) return;
    const name = t('pro.' + target.id);
    const r = await act(() => api.post('/system/profile', { profile: target!.id }));
    confirming = false;
    if (r) showToast(t('pro.applied', { name }));
  }

  async function changePassword(e: Event) {
    e.preventDefault();
    pwError = '';
    try {
      await api.post('/auth/password', { current, new: next });
      current = next = '';
      showToast(t('pro.password_saved'));
    } catch (err) {
      pwError = errorText(err);
    }
  }
</script>

<div class="cols even !mt-0">
  {#if session.user?.role !== 'deployer'}
  <section class="panel" aria-labelledby="p-prof">
    <h2 class="h2" id="p-prof">{t('pro.title')}</h2>
    <p class="hint mb-2">{t('pro.lede')}</p>
    {#if res.data}
      <ul class="rowlist">
        {#each res.data.options as o (o.id)}
          {@const now = res.data.current === o.id}
          <li>
            <div class="fill"><b>{t('pro.' + o.id)} <span class="chip ml-1">{o.ram}</span>{#if now} <span class="chip ok ml-1">{t('pro.current')}</span>{/if}</b><span class="desc block">{o.summary} · {t('pro.memory', { mb: o.memory_mb })}</span></div>
            {#if owner && !now}<button type="button" class="btn sm" onclick={() => ((target = o), (confirming = true))}>{t('pro.change', { name: t('pro.' + o.id) })}</button>{/if}
          </li>
        {/each}
      </ul>
    {:else}
      <span class="sk h-[160px]" aria-hidden="true"></span>
    {/if}
  </section>
  {/if}

  <div class="stack">
    <section class="panel" aria-labelledby="p-disp">
      <h2 class="h2 mb-3" id="p-disp">{t('pro.display')}</h2>
      <div class="field">
        <span class="lbl">{t('pro.theme')}</span>
        <Seg label={t('pro.theme')} value={ui.theme} onchange={(v) => setTheme(v as 'system' | 'night' | 'day')} options={[{ value: 'night', label: t('pro.theme_night') }, { value: 'day', label: t('pro.theme_day') }, { value: 'system', label: t('pro.theme_system') }]} />
      </div>
      <div class="field !mb-0">
        <span class="lbl">{t('pro.view')}</span>
        <Seg label={t('pro.view')} value={adv ? 'advanced' : 'simple'} onchange={(v) => setMode(v as 'simple' | 'advanced')} options={[{ value: 'simple', label: t('mode.simple') }, { value: 'advanced', label: t('mode.advanced') }]} />
        <span class="hint">{t('pro.view_hint')}</span>
      </div>
    </section>

    <section class="panel" aria-labelledby="p-acc">
      <h2 class="h2" id="p-acc">{t('pro.account')}</h2>
      <p class="hint mb-3">{t('pro.signed_as', { name: session.user?.name ?? '', role: t('role.' + (session.user?.role ?? 'viewer')).toLowerCase() })}</p>
      <form onsubmit={changePassword}>
        <div class="field"><label for="pw-cur">{t('pro.current_password')}</label><input id="pw-cur" class="input" type="password" bind:value={current} autocomplete="current-password" required /></div>
        <div class="field"><label for="pw-new">{t('pro.new_password')}</label><input id="pw-new" class="input" type="password" bind:value={next} autocomplete="new-password" minlength="12" required /></div>
        {#if pwError}<div class="boots mb-3" role="alert"><Boot state="fail">{pwError}</Boot></div>{/if}
        <div class="btns">
          <button class="btn" type="submit">{t('pro.password')}</button>
          <button class="btn quiet" type="button" onclick={signOut}><Icon name="logout" />{t('auth.signout')}</button>
        </div>
      </form>
    </section>
  </div>
</div>

<Sheet bind:open={confirming} title={target ? t('pro.confirm_title', { name: t('pro.' + target.id) }) : ''}>
  {#if target}
    <p class="hint mb-3">{t('pro.confirm_text')}</p>
    <div class="boots">
      {#each target.changes as c (c.what)}
        <Boot state={c.op === 'remove' ? 'warn' : 'run'} evidence={t('pro.op.' + c.op)}>{c.what}</Boot>
      {/each}
    </div>
    <p class="notice mt-4">{t('pro.memory', { mb: target.memory_mb })}</p>
  {/if}
  {#snippet footer()}
    <button type="button" class="btn quiet" onclick={() => (confirming = false)}>{t('common.cancel')}</button>
    <button type="button" class="btn primary" onclick={apply}>{t('pro.apply')}</button>
  {/snippet}
</Sheet>
{#if res.error}<p class="err mt-4" role="alert">{res.error}</p>{/if}
