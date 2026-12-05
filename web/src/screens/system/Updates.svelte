<script lang="ts">
  import Boot from '../../lib/Boot.svelte';
  import Icon from '../../lib/Icon.svelte';
  import { api } from '../../lib/api';
  import { t, tn } from '../../lib/i18n';
  import { ago } from '../../lib/format';
  import { history } from '../../lib/kinds';
  import { resource } from '../../lib/resource.svelte';
  import { act, can, isAdvanced } from '../../lib/store.svelte';

  interface Component {
    id: string;
    name: string;
    installed: string;
    available: string | null;
    tested: boolean;
    policy: 'auto' | 'manual';
    can_rollback: boolean;
  }
  interface Updates {
    components: Component[];
    history: { state: any; kind: string; params: Record<string, any>; at: number }[];
    checked_at: number;
    window: string;
    os: { packages: number; security: number; reboot_required: boolean };
  }

  const res = resource<Updates>(() => '/system/updates');
  const u = $derived(res.data);
  const owner = $derived(can('owner'));
  const adv = $derived(isAdvanced());
  const waiting = $derived(u?.components.filter((c) => c.available).length ?? 0);
</script>

<div class="flex flex-wrap items-center gap-3 mb-3.5">
  <h2 class="h2">{t('upd.title')} <small>{u ? t('upd.checked', { ago: ago(u.checked_at) }) : ''}</small></h2>
  {#if owner}<span class="push ml-auto"><button type="button" class="btn" onclick={() => act(() => api.post('/system/updates/check'))}><Icon name="refresh" />{t('upd.check')}</button></span>{/if}
</div>

{#if !u}
  <div class="panel"><span class="sk h-[260px]" aria-hidden="true"></span></div>
{:else}
  <section class="panel only-wide" aria-label={t('upd.title')}>
    <table class="tbl rows">
      <thead>
        <tr><th>{t('upd.col_name')}</th><th>{t('upd.col_installed')}</th><th>{t('upd.col_available')}</th>{#if adv}<th>{t('upd.col_policy')}</th>{/if}<th></th></tr>
      </thead>
      <tbody>
        {#each u.components as c (c.id)}
          <tr>
            <td class="name"><b>{c.name}</b></td>
            <td class="t mono fit">{c.installed}</td>
            <td class="t fit">
              {#if c.available}<span class="mono">{c.available}</span> <span class="chip" class:ok={c.tested} class:warn={!c.tested}>{c.tested ? t('upd.tested') : t('upd.untested')}</span>{:else}<span class="muted">{t('upd.current')}</span>{/if}
            </td>
            {#if adv}<td class="t muted fit">{t('upd.policy.' + c.policy)}</td>{/if}
            <td class="r fit">
              {#if owner}
                {#if c.available}<button type="button" class="btn sm primary" aria-label={t('upd.update_label', { name: c.name })} onclick={() => act(() => api.post(`/system/updates/${c.id}/apply`))}>{t('upd.update')}</button>{/if}
                {#if c.can_rollback}<button type="button" class="btn sm quiet" aria-label={t('upd.rollback_label', { name: c.name })} onclick={() => act(() => api.post(`/system/updates/${c.id}/rollback`))}>{t('upd.rollback')}</button>{/if}
              {/if}
            </td>
          </tr>
        {/each}
      </tbody>
    </table>
  </section>
  <ul class="rowlist panel only-narrow" aria-label={t('upd.title')}>
    {#each u.components as c (c.id)}
      <li>
        <div class="fill"><b>{c.name}</b><span class="sub">{c.installed}{#if c.available}{' → '}{c.available}{/if}</span></div>
        <div class="end">
          {#if owner && c.available}<button type="button" class="btn sm primary" aria-label={t('upd.update_label', { name: c.name })} onclick={() => act(() => api.post(`/system/updates/${c.id}/apply`))}>{t('upd.update')}</button>{/if}
          {#if owner && c.can_rollback}<button type="button" class="btn sm quiet" aria-label={t('upd.rollback_label', { name: c.name })} onclick={() => act(() => api.post(`/system/updates/${c.id}/rollback`))}>{t('upd.rollback')}</button>{/if}
        </div>
      </li>
    {/each}
  </ul>

  <div class="panel tight boots mt-4">
    <Boot state={waiting ? 'warn' : 'ok'}>{waiting ? tn('upd.waiting', waiting) : t('upd.none_waiting')}{#if adv}{' '}<em>· {t('upd.window', { window: u.window })}</em>{/if}</Boot>
    <Boot state={u.os.reboot_required ? 'warn' : 'ok'} evidence={t('upd.os_detail', { n: u.os.packages, sec: u.os.security })}>
      {t('upd.os')} <em>· {u.os.reboot_required ? t('upd.reboot') : t('upd.no_reboot')}</em>
    </Boot>
  </div>

  <section class="section" aria-labelledby="u-hist">
    <h2 class="h2" id="u-hist">{t('upd.history')}</h2>
    <div class="panel tight boots">
      {#each u.history as h (h.at)}
        {@const l = history(h)}
        <Boot state={h.state} evidence={ago(h.at)}>{l.msg}{#if l.why}{' '}<em>· {l.why}</em>{/if}</Boot>
      {/each}
    </div>
  </section>
{/if}
{#if res.error}<p class="err mt-4" role="alert">{res.error}</p>{/if}
