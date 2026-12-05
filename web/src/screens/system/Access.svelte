<script lang="ts">
  import Boot from '../../lib/Boot.svelte';
  import Icon from '../../lib/Icon.svelte';
  import Sheet from '../../lib/Sheet.svelte';
  import { api } from '../../lib/api';
  import { t } from '../../lib/i18n';
  import { ago, dayTime } from '../../lib/format';
  import { resource } from '../../lib/resource.svelte';
  import { act, confirmFirst, can, errorText, isAdvanced, reload, session, showToast } from '../../lib/store.svelte';

  interface UserRow {
    name: string;
    role: 'owner' | 'deployer' | 'viewer';
    grants: string[];
    created_at: number;
  }

  const owner = $derived(can('owner'));
  const adv = $derived(isAdvanced());
  const users = resource<{ users: UserRow[] }>(() => (owner ? '/system/users' : null));
  const audit = resource<{ entries: { at: number; user: string; action: string; result: string }[] }>(() => (owner && adv ? '/system/audit' : null));
  const mcp = resource<{ enabled: boolean; endpoint: string | null; clients: { id: string; name: string; scopes: string[]; last_used_at: number | null; via: string }[] }>(() => '/system/mcp');

  let inviting = $state(false);
  let invite = $state({ username: '', role: 'viewer', apps: '' });
  let link = $state('');
  let inviteError = $state('');
  let removing = $state<UserRow | null>(null);
  let confirmRemove = $state(false);

  function openInvite() {
    invite = { username: '', role: 'viewer', apps: '' };
    link = '';
    inviteError = '';
    inviting = true;
  }

  async function createInvite(e: Event) {
    e.preventDefault();
    inviteError = '';
    try {
      const grants = invite.role === 'deployer' ? invite.apps.split(',').map((s) => s.trim()).filter(Boolean) : [];
      const r = await api.post('/system/users', { username: invite.username, role: invite.role, grants });
      link = `${location.origin}/#invite=${r.token}&user=${r.username}`;
      users.reload();
    } catch (err) {
      inviteError = errorText(err);
    }
  }

  async function changeRole(u: UserRow, role: string) {
    try {
      await api.put(`/system/users/${u.name}`, { role, grants: role === 'deployer' ? u.grants : [] });
      reload();
    } catch (err) {
      showToast(errorText(err));
      users.reload();
    }
  }

  async function remove() {
    if (!removing) return;
    try {
      await api.del(`/system/users/${removing.name}`);
      reload();
    } catch (err) {
      showToast(errorText(err));
    }
    confirmRemove = false;
  }
</script>

{#if owner}
  <section aria-labelledby="ac-users">
    <div class="flex items-center gap-3 mb-2.5">
      <h2 class="h2" id="ac-users">{t('acc.users')}</h2>
      <span class="push ml-auto"><button type="button" class="btn primary" onclick={openInvite}><Icon name="plus" />{t('acc.invite')}</button></span>
    </div>
    <ul class="rowlist panel">
      {#each users.data?.users ?? [] as u (u.name)}
        <li>
          <Icon name="guest" />
          <div class="fill"><b class="mono !font-normal">{u.name}</b><span class="desc block">{t('acc.role_hint.' + u.role)}{#if u.role === 'deployer'}{' '}{t('acc.col_apps')}: {u.grants.join(', ') || t('acc.none_apps')}.{/if}</span></div>
          <div class="end">
            <label class="sr" for="role-{u.name}">{t('acc.col_role')}: {u.name}</label>
            <select id="role-{u.name}" class="select sm !w-auto" value={u.role} onchange={(e) => changeRole(u, (e.currentTarget as HTMLSelectElement).value)}>
              <option value="owner">{t('role.owner')}</option><option value="deployer">{t('role.deployer')}</option><option value="viewer">{t('role.viewer')}</option>
            </select>
            {#if u.name !== session.user?.name}<button type="button" class="iconbtn bare" aria-label={t('acc.remove_label', { name: u.name })} onclick={() => ((removing = u), (confirmRemove = true))}><Icon name="trash" /></button>{/if}
          </div>
        </li>
      {/each}
    </ul>
  </section>
{:else}
  <p class="notice">{t('acc.owner_only')}</p>
{/if}

<section class="section" aria-labelledby="ac-mcp">
  <h2 class="h2 mb-1" id="ac-mcp">{t('acc.mcp')}</h2>
  <p class="hint mb-2.5">{t('acc.mcp_text')}</p>
  <div class="panel tight boots">
    {#each mcp.data?.clients ?? [] as c (c.id)}
      <Boot state="ok" evidence={c.last_used_at ? t('acc.mcp_used', { ago: ago(c.last_used_at) }) : null}>
        <b class="font-medium">{c.name}</b> <em>· {c.scopes.map((s) => t('acc.scope.' + s)).join(', ')} · {t('acc.mcp_via', { via: c.via })}</em>
        {#snippet action()}
          {#if owner}<button type="button" class="btn" aria-label={t('acc.mcp_revoke_label', { name: c.name })} onclick={() => confirmFirst({ title: t('acc.mcp_revoke_title', { name: c.name }), text: t('acc.mcp_revoke_text', { name: c.name }), button: t('acc.mcp_revoke') }, () => void act(() => api.post(`/system/mcp/${c.id}/revoke`)))}>{t('acc.mcp_revoke')}</button>{/if}
        {/snippet}
      </Boot>
    {:else}
      <Boot state="skip">{t('acc.mcp_none')}</Boot>
    {/each}
  </div>
</section>

{#if owner && adv}
  <section class="section" aria-labelledby="ac-audit">
    <h2 class="h2 mb-1" id="ac-audit">{t('acc.audit')}</h2>
    <p class="hint mb-2.5">{t('acc.audit_text')}</p>
    <div class="panel only-wide">
      <table class="tbl rows">
        <thead><tr><th>{t('acc.audit_time')}</th><th>{t('acc.audit_user')}</th><th>{t('acc.audit_what')}</th><th class="r">{t('acc.audit_result')}</th></tr></thead>
        <tbody>
          {#each (audit.data?.entries ?? []).slice(0, 12) as e, i (i)}
            <tr><td class="num fit">{dayTime(e.at)}</td><td class="t mono fit">{e.user}</td><td class="t mono">{e.action}</td><td class="r fit"><span class="chip" class:ok={e.result === 'ok'} class:fail={e.result !== 'ok'}>{e.result}</span></td></tr>
          {/each}
        </tbody>
      </table>
    </div>
    <ul class="rowlist panel only-narrow">
      {#each (audit.data?.entries ?? []).slice(0, 12) as e, i (i)}
        <li><div class="fill"><span class="mono text-[13px]">{e.action}</span><span class="sub block">{e.user} · {dayTime(e.at)}</span></div><span class="chip end" class:ok={e.result === 'ok'} class:fail={e.result !== 'ok'}>{e.result}</span></li>
      {/each}
    </ul>
  </section>
{/if}

<Sheet bind:open={inviting} focus="#inv-name" title={t('acc.invite_title')}>
  {#if link}
    <p class="h2 mb-2">{t('acc.invite_ready', { name: invite.username })}</p>
    <!-- svelte-ignore a11y_no_noninteractive_tabindex -->
    <p class="config !whitespace-normal break-all" tabindex="0">{link}</p>
    <p class="notice mt-3">{t('acc.invite_note')}</p>
    <div class="btns mt-3"><button type="button" class="btn" onclick={() => navigator.clipboard?.writeText(link)}><Icon name="copy" />{t('acc.invite_copy')}</button></div>
  {:else}
    <form id="inv-form" onsubmit={createInvite}>
      <div class="field"><label for="inv-name">{t('acc.invite_name')}</label><input id="inv-name" class="input" bind:value={invite.username} autocapitalize="none" autocomplete="off" spellcheck="false" required /></div>
      <div class="field">
        <label for="inv-role">{t('acc.invite_role')}</label>
        <select id="inv-role" class="select" bind:value={invite.role}>
          <option value="owner">{t('role.owner')}</option><option value="deployer">{t('role.deployer')}</option><option value="viewer">{t('role.viewer')}</option>
        </select>
        <span class="hint">{t('acc.role_hint.' + invite.role)}</span>
      </div>
      {#if invite.role === 'deployer'}
        <div class="field"><label for="inv-apps">{t('acc.invite_apps')}</label><input id="inv-apps" class="input mono" bind:value={invite.apps} placeholder="shop, uptime-kuma" spellcheck="false" /><span class="hint">{t('acc.invite_apps_hint')}</span></div>
      {/if}
      {#if inviteError}<div class="boots" role="alert"><Boot state="fail">{inviteError}</Boot></div>{/if}
    </form>
  {/if}
  {#snippet footer()}
    {#if link}
      <button type="button" class="btn primary" onclick={() => (inviting = false)}>{t('dev.done')}</button>
    {:else}
      <button type="button" class="btn quiet" onclick={() => (inviting = false)}>{t('common.cancel')}</button>
      <button type="submit" form="inv-form" class="btn primary">{t('acc.invite_go')}</button>
    {/if}
  {/snippet}
</Sheet>

<Sheet bind:open={confirmRemove} title={removing ? t('acc.remove_title', { name: removing.name }) : ''}>
  {#if removing}<p>{t('acc.remove_text', { name: removing.name })}</p>{/if}
  {#snippet footer()}
    <button type="button" class="btn quiet" onclick={() => (confirmRemove = false)}>{t('common.cancel')}</button>
    <button type="button" class="btn danger" onclick={remove}>{t('acc.remove')}</button>
  {/snippet}
</Sheet>
