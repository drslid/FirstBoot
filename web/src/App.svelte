<script lang="ts">
  import type { Component } from 'svelte';
  import Icon from './lib/Icon.svelte';
  import Switch from './lib/Switch.svelte';
  import Palette from './lib/Palette.svelte';
  import UndoBar from './lib/UndoBar.svelte';
  import ConfirmSheet from './lib/ConfirmSheet.svelte';
  import Login from './screens/Login.svelte';
  import Home from './screens/Home.svelte';
  import { t } from './lib/i18n';
  import { route, isHere, navigate } from './lib/router.svelte';
  import { session, ui, home, loadSession, loadHome, setMode, isAdvanced, signOut } from './lib/store.svelte';
  import { uptime } from './lib/format';

  const lazy: Record<string, () => Promise<{ default: Component }>> = {
    apps: () => import('./screens/Apps.svelte'),
    network: () => import('./screens/Network.svelte'),
    security: () => import('./screens/Security.svelte'),
    system: () => import('./screens/System.svelte'),
  };

  const nav = [
    { href: '/', icon: 'home', label: 'nav.home', exact: true },
    { href: '/apps', icon: 'apps', label: 'nav.apps' },
    { href: '/network', icon: 'network', label: 'nav.network' },
    { href: '/security', icon: 'security', label: 'nav.security' },
    { href: '/system', icon: 'system', label: 'nav.system' },
  ];

  let Screen = $state<Component | null>(null);
  const section = $derived(route.path.split('/')[1] ?? '');

  $effect(() => {
    const s = section;
    if (!lazy[s]) {
      Screen = null;
      return;
    }
    let live = true;
    lazy[s]().then((m) => live && (Screen = m.default));
    return () => {
      live = false;
    };
  });

  $effect(() => {
    if (!session.ready) loadSession();
  });

  $effect(() => {
    if (!session.authenticated) return;
    ui.version;
    loadHome();
  });

  $effect(() => {
    if (!session.authenticated) return;
    const id = setInterval(() => !document.hidden && loadHome(), 20000);
    return () => clearInterval(id);
  });

  $effect(() => {
    const open = (e: KeyboardEvent) => {
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k' && session.authenticated) {
        e.preventDefault();
        ui.palette = true;
      }
    };
    window.addEventListener('keydown', open);
    return () => window.removeEventListener('keydown', open);
  });

  $effect(() => {
    // Keep the document title in step with the screen, for the browser history and screen readers.
    const names: Record<string, string> = { '': 'nav.home', apps: 'nav.apps', network: 'nav.network', security: 'nav.security', system: 'nav.system' };
    document.title = session.authenticated ? `${t(names[section] ?? 'nav.home')} · FirstBoot` : 'FirstBoot';
  });

  const badge = $derived(home.data?.updates_waiting ?? 0);
  const h = $derived(home.data);
</script>

{#if !session.ready}
  <div class="auth" aria-busy="true"></div>
{:else if !session.authenticated}
  <Login />
{:else}
  <a class="skip" href="#main">{t('common.skip')}</a>
  <div class="shell">
    <nav class="rail" aria-label={t('nav.label')}>
      <div class="brand"><img src="/logo-mark.svg" alt="" width="26" height="26" />firstboot</div>
      {#each nav as n (n.href)}
        <a class="nav" href={n.href} aria-current={isHere(n.href, n.exact) ? 'page' : undefined}>
          <Icon name={n.icon} />{t(n.label)}
          {#if n.href === '/system' && badge > 0}<span class="count" aria-label={t('nav.waiting', { n: badge })}>{badge}</span>{/if}
        </a>
      {/each}
      <div class="foot">
        <div class="who">
          <Icon name="guest" size="sm" />
          <span class="mono">{session.user?.name}</span>
          <span class="muted">{t('role.' + (session.user?.role ?? 'viewer'))}</span>
        </div>
        <div>{t('nav.profile')} <span class="mono ink">{h?.profile ?? '–'}</span><br />FirstBoot <span class="mono">{h?.version ?? ''}</span></div>
        <button type="button" class="btn quiet sm" onclick={signOut}><Icon name="logout" />{t('auth.signout')}</button>
      </div>
    </nav>

    <div class="main">
      <div class="page">
        <header class="topbar">
          <span class="host">{h?.host ?? ''}</span>
          <span class="only-wide">{h?.os ? [h.os, `${Math.round((h.ram_mb ?? 0) / 1024)} GB`, h.uptime_s ? uptime(h.uptime_s) : ''].filter(Boolean).join(' · ') : ''}</span>
          <div class="push">
            <button type="button" class="search" onclick={() => (ui.palette = true)} aria-label={t('palette.open')}>
              <Icon name="search" size="sm" />{t('palette.placeholder')}<kbd>Ctrl K</kbd>
            </button>
            <button type="button" class="iconbtn only-narrow" onclick={() => (ui.palette = true)} aria-label={t('palette.open')}><Icon name="search" /></button>
            <Switch checked={isAdvanced()} label={t('mode.advanced')} onchange={(v) => setMode(v ? 'advanced' : 'simple')} />
          </div>
        </header>
        <main id="main" tabindex="-1">
          {#if section === ''}
            <Home />
          {:else if Screen}
            <Screen />
          {/if}
        </main>
      </div>
    </div>

    <nav class="tabbar" aria-label={t('nav.label')}>
      {#each nav as n (n.href)}
        <a href={n.href} aria-current={isHere(n.href, n.exact) ? 'page' : undefined}>
          <span class="pill"><Icon name={n.icon} size="lg" /></span>{t(n.label)}
          {#if n.href === '/system' && badge > 0}<span class="count" aria-label={t('nav.waiting', { n: badge })}>{badge}</span>{/if}
        </a>
      {/each}
    </nav>
  </div>
  <Palette />
{/if}
<UndoBar />
<ConfirmSheet />
