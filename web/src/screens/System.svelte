<script lang="ts">
  import Tabs from '../lib/Tabs.svelte';
  import Updates from './system/Updates.svelte';
  import Backups from './system/Backups.svelte';
  import Alerts from './system/Alerts.svelte';
  import Profile from './system/Profile.svelte';
  import Access from './system/Access.svelte';
  import { t } from '../lib/i18n';
  import { route } from '../lib/router.svelte';
  import { session } from '../lib/store.svelte';

  const tab = $derived(route.path.split('/')[2] ?? '');
</script>

<div class="pagehead">
  <div>
    <h1 class="h1">{t('sys.title')}</h1>
    <p class="lede">{t('sys.lede')}</p>
  </div>
</div>
{#if session.user?.role === 'deployer'}
  <Profile />
{:else}
<Tabs
  label={t('sys.tabs')}
  items={[
    { href: '/system', label: t('sys.tab_updates'), exact: true },
    { href: '/system/backups', label: t('sys.tab_backups') },
    { href: '/system/alerts', label: t('sys.tab_alerts') },
    { href: '/system/profile', label: t('sys.tab_profile') },
    { href: '/system/access', label: t('sys.tab_access') },
  ]}
/>
<div class="mt-4">
  {#if tab === 'backups'}
    <Backups />
  {:else if tab === 'alerts'}
    <Alerts />
  {:else if tab === 'profile'}
    <Profile />
  {:else if tab === 'access'}
    <Access />
  {:else}
    <Updates />
  {/if}
</div>
{/if}
