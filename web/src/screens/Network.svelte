<script lang="ts">
  import Tabs from '../lib/Tabs.svelte';
  import Devices from './network/Devices.svelte';
  import Blocking from './network/Blocking.svelte';
  import Activity from './network/Activity.svelte';
  import { t } from '../lib/i18n';
  import { route } from '../lib/router.svelte';
  import { session } from '../lib/store.svelte';

  const tab = $derived(route.path.split('/')[2] ?? '');
</script>

<div class="pagehead">
  <div>
    <h1 class="h1">{t('net.title')}</h1>
    <p class="lede">{t('net.lede')}</p>
  </div>
</div>
{#if session.user?.role === 'deployer'}
  <p class="notice">{t('error.forbidden')}</p>
{:else}
<Tabs
  label={t('net.tabs')}
  items={[
    { href: '/network', label: t('net.tab_devices'), exact: true },
    { href: '/network/ad-blocking', label: t('net.tab_blocking') },
    { href: '/network/activity', label: t('net.tab_activity') },
  ]}
/>
<div class="mt-4">
  {#if tab === 'ad-blocking'}
    <Blocking />
  {:else if tab === 'activity'}
    <Activity />
  {:else}
    <Devices />
  {/if}
</div>
{/if}
