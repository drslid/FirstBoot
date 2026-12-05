<script lang="ts">
  import Tabs from '../lib/Tabs.svelte';
  import Internet from './security/Internet.svelte';
  import Addresses from './security/Addresses.svelte';
  import Check from './security/Check.svelte';
  import { t } from '../lib/i18n';
  import { route } from '../lib/router.svelte';
  import { session } from '../lib/store.svelte';

  const tab = $derived(route.path.split('/')[2] ?? '');
</script>

<div class="pagehead">
  <div>
    <h1 class="h1">{t('sec.title')}</h1>
    <p class="lede">{t('sec.lede')}</p>
  </div>
</div>
{#if session.user?.role === 'deployer'}
  <p class="notice">{t('error.forbidden')}</p>
{:else}
<Tabs
  label={t('sec.tabs')}
  items={[
    { href: '/security', label: t('sec.tab_internet'), exact: true },
    { href: '/security/addresses', label: t('sec.tab_addresses') },
    { href: '/security/check', label: t('sec.tab_check') },
  ]}
/>
<div class="mt-4">
  {#if tab === 'addresses'}
    <Addresses />
  {:else if tab === 'check'}
    <Check />
  {:else}
    <Internet />
  {/if}
</div>
{/if}
