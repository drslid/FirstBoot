<script lang="ts">
  import AppList from './apps/AppList.svelte';
  import AppDetail from './apps/AppDetail.svelte';
  import { route } from '../lib/router.svelte';

  const name = $derived(route.path.split('/')[2]);
</script>

{#if name}
  {#key name}<AppDetail {name} />{/key}
{:else}
  <AppList />
{/if}
