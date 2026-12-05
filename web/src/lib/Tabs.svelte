<script lang="ts">
  import { isHere } from './router.svelte';

  let { items, label }: { items: { href: string; label: string; exact?: boolean }[]; label: string } = $props();
</script>

<nav class="tabs" aria-label={label}>
  {#each items as it (it.href)}
    <a href={it.href} aria-current={isHere(it.href, it.exact) ? 'page' : undefined}>{it.label}</a>
  {/each}
</nav>
