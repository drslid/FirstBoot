<script lang="ts">
  import type { Snippet } from 'svelte';
  import Icon from './Icon.svelte';
  import { t } from './i18n';

  let {
    open = $bindable(false),
    title,
    children,
    footer,
    wide = false,
    focus = '',
    onclose,
  }: { open: boolean; title: string; children: Snippet; footer?: Snippet; wide?: boolean; focus?: string; onclose?: () => void } = $props();
  let el = $state<HTMLDialogElement>();
  const id = $props.id();

  $effect(() => {
    if (!el) return;
    if (open && !el.open) {
      el.showModal();
      if (focus) queueMicrotask(() => el?.querySelector<HTMLElement>(focus)?.focus());
    }
    if (!open && el.open) el.close();
  });
</script>

<dialog
  bind:this={el}
  class="sheet"
  class:wide
  aria-labelledby={id}
  onclose={() => {
    open = false;
    onclose?.();
  }}
  onclick={(e) => {
    if (e.target === el) el?.close();
  }}
>
  {#if open}
    <header>
      <h2 {id}>{title}</h2>
      <button type="button" class="iconbtn bare" aria-label={t('common.close')} onclick={() => el?.close()}><Icon name="close" /></button>
    </header>
    <div class="body">{@render children()}</div>
    {#if footer}<footer>{@render footer()}</footer>{/if}
  {/if}
</dialog>
