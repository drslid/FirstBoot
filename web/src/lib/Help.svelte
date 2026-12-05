<script lang="ts">
  import { t } from './i18n';

  let { text }: { text: string } = $props();
  let open = $state(false);
  let btn: HTMLButtonElement;
  let pop = $state<HTMLElement>();
  const id = $props.id();

  function place() {
    if (!pop) return;
    const r = btn.getBoundingClientRect();
    const w = Math.min(260, window.innerWidth - 16);
    pop.style.width = `${w}px`;
    pop.style.left = `${Math.max(8, Math.min(r.left + r.width / 2 - w / 2, window.innerWidth - w - 8))}px`;
    pop.style.top = `${r.bottom + 8}px`;
  }

  $effect(() => {
    if (!open) return;
    place();
    const close = (e: Event) => {
      if (e instanceof KeyboardEvent && e.key !== 'Escape') return;
      if (e instanceof MouseEvent && (btn.contains(e.target as Node) || pop?.contains(e.target as Node))) return;
      open = false;
    };
    document.addEventListener('keydown', close);
    document.addEventListener('click', close);
    window.addEventListener('resize', place);
    return () => {
      document.removeEventListener('keydown', close);
      document.removeEventListener('click', close);
      window.removeEventListener('resize', place);
    };
  });
</script>

<button type="button" class="help" bind:this={btn} aria-expanded={open} aria-controls={id} aria-label={t('common.explain')} onclick={() => (open = !open)}>?</button>
{#if open}<span class="help-pop" role="note" {id} bind:this={pop}>{text}</span>{/if}
