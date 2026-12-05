<script lang="ts">
  let {
    options,
    value,
    label,
    onchange,
  }: { options: { value: string; label: string }[]; value: string; label: string; onchange: (v: string) => void } = $props();
</script>

<div class="seg" role="group" aria-label={label}>
  {#each options as o (o.value)}
    <button type="button" aria-pressed={value === o.value} onclick={() => onchange(o.value)}>{o.label}</button>
  {/each}
</div>
