<script lang="ts">
  let {
    checked,
    label,
    onchange,
    disabled = false,
  }: { checked: boolean; label: string; onchange: (v: boolean) => void; disabled?: boolean } = $props();
</script>

<button type="button" class="switch" role="switch" aria-checked={checked} {disabled} onclick={() => onchange(!checked)}>
  <span class="track"></span><span class="swl">{label}</span>
</button>
