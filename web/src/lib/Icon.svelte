<script lang="ts">
  let { name, size = '' }: { name: string; size?: '' | 'sm' | 'lg' } = $props();
</script>

<svg class="ico {size}" aria-hidden="true" focusable="false"><use href="#i-{name}" /></svg>
