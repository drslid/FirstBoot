<script lang="ts">
  let {
    data,
    marker = null,
    label = '',
    fit = false,
  }: { data: number[]; marker?: { index: number; pct: number } | null; label?: string; fit?: boolean } = $props();

  const W = 116;
  const H = 28;
  const pts = $derived.by(() => {
    if (!data || data.length < 2) return [];
    const hi = Math.max(...data);
    const lo = fit ? Math.min(...data) : Math.min(Math.min(...data), hi * 0.5);
    const span = hi - lo || 1;
    return data.map((v, i) => [(i / (data.length - 1)) * W, H - 3 - ((v - lo) / span) * (H - 6)] as const);
  });
  const line = $derived(pts.map(([x, y]) => `${x.toFixed(1)},${y.toFixed(1)}`).join(' '));
  const mk = $derived(marker && pts[marker.index] ? pts[marker.index] : null);
</script>

<svg class="spark" viewBox="0 0 {W} {H}" role="img" aria-label={label} preserveAspectRatio="none">
  {#if pts.length}
    <polyline class="ln" points={line} />
    {#if mk}
      <line class="mk" x1={mk[0]} y1="2" x2={mk[0]} y2={H - 2} />
      <circle class="mkc" cx={mk[0]} cy={mk[1]} r="2.5" />
    {/if}
  {/if}
</svg>
