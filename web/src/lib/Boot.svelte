<script lang="ts">
  import type { Snippet } from 'svelte';
  import type { State } from './types';

  let {
    state,
    children,
    evidence = null,
    action,
  }: { state: State; children: Snippet; evidence?: string | null; action?: Snippet } = $props();

  const TAGS: Record<State, string> = { ok: '[ OK ]', run: '[ .. ]', warn: '[WARN]', fail: '[FAIL]', skip: '[SKIP]' };
  const cols = $derived((evidence ? 1 : 0) + (action ? 1 : 0));
</script>

<div class="boot c{cols}" class:has-ev={!!evidence}>
  <span class="tag tag-{state}">{TAGS[state]}</span>
  <span class="msg">{@render children()}</span>
  {#if evidence}<span class="ev">{evidence}</span>{/if}
  {#if action}<span class="act">{@render action()}</span>{/if}
</div>
