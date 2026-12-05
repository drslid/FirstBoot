<script lang="ts">
  import Icon from './Icon.svelte';
  import { t } from './i18n';
  import { ui, doUndo } from './store.svelte';
</script>

<div class="sr" role="status" aria-live="polite">{ui.toast?.text ?? ''}{ui.undo ? t('undo.' + ui.undo.label) : ''}</div>
{#if ui.undo}
  {#key ui.undo.key}
    <div class="undo pop" style:--ttl="{ui.undo.ttl}s">
      <span>{t('undo.' + ui.undo.label)}</span>
      <button type="button" class="btn" onclick={doUndo}><Icon name="undo" />{t('undo.button')}</button>
      <span class="count" aria-hidden="true"></span>
    </div>
  {/key}
{:else if ui.toast}
  {#key ui.toast.key}
    <div class="undo err pop"><span>{ui.toast.text}</span></div>
  {/key}
{/if}
