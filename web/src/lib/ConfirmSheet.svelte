<script lang="ts">
  import Sheet from './Sheet.svelte';
  import { t } from './i18n';
  import { ui } from './store.svelte';

  function go() {
    const run = ui.confirm?.run;
    ui.confirm = null;
    run?.();
  }
</script>

<Sheet bind:open={() => ui.confirm !== null, (v) => { if (!v) ui.confirm = null; }} title={ui.confirm?.title ?? ''} focus=".btn.quiet">
  {#if ui.confirm}<p>{ui.confirm.text}</p>{/if}
  {#snippet footer()}
    <button type="button" class="btn quiet" onclick={() => (ui.confirm = null)}>{t('common.cancel')}</button>
    <button type="button" class="btn danger" onclick={go}>{ui.confirm?.button ?? ''}</button>
  {/snippet}
</Sheet>
