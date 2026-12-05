<script lang="ts">
  import Boot from '../../lib/Boot.svelte';
  import Help from '../../lib/Help.svelte';
  import Spark from '../../lib/Spark.svelte';
  import { api } from '../../lib/api';
  import { t } from '../../lib/i18n';
  import { ago } from '../../lib/format';
  import { finding } from '../../lib/kinds';
  import { resource } from '../../lib/resource.svelte';
  import { act, confirmFirst, can } from '../../lib/store.svelte';

  interface Finding {
    id: string;
    state: 'warn' | 'fail';
    kind: string;
    params: Record<string, any>;
    points: number;
    fix: { safe: boolean } | null;
  }
  interface Check {
    score: number;
    previous: number | null;
    trend: number[];
    passed: number;
    total: number;
    checked_at: number;
    findings: Finding[];
  }

  const res = resource<Check>(() => '/security/check');
  const c = $derived(res.data);
  const owner = $derived(can('owner'));
  const delta = $derived(c && c.previous != null ? c.score - c.previous : 0);
</script>

{#if !c}
  <div class="panel"><span class="sk h-[240px]" aria-hidden="true"></span></div>
{:else}
  <div class="cols even !mt-0">
    <section class="panel" aria-labelledby="c-score">
      <h2 class="h2" id="c-score">{t('chk.title')} <Help text={t('chk.help')} /></h2>
      <div class="scorebox mt-3">
        <span class="score" class:text-phosphor={c.score >= 90} class:text-amber={c.score < 90 && c.score >= 70} class:text-coral={c.score < 70}>{c.score}</span>
        <span class="muted">{t('chk.of')}</span>
      </div>
      <p class="since mt-2">{delta > 0 ? t('chk.up', { n: delta }) : delta < 0 ? t('chk.down', { n: delta }) : t('chk.same')}</p>
      <p class="since">{t('chk.passed', { n: c.passed, total: c.total })} · {t('chk.checked', { ago: ago(c.checked_at) })}</p>
      <div class="mt-4">
        <span class="hint block mb-1">{t('chk.trend')}</span>
        <Spark data={c.trend} fit label={t('chk.trend')} />
      </div>
    </section>

    <section class="panel tight boots" aria-labelledby="c-list">
      <h2 class="h2 pt-3" id="c-list">{t('chk.findings')}</h2>
      {#each c.findings as f (f.id)}
        {@const l = finding(f)}
        <Boot state={f.state} evidence={f.fix ? null : t('chk.no_fix')}>
          {l.msg}{#if l.why}{' '}<em>· {l.why}</em>{/if}
          {#snippet action()}
            {#if f.fix && owner}<button type="button" class="btn" aria-label={t('chk.fix_label', { what: l.msg })} onclick={() => confirmFirst({ title: t('chk.fix_title'), text: t('chk.fix_text', { what: l.msg }), button: t('chk.fix') }, () => void act(() => api.post(`/security/check/${f.id}/fix`)))}>{t('chk.fix')}</button>{/if}
          {/snippet}
        </Boot>
      {:else}
        <Boot state="ok">{t('chk.none')}</Boot>
      {/each}
    </section>
  </div>
{/if}
{#if res.error}<p class="err mt-4" role="alert">{res.error}</p>{/if}
