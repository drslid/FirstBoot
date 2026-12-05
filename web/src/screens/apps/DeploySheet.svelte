<script lang="ts">
  import Boot from '../../lib/Boot.svelte';
  import Sheet from '../../lib/Sheet.svelte';
  import Seg from '../../lib/Seg.svelte';
  import Switch from '../../lib/Switch.svelte';
  import { api } from '../../lib/api';
  import { t } from '../../lib/i18n';
  import { mb } from '../../lib/format';
  import { step } from '../../lib/kinds';
  import { navigate } from '../../lib/router.svelte';
  import { act, can, errorText, session } from '../../lib/store.svelte';

  let { open = $bindable(false), source = $bindable('catalogue') }: { open: boolean; source: string } = $props();

  interface Item {
    id: string;
    name: string;
    description: string;
    image: string;
    mem_mb: number;
  }

  let items = $state<Item[]>([]);
  let pick = $state('');
  let name = $state('');
  let compose = $state('');
  let image = $state('');
  let isPublic = $state(false);
  let domain = $state('');
  let busy = $state(false);
  let error = $state('');
  let result = $state<{ app: { name: string }; steps: any[] } | null>(null);

  // Exposing an app, naming its domain and pasting a compose file stay with the owner.
  const owner = $derived(can('owner'));
  const sources = $derived(
    [
      { value: 'catalogue', label: t('deploy.catalogue') },
      { value: 'compose', label: t('deploy.compose') },
      { value: 'image', label: t('deploy.image') },
    ].filter((o) => owner || o.value !== 'compose'),
  );

  $effect(() => {
    if (!open) return;
    if (!owner && source === 'compose') source = 'catalogue';
    result = null;
    error = '';
    if (!items.length) api.get<{ items: Item[] }>('/catalogue').then((r) => (items = r.items)).catch(() => {});
  });

  function choose(i: Item) {
    pick = i.id;
    if (!name) name = i.id;
  }

  async function submit(e: Event) {
    e.preventDefault();
    busy = true;
    error = '';
    const body = { source, name, catalogue_id: source === 'catalogue' ? pick : undefined, compose: source === 'compose' ? compose : undefined, image: source === 'image' ? image : undefined, public: owner ? isPublic : undefined, domain: owner ? domain || undefined : undefined };
    try {
      const r = await act(() => api.post('/apps', body));
      if (r) result = r.data;
    } catch (err) {
      error = errorText(err);
    } finally {
      busy = false;
    }
  }

  function reset() {
    result = null;
    name = '';
    pick = '';
    compose = '';
    image = '';
    isPublic = false;
    domain = '';
  }
</script>

<Sheet bind:open focus="#dp-name" title={t('deploy.title')} wide>
  {#if result}
    <div class="boots">
      <p class="h2 mb-2">{t('deploy.done', { name: result.app.name })}</p>
      {#each result.steps as s, i (i)}
        {@const l = step(s)}
        <Boot state={s.state} evidence={s.evidence}>{l.msg}{#if l.why}{' '}<em>· {l.why}</em>{/if}</Boot>
      {/each}
    </div>
    <div class="btns mt-5">
      <button type="button" class="btn primary" onclick={() => ((open = false), navigate('/apps/' + result?.app.name))}>{t('deploy.open')}</button>
      <button type="button" class="btn" onclick={reset}>{t('deploy.another')}</button>
    </div>
  {:else}
    <form id="deploy-form" onsubmit={submit}>
      {#if session.user?.role === 'deployer'}<p class="notice mb-4">{t('apps.deployer_note', { apps: session.user.grants.join(', ') })}</p>{/if}
      <div class="field">
        <span class="lbl">{t('deploy.source')}</span>
        <Seg label={t('deploy.source')} value={source} onchange={(v) => (source = v)} options={sources} />
      </div>

      {#if source === 'catalogue'}
        <fieldset class="field">
          <legend class="lbl mb-1.5">{t('deploy.pick')}</legend>
          <ul class="rowlist">
            {#each items as i (i.id)}
              <li>
                <label class="fill cursor-pointer flex items-center gap-3">
                  <input type="radio" name="cat" value={i.id} checked={pick === i.id} onchange={() => choose(i)} />
                  <span><b>{i.name}</b><span class="hint block">{i.description}</span></span>
                </label>
                <span class="chip end">{mb(i.mem_mb)}</span>
              </li>
            {/each}
          </ul>
        </fieldset>
      {:else if source === 'compose'}
        <div class="field">
          <label for="dp-compose">{t('deploy.compose_label')}</label>
          <textarea id="dp-compose" class="textarea" bind:value={compose} spellcheck="false" placeholder={'services:\n  web:\n    image: ghcr.io/you/shop:1.2.0'} required></textarea>
          <span class="hint">{t('deploy.compose_hint')}</span>
        </div>
      {:else}
        <div class="field">
          <label for="dp-image">{t('deploy.image_label')}</label>
          <input id="dp-image" class="input mono" bind:value={image} spellcheck="false" placeholder="ghcr.io/you/shop:1.2.0" required />
          <span class="hint">{t('deploy.image_hint')}</span>
        </div>
      {/if}

      <div class="field">
        <label for="dp-name">{t('deploy.name')}</label>
        <input id="dp-name" class="input mono" bind:value={name} pattern="[a-z0-9][a-z0-9\-]*" maxlength="31" autocomplete="off" required />
        <span class="hint">{t('deploy.name_hint')}</span>
      </div>
      {#if owner}
      <div class="field">
        <Switch checked={isPublic} label={t('deploy.public')} onchange={(v) => (isPublic = v)} />
        <span class="hint">{t('deploy.public_hint')}</span>
      </div>
      {/if}
      {#if owner && isPublic}
        <div class="field">
          <label for="dp-domain">{t('deploy.domain')}</label>
          <input id="dp-domain" class="input mono" bind:value={domain} placeholder="{name || 'app'}.example.com" autocomplete="off" />
          <span class="hint">{t('deploy.domain_hint', { name: name || 'app' })}</span>
        </div>
      {/if}
      {#if error}<div class="boots" role="alert"><Boot state="fail">{error}</Boot></div>{/if}
    </form>
  {/if}
  {#snippet footer()}
    {#if !result}
      <button type="button" class="btn quiet" onclick={() => (open = false)}>{t('common.cancel')}</button>
      <button type="submit" form="deploy-form" class="btn primary" disabled={busy || (source === 'catalogue' && !pick)}>{busy ? t('deploy.deploying') : t('deploy.go')}</button>
    {/if}
  {/snippet}
</Sheet>
