<script lang="ts">
  import Boot from '../lib/Boot.svelte';
  import Icon from '../lib/Icon.svelte';
  import Switch from '../lib/Switch.svelte';
  import { api, ApiError } from '../lib/api';
  import { t } from '../lib/i18n';
  import { navigate } from '../lib/router.svelte';
  import { session, applySession, loadSession } from '../lib/store.svelte';

  const hash = new URLSearchParams(location.hash.slice(1));
  type Step = 'login' | 'token' | 'scan' | 'codes';
  let step = $state<Step>(hash.has('invite') || session.needsSetup ? 'token' : 'login');

  let username = $state(hash.get('user') ?? '');
  let password = $state('');
  let code = $state('');
  let recovery = $state(false);
  let token = $state(hash.get('invite') ?? '');
  let confirm = $state('');
  let busy = $state(false);
  let error = $state('');
  let enrol = $state<{ id: string; secret: string; qr_svg: string } | null>(null);
  let codes = $state<string[]>([]);
  let saved = $state(false);
  const invited = hash.has('invite');

  const qrSrc = $derived(enrol ? 'data:image/svg+xml;utf8,' + encodeURIComponent(enrol.qr_svg) : '');

  function fail(e: unknown) {
    if (e instanceof ApiError) error = e.code === 'offline' ? t('error.offline') : e.message;
    else error = t('error.generic');
  }

  async function signIn(e: Event) {
    e.preventDefault();
    busy = true;
    error = '';
    try {
      await api.post('/auth/login', { username, password, code });
      await loadSession();
      navigate('/', { replace: true });
    } catch (err) {
      fail(err);
      code = '';
    } finally {
      busy = false;
    }
  }

  async function begin(e: Event) {
    e.preventDefault();
    error = '';
    if (password !== confirm) {
      error = t('auth.mismatch');
      return;
    }
    busy = true;
    try {
      enrol = await api.post('/setup/begin', { token, username, password });
      step = 'scan';
      code = '';
    } catch (err) {
      fail(err);
    } finally {
      busy = false;
    }
  }

  async function finish(e: Event) {
    e.preventDefault();
    if (!enrol) return;
    busy = true;
    error = '';
    try {
      const r = await api.post('/setup/finish', { id: enrol.id, code });
      codes = r.recovery_codes;
      history.replaceState(null, '', location.pathname);
      step = 'codes';
    } catch (err) {
      fail(err);
    } finally {
      busy = false;
    }
  }

  async function done() {
    await loadSession();
    navigate('/', { replace: true });
  }

  function download() {
    const blob = new Blob([codes.join('\n') + '\n'], { type: 'text/plain' });
    const a = document.createElement('a');
    a.href = URL.createObjectURL(blob);
    a.download = 'firstboot-recovery-codes.txt';
    a.click();
    URL.revokeObjectURL(a.href);
  }
</script>

<div class="auth">
  <div class="card">
    <div class="brandbig"><img src="/logo-mark.svg" alt="" width="48" height="48" /><b>firstboot</b></div>

    {#if step === 'login'}
      <form class="panel" onsubmit={signIn} aria-labelledby="t-signin">
        <h1 class="h1" id="t-signin">{t('auth.signin')}</h1>
        <p class="lede">{t('auth.signin_lede')}</p>
        <div class="field mt-4">
          <label for="u">{t('auth.username')}</label>
          <input id="u" class="input" bind:value={username} autocomplete="username" autocapitalize="none" spellcheck="false" required />
        </div>
        <div class="field">
          <label for="p">{t('auth.password')}</label>
          <input id="p" class="input" type="password" bind:value={password} autocomplete="current-password" required />
        </div>
        <div class="field">
          <label for="c">{recovery ? t('auth.recovery_code') : t('auth.code')}</label>
          {#if recovery}
            <input id="c" class="input mono" bind:value={code} autocomplete="off" spellcheck="false" placeholder="abcde-fghij" required />
          {:else}
            <input id="c" class="input mono" bind:value={code} inputmode="numeric" pattern="[0-9]*" maxlength="6" autocomplete="one-time-code" placeholder="123 456" required />
          {/if}
          <button type="button" class="btn link sm justify-self-start -ml-2.5" onclick={() => ((recovery = !recovery), (code = ''))}>
            {recovery ? t('auth.use_app') : t('auth.use_recovery')}
          </button>
        </div>
        {#if error}<div class="boots" role="alert"><Boot state="fail">{error}</Boot></div>{/if}
        <div class="btns mt-1.5">
          <button class="btn primary" type="submit" disabled={busy}>{t('auth.signin')}</button>
          {#if session.demo}<span class="hint">{t('auth.demo_hint')}</span>{/if}
        </div>
      </form>
    {:else if step === 'token'}
      <form class="panel" onsubmit={begin} aria-labelledby="t-setup">
        <h1 class="h1" id="t-setup">{invited ? t('auth.invite_title') : t('auth.setup_title')}</h1>
        <p class="lede">{invited ? t('auth.invite_lede') : t('auth.setup_lede')}</p>
        <div class="field mt-4">
          <label for="tok">{t('auth.token')}</label>
          <input id="tok" class="input mono" bind:value={token} autocomplete="off" spellcheck="false" required />
        </div>
        <div class="field">
          <label for="u2">{t('auth.username')}</label>
          <input id="u2" class="input" bind:value={username} autocomplete="username" autocapitalize="none" spellcheck="false" required={!invited} />
          <span class="hint">{t('auth.username_hint')}</span>
        </div>
        <div class="field">
          <label for="p2">{t('auth.new_password')}</label>
          <input id="p2" class="input" type="password" bind:value={password} autocomplete="new-password" minlength="12" required />
          <span class="hint">{t('auth.password_hint')}</span>
        </div>
        <div class="field">
          <label for="p3">{t('auth.confirm')}</label>
          <input id="p3" class="input" type="password" bind:value={confirm} autocomplete="new-password" required />
        </div>
        {#if error}<div class="boots" role="alert"><Boot state="fail">{error}</Boot></div>{/if}
        <div class="btns"><button class="btn primary" type="submit" disabled={busy}>{t('common.continue')}</button></div>
      </form>
    {:else if step === 'scan' && enrol}
      <form class="panel" onsubmit={finish} aria-labelledby="t-scan">
        <h1 class="h1" id="t-scan">{t('auth.scan_title')}</h1>
        <p class="lede mb-4">{t('auth.scan_lede')}</p>
        <img class="qr" src={qrSrc} alt={t('auth.qr_alt')} width="220" height="220" />
        <p class="hint text-center">{t('auth.secret')}</p>
        <p class="mono text-center mt-1 mb-4 text-[13px] break-all">{enrol.secret}</p>
        <div class="field">
          <label for="c2">{t('auth.code')}</label>
          <input id="c2" class="input mono" bind:value={code} inputmode="numeric" pattern="[0-9]*" maxlength="6" autocomplete="one-time-code" placeholder="123 456" required />
        </div>
        {#if error}<div class="boots" role="alert"><Boot state="fail">{error}</Boot></div>{/if}
        <div class="btns"><button class="btn primary" type="submit" disabled={busy}>{t('auth.confirm_code')}</button></div>
      </form>
    {:else if step === 'codes'}
      <div class="panel" role="region" aria-labelledby="t-codes">
        <h1 class="h1" id="t-codes">{t('auth.codes_title')}</h1>
        <p class="lede mb-4">{t('auth.codes_lede')}</p>
        <div class="codes">{#each codes as c (c)}<span>{c}</span>{/each}</div>
        <div class="btns mt-3.5">
          <button class="btn" type="button" onclick={() => navigator.clipboard?.writeText(codes.join('\n'))}><Icon name="copy" />{t('common.copy')}</button>
          <button class="btn" type="button" onclick={download}><Icon name="download" />{t('common.download')}</button>
        </div>
        <div class="mt-4 mb-1"><Switch checked={saved} label={t('auth.codes_saved')} onchange={(v) => (saved = v)} /></div>
        <div class="btns mt-2.5"><button class="btn primary" type="button" disabled={!saved} onclick={done}>{t('auth.open_panel')}</button></div>
      </div>
    {/if}
  </div>
</div>
