<script lang="ts">
  import Icon from './Icon.svelte';
  import { api } from './api';
  import { t } from './i18n';
  import { navigate } from './router.svelte';
  import { ui, session, act, isAdvanced, setMode, setTheme, signOut, can } from './store.svelte';

  interface Item {
    id: string;
    group: string;
    icon: string;
    label: string;
    sub?: string;
    run: () => void;
  }

  let el = $state<HTMLDialogElement>();
  let input = $state<HTMLInputElement>();
  let q = $state('');
  let sel = $state(0);
  let found = $state<Item[]>([]);
  const listId = $props.id();

  const go = (to: string) => () => navigate(to);

  const commands = $derived.by<Item[]>(() => {
    const c = (id: string, group: string, icon: string, run: () => void, label = t('cmd.' + id), sub?: string): Item => ({ id, group, icon, label, run, sub });
    const list: Item[] = [
      c('home', 'palette.go', 'home', go('/')),
      c('apps', 'palette.go', 'apps', go('/apps')),
      c('network', 'palette.go', 'network', go('/network')),
      c('adblock', 'palette.go', 'filter', go('/network/ad-blocking')),
      c('activity', 'palette.go', 'signal', go('/network/activity')),
      c('security', 'palette.go', 'security', go('/security')),
      c('addresses', 'palette.go', 'lock', go('/security/addresses')),
      c('check', 'palette.go', 'check', go('/security/check')),
      c('system', 'palette.go', 'system', go('/system')),
      c('backups', 'palette.go', 'database', go('/system/backups')),
      c('alerts', 'palette.go', 'bell', go('/system/alerts')),
      c('profile', 'palette.go', 'system', go('/system/profile')),
      c('access', 'palette.go', 'guest', go('/system/access')),
    ];
    if (can('apps')) list.push(c('deploy', 'palette.do', 'plus', go('/apps?do=deploy')));
    if (can('change')) {
      list.push(
        c('add-device', 'palette.do', 'plus', go('/network?do=add-device')),
        c('pause', 'palette.do', 'pause', () => void act(() => api.post('/network/blocking/pause', { minutes: 30 }))),
        c('updates-check', 'palette.do', 'refresh', () => {
          navigate('/system');
          void act(() => api.post('/system/updates/check'));
        }),
      );
    }
    list.push(
      isAdvanced() ? c('simple', 'palette.do', 'system', () => void setMode('simple')) : c('advanced', 'palette.do', 'system', () => void setMode('advanced')),
      c('theme-night', 'palette.do', 'moon', () => setTheme('night')),
      c('theme-day', 'palette.do', 'sun', () => setTheme('day')),
      c('theme-system', 'palette.do', 'sun', () => setTheme('system')),
      c('signout', 'palette.do', 'logout', () => void signOut()),
    );
    return list;
  });

  const shown = $derived.by(() => {
    const needle = q.trim().toLowerCase();
    const local = needle ? commands.filter((i) => i.label.toLowerCase().includes(needle)) : commands.slice(0, 14);
    return [...local, ...found];
  });

  $effect(() => {
    if (!el) return;
    if (ui.palette && !el.open) {
      q = '';
      sel = 0;
      found = [];
      el.showModal();
      input?.focus();
    }
    if (!ui.palette && el.open) el.close();
  });

  $effect(() => {
    const needle = q.trim();
    if (!needle || !session.authenticated) {
      found = [];
      return;
    }
    const timer = setTimeout(async () => {
      try {
        const r = await api.get<{ items: { kind: string; label: string; sub: string; to: string }[] }>('/search?q=' + encodeURIComponent(needle));
        found = r.items.map((x) => ({ id: x.kind + x.label, group: 'palette.found', icon: x.kind === 'app' ? 'apps' : x.kind === 'device' ? 'phone' : x.kind === 'domain' ? 'globe' : 'lock', label: x.label, sub: x.sub, run: go(x.to) }));
      } catch {
        found = [];
      }
    }, 140);
    return () => clearTimeout(timer);
  });

  $effect(() => {
    q;
    sel = 0;
  });

  function choose(i: Item | undefined) {
    if (!i) return;
    ui.palette = false;
    i.run();
  }

  function key(e: KeyboardEvent) {
    if (e.key === 'ArrowDown') {
      e.preventDefault();
      sel = Math.min(sel + 1, shown.length - 1);
    } else if (e.key === 'ArrowUp') {
      e.preventDefault();
      sel = Math.max(sel - 1, 0);
    } else if (e.key === 'Enter') {
      e.preventDefault();
      choose(shown[sel]);
    }
  }

  $effect(() => {
    document.getElementById(`${listId}-${sel}`)?.scrollIntoView({ block: 'nearest' });
  });
</script>

<dialog bind:this={el} class="palette" aria-label={t('palette.title')} onclose={() => (ui.palette = false)} onclick={(e) => e.target === el && el?.close()}>
  <div class="q">
    <Icon name="search" />
    <input
      bind:this={input}
      bind:value={q}
      onkeydown={key}
      role="combobox"
      aria-expanded="true"
      aria-controls={listId}
      aria-activedescendant={shown[sel] ? `${listId}-${sel}` : undefined}
      aria-autocomplete="list"
      placeholder={t('palette.placeholder')}
      autocomplete="off"
      spellcheck="false"
    />
  </div>
  <ul id={listId} role="listbox" aria-label={t('palette.title')}>
    {#each shown as item, i (item.id + i)}
      {#if i === 0 || shown[i - 1].group !== item.group}<li role="presentation" class="group">{t(item.group)}</li>{/if}
      <!-- svelte-ignore a11y_click_events_have_key_events, a11y_interactive_supports_focus -->
      <li role="option" id="{listId}-{i}" aria-selected={i === sel} onclick={() => choose(item)} onmousemove={() => (sel = i)}>
        <Icon name={item.icon} size="sm" />{item.label}{#if item.sub}<span class="sub">{item.sub}</span>{/if}
      </li>
    {:else}
      <li role="presentation" class="group">{t('palette.none')}</li>
    {/each}
  </ul>
  <div class="foot"><span>{t('palette.hint_move')}</span><span>{t('palette.hint_pick')}</span><span>{t('palette.hint_close')}</span></div>
</dialog>
