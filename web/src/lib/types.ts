export type State = 'ok' | 'run' | 'warn' | 'fail' | 'skip';
export type Role = 'owner' | 'deployer' | 'viewer';

export interface User {
  name: string;
  role: Role;
  mode: 'simple' | 'advanced';
  grants: string[];
}

export interface Attention {
  id: string;
  state: State;
  kind: string;
  params: Record<string, any>;
  at: number | null;
  at_kind: 'time' | 'since' | 'none';
  action: { id: string; [k: string]: any } | null;
}

export interface AppRow {
  name: string;
  state: State;
  domain: string | null;
  exposure: 'public' | 'vpn';
  mem_mb: number | null;
  spark: number[];
  marker: { index: number; pct: number } | null;
}

export interface App extends AppRow {
  source: string;
  image: string;
  tag: string;
  digest: string;
  mem_limit_mb: number;
  cpu_pct: number;
  update: { tag: string; digest: string } | null;
  can_rollback: boolean;
  warnings: { kind: string; params: Record<string, any> }[];
  cert: { expires_at: number } | null;
  started_at: number;
}

export interface Home {
  host: string;
  os: string | null;
  ram_mb: number | null;
  uptime_s: number | null;
  profile: string | null;
  version: string | null;
  checked_at: number | null;
  score: number | null;
  attention: Attention[];
  apps: AppRow[];
  devices: { id: string; name: string; online: boolean; last_handshake: number | null; bytes: number; guest_ends_at: number | null }[];
  memory: { total_mb: number; used_mb: number; stack_mb: number; apps_mb: number; system_mb: number } | null;
  components: { name: string; state: State; mem_mb: number | null; detail: string | null }[];
  disk: { used_gb: number; total_gb: number } | null;
  backup: { last_at: number | null; last_test_at: number | null };
  updates_waiting: number;
}

export interface Device {
  id: string;
  name: string;
  owner: string;
  group: string;
  address: string;
  tunnel: 'split' | 'full';
  last_handshake: number | null;
  online: boolean;
  rx_bytes: number;
  tx_bytes: number;
  spark: number[];
  guest_ends_at: number | null;
  level: 'off' | 'counters' | 'domains';
  seen_from?: { address: string; country: string; new_place: boolean };
}

export interface QueryRow {
  id: number;
  at: number;
  device: string;
  device_name: string;
  domain: string;
  type: string;
  status: 'allowed' | 'blocked' | 'cached' | 'rewritten' | 'error';
  list: string | null;
  answer: string;
  upstream: string;
  ms: number;
}

export interface UndoOffer {
  id: number;
  label: string;
  ttl: number;
}
