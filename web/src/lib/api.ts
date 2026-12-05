import type { UndoOffer } from './types';

export class ApiError extends Error {
  constructor(
    public status: number,
    public code: string,
    message: string,
    public retryAfter?: number,
  ) {
    super(message);
  }
}

let onExpired: () => void = () => {};
export function setExpiredHandler(f: () => void) {
  onExpired = f;
}

async function call<T>(method: string, path: string, body?: unknown): Promise<T> {
  let res: Response;
  try {
    res = await fetch('/api' + path, {
      method,
      credentials: 'same-origin',
      headers: body === undefined ? {} : { 'Content-Type': 'application/json' },
      body: body === undefined ? undefined : JSON.stringify(body),
    });
  } catch {
    throw new ApiError(0, 'offline', 'offline');
  }
  let data: any = null;
  try {
    data = await res.json();
  } catch {
    /* an empty body */
  }
  if (!res.ok) {
    if (res.status === 401 && data?.error === 'unauthenticated') onExpired();
    throw new ApiError(res.status, data?.error ?? 'failed', data?.message ?? res.statusText, data?.retry_after ?? undefined);
  }
  return data as T;
}

export const api = {
  get: <T = any>(path: string) => call<T>('GET', path),
  post: <T = any>(path: string, body: unknown = {}) => call<T>('POST', path, body),
  put: <T = any>(path: string, body: unknown = {}) => call<T>('PUT', path, body),
  del: <T = any>(path: string) => call<T>('DELETE', path),
};

export interface Done<T = any> {
  data: T;
  undo: UndoOffer | null;
}
