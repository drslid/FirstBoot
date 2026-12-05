import { common } from './en/common';
import { home } from './en/home';
import { apps } from './en/apps';
import { network } from './en/network';
import { security } from './en/security';
import { system } from './en/system';

// The English catalogue. Keys are stable; the words follow the plan: Apps, Ad blocking,
// Trusted addresses, Blocked addresses, Security check.
export const en: Record<string, string> = { ...common, ...home, ...apps, ...network, ...security, ...system };
