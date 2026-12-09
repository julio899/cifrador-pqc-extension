import { isSupportedLanguage, resolveLanguage } from '../shared/i18n.js';
import {
  DEFAULT_SETTINGS,
  type ExtensionSettings,
  type ListDensity,
  type StoredVault,
  type ThemeMode,
  type UnlockedSessionKeys,
} from '../shared/types.js';
import { parseStrictHttpOrigin } from './origin-guard.js';

const STORAGE_KEYS = {
  VAULT: 'aegis_vault_v1',
  SETTINGS: 'aegis_settings_v1',
  LOCKOUT: 'aegis_lockout_v1',
  SESSION_KEYS: 'aegis_session_keys_v1',
  SESSION_ACTIVITY: 'aegis_session_activity_v1',
} as const;

export const ALARM_NAMES = {
  AUTO_LOCK: 'aegis-auto-lock',
  CLIPBOARD_CLEAR: 'aegis-clipboard-clear',
} as const;

interface LockoutState {
  failedAttempts: number;
  lockedUntil?: number;
}

const VALID_THEMES: ReadonlySet<ThemeMode> = new Set(['dark', 'light', 'system']);
const VALID_DENSITIES: ReadonlySet<ListDensity> = new Set(['comfortable', 'compact']);

let operationQueue: Promise<unknown> = Promise.resolve();

/**
 * Serializa operaciones de bóveda, sesión y ajustes para evitar condiciones de
 * carrera Read-Modify-Write y bloqueos/desbloqueos intercalados.
 */
export function runSerialized<T>(fn: () => Promise<T>): Promise<T> {
  const next = operationQueue.then(fn, fn);
  operationQueue = next.then(
    () => undefined,
    () => undefined,
  );
  return next;
}

export function sanitizeSettings(raw: unknown): ExtensionSettings {
  const stored =
    raw && typeof raw === 'object' && !Array.isArray(raw)
      ? (raw as Partial<ExtensionSettings>)
      : {};

  const autoLockMinutes =
    typeof stored.autoLockMinutes === 'number' &&
    Number.isInteger(stored.autoLockMinutes) &&
    stored.autoLockMinutes >= 0 &&
    stored.autoLockMinutes <= 1440
      ? stored.autoLockMinutes
      : DEFAULT_SETTINGS.autoLockMinutes;

  const clipboardClearSeconds =
    typeof stored.clipboardClearSeconds === 'number' &&
    Number.isInteger(stored.clipboardClearSeconds) &&
    stored.clipboardClearSeconds >= 0 &&
    stored.clipboardClearSeconds <= 3600
      ? stored.clipboardClearSeconds
      : DEFAULT_SETTINGS.clipboardClearSeconds;

  const revealTimeoutSeconds =
    typeof stored.revealTimeoutSeconds === 'number' &&
    Number.isInteger(stored.revealTimeoutSeconds) &&
    stored.revealTimeoutSeconds >= 1 &&
    stored.revealTimeoutSeconds <= 300
      ? stored.revealTimeoutSeconds
      : DEFAULT_SETTINGS.revealTimeoutSeconds;

  const excludedOrigins = Array.isArray(stored.excludedOrigins)
    ? Array.from(
        new Set(
          stored.excludedOrigins
            .filter((item): item is string => typeof item === 'string')
            .map((item) => parseStrictHttpOrigin(item)?.origin)
            .filter((item): item is string => Boolean(item)),
        ),
      )
    : DEFAULT_SETTINGS.excludedOrigins;

  return {
    autoFillEnabled:
      typeof stored.autoFillEnabled === 'boolean'
        ? stored.autoFillEnabled
        : DEFAULT_SETTINGS.autoFillEnabled,
    strictHttpsAutoFill:
      typeof stored.strictHttpsAutoFill === 'boolean'
        ? stored.strictHttpsAutoFill
        : DEFAULT_SETTINGS.strictHttpsAutoFill,
    promptSaveCredentials:
      typeof stored.promptSaveCredentials === 'boolean'
        ? stored.promptSaveCredentials
        : DEFAULT_SETTINGS.promptSaveCredentials,
    autoLockMinutes,
    clipboardClearSeconds,
    revealTimeoutSeconds,
    theme:
      typeof stored.theme === 'string' && VALID_THEMES.has(stored.theme as ThemeMode)
        ? (stored.theme as ThemeMode)
        : DEFAULT_SETTINGS.theme,
    density:
      typeof stored.density === 'string' && VALID_DENSITIES.has(stored.density as ListDensity)
        ? (stored.density as ListDensity)
        : DEFAULT_SETTINGS.density,
    language: isSupportedLanguage(stored.language)
      ? stored.language
      : resolveLanguage(stored.language),
    excludedOrigins,
  };
}

export async function enforceTrustedSessionStorage(): Promise<void> {
  if (chrome.storage.session?.setAccessLevel) {
    await chrome.storage.session.setAccessLevel({
      accessLevel: 'TRUSTED_CONTEXTS',
    });
  }
}

export async function loadStoredVault(): Promise<StoredVault | null> {
  const result = await chrome.storage.local.get(STORAGE_KEYS.VAULT);
  return (result[STORAGE_KEYS.VAULT] as StoredVault | undefined) ?? null;
}

export async function saveStoredVault(vault: StoredVault): Promise<void> {
  await chrome.storage.local.set({ [STORAGE_KEYS.VAULT]: vault });
}

export async function loadSettings(): Promise<ExtensionSettings> {
  const result = await chrome.storage.local.get(STORAGE_KEYS.SETTINGS);
  return sanitizeSettings(result[STORAGE_KEYS.SETTINGS]);
}

export async function saveSettings(settings: ExtensionSettings): Promise<void> {
  await chrome.storage.local.set({ [STORAGE_KEYS.SETTINGS]: sanitizeSettings(settings) });
}

export async function getSessionKeys(): Promise<UnlockedSessionKeys | null> {
  const result = await chrome.storage.session.get(STORAGE_KEYS.SESSION_KEYS);
  const raw = result[STORAGE_KEYS.SESSION_KEYS] as UnlockedSessionKeys | null | undefined;
  return raw ?? null;
}

export async function setSessionKeys(keys: UnlockedSessionKeys): Promise<void> {
  await enforceTrustedSessionStorage();
  const now = Date.now();
  const stamped: UnlockedSessionKeys = {
    ...keys,
    lastActivityAt: keys.lastActivityAt ?? now,
  };
  await chrome.storage.session.set({
    [STORAGE_KEYS.SESSION_KEYS]: stamped,
    [STORAGE_KEYS.SESSION_ACTIVITY]: now,
  });
}

export async function getLastSessionActivity(keys: UnlockedSessionKeys): Promise<number> {
  const result = await chrome.storage.session.get(STORAGE_KEYS.SESSION_ACTIVITY);
  const stored = result[STORAGE_KEYS.SESSION_ACTIVITY];
  if (typeof stored === 'number' && Number.isFinite(stored)) {
    return stored;
  }
  return keys.lastActivityAt ?? keys.unlockedAt;
}

export async function touchSessionActivity(): Promise<void> {
  await chrome.storage.session.set({
    [STORAGE_KEYS.SESSION_ACTIVITY]: Date.now(),
  });
}

export function isSessionExpired(
  settings: ExtensionSettings,
  lastActivityAt: number,
  now = Date.now(),
): boolean {
  if (settings.autoLockMinutes <= 0) {
    return false;
  }
  if (!Number.isFinite(lastActivityAt)) {
    return true;
  }
  return now - lastActivityAt >= settings.autoLockMinutes * 60_000;
}

export async function clearSessionKeys(): Promise<void> {
  await chrome.storage.session.set({
    [STORAGE_KEYS.SESSION_KEYS]: null,
    [STORAGE_KEYS.SESSION_ACTIVITY]: null,
  });
  await chrome.storage.session.remove([STORAGE_KEYS.SESSION_KEYS, STORAGE_KEYS.SESSION_ACTIVITY]);
  await chrome.alarms.clear(ALARM_NAMES.AUTO_LOCK);
}

export async function getLockoutState(): Promise<LockoutState> {
  const result = await chrome.storage.local.get(STORAGE_KEYS.LOCKOUT);
  return (result[STORAGE_KEYS.LOCKOUT] as LockoutState | undefined) ?? { failedAttempts: 0 };
}

export async function recordFailedUnlockAttempt(): Promise<LockoutState> {
  const current = await getLockoutState();
  const failedAttempts = current.failedAttempts + 1;
  let lockedUntil: number | undefined;
  if (failedAttempts >= 3) {
    const delaySec = Math.min(300, Math.pow(2, failedAttempts - 3) * 5);
    lockedUntil = Date.now() + delaySec * 1000;
  }
  const next: LockoutState = { failedAttempts, lockedUntil };
  await chrome.storage.local.set({ [STORAGE_KEYS.LOCKOUT]: next });
  return next;
}

export async function resetLockoutState(): Promise<void> {
  await chrome.storage.local.remove(STORAGE_KEYS.LOCKOUT);
}

export async function refreshAutoLockAlarm(settings: ExtensionSettings): Promise<void> {
  await chrome.alarms.clear(ALARM_NAMES.AUTO_LOCK);
  if (settings.autoLockMinutes > 0) {
    await chrome.alarms.create(ALARM_NAMES.AUTO_LOCK, {
      delayInMinutes: settings.autoLockMinutes,
    });
  }
}

export async function scheduleClipboardClearAlarm(seconds: number): Promise<void> {
  await chrome.alarms.clear(ALARM_NAMES.CLIPBOARD_CLEAR);
  if (seconds > 0) {
    // chrome.alarms soporta delayInMinutes fraccionario en MV3 (>= 0.1 min o via when)
    await chrome.alarms.create(ALARM_NAMES.CLIPBOARD_CLEAR, {
      when: Date.now() + seconds * 1000,
    });
  }
}
