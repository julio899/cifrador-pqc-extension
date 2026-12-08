import { resolveLanguage } from '../shared/i18n.js';
import {
  DEFAULT_SETTINGS,
  type ExtensionSettings,
  type StoredVault,
  type UnlockedSessionKeys,
} from '../shared/types.js';

const STORAGE_KEYS = {
  VAULT: 'aegis_vault_v1',
  SETTINGS: 'aegis_settings_v1',
  LOCKOUT: 'aegis_lockout_v1',
  SESSION_KEYS: 'aegis_session_keys_v1',
} as const;

export const ALARM_NAMES = {
  AUTO_LOCK: 'aegis-auto-lock',
  CLIPBOARD_CLEAR: 'aegis-clipboard-clear',
} as const;

interface LockoutState {
  failedAttempts: number;
  lockedUntil?: number;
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
  const stored = result[STORAGE_KEYS.SETTINGS] as Partial<ExtensionSettings> | undefined;
  const language = resolveLanguage(stored?.language);
  return { ...DEFAULT_SETTINGS, ...stored, language };
}

export async function saveSettings(settings: ExtensionSettings): Promise<void> {
  await chrome.storage.local.set({ [STORAGE_KEYS.SETTINGS]: settings });
}

export async function getSessionKeys(): Promise<UnlockedSessionKeys | null> {
  const result = await chrome.storage.session.get(STORAGE_KEYS.SESSION_KEYS);
  return (result[STORAGE_KEYS.SESSION_KEYS] as UnlockedSessionKeys | undefined) ?? null;
}

export async function setSessionKeys(keys: UnlockedSessionKeys): Promise<void> {
  await enforceTrustedSessionStorage();
  await chrome.storage.session.set({ [STORAGE_KEYS.SESSION_KEYS]: keys });
}

export async function clearSessionKeys(): Promise<void> {
  await chrome.storage.session.remove(STORAGE_KEYS.SESSION_KEYS);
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
