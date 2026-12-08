import { CNSA2_CONSTANTS } from '../crypto/constants.js';
import { canonicalizeOrigin } from '../crypto/encoding.js';
import type { KdfParams } from '../crypto/kdf.js';
import {
  sealSignedNoteEntry,
  unsealSignedNoteEntry,
  verifySignedMessageInput,
} from '../crypto/signed-notes.js';
import {
  commitVaultEntries,
  commitVaultNotes,
  createNewVault,
  exportEncryptedBackup,
  importEncryptedBackup,
  isVaultCanonicalSignatureValid,
  resignVaultCanonical,
  rotateMasterPassword,
  sealCredentialEntry,
  unlockVault,
  unsealCredentialEntry,
} from '../crypto/vault-envelope.js';
import { resolveLanguage } from '../shared/i18n.js';
import type { PortalMatchAccount, RpcRequest, RpcResponse } from '../shared/protocol.js';
import type {
  CredentialSummary,
  ExtensionSettings,
  NoteSummary,
  StoredVault,
  UnlockedSessionKeys,
  VaultStatusResponse,
} from '../shared/types.js';
import { isAutoFillPermittedForOrigin, verifyContentSenderOrigin } from './origin-guard.js';
import {
  clearSessionKeys,
  getLockoutState,
  getSessionKeys,
  loadSettings,
  loadStoredVault,
  recordFailedUnlockAttempt,
  refreshAutoLockAlarm,
  resetLockoutState,
  saveSettings,
  saveStoredVault,
  scheduleClipboardClearAlarm,
  setSessionKeys,
} from './session-manager.js';

export interface RpcHandlerOptions {
  kdfParams?: KdfParams;
}

function assertTrustedExtensionSender(sender: chrome.runtime.MessageSender): void {
  if (sender.id !== chrome.runtime.id) {
    throw new Error('Remitente no autorizado');
  }
  const extensionOrigin = `chrome-extension://${chrome.runtime.id}`;
  const isExtensionPage =
    sender.origin === extensionOrigin ||
    Boolean(sender.url?.startsWith(`${extensionOrigin}/`));
  if (!isExtensionPage) {
    throw new Error('Acción privilegiada denegada desde contexto web');
  }
}

export async function buildStatusResponse(): Promise<VaultStatusResponse> {
  const [vault, sessionKeys, settings, lockout] = await Promise.all([
    loadStoredVault(),
    getSessionKeys(),
    loadSettings(),
    getLockoutState(),
  ]);

  const unlocked = Boolean(vault && sessionKeys);
  return {
    initialized: Boolean(vault),
    unlocked,
    lockedUntil:
      lockout.lockedUntil && lockout.lockedUntil > Date.now()
        ? lockout.lockedUntil
        : undefined,
    failedAttempts: lockout.failedAttempts,
    entryCount: vault?.entries.length ?? 0,
    noteCount: vault?.notes?.length ?? 0,
    settings,
    cryptoAudit:
      vault && sessionKeys
        ? {
            suite: 'NSA-CNSA-2.0',
            kem: 'ML-KEM-1024 (FIPS 203)',
            signature: 'ML-DSA-87 (FIPS 204)',
            aead: 'AES-256-GCM (FIPS 197)',
            hash: 'SHA-384 / SHA-512 (FIPS 180-4)',
            kdf: 'Argon2id + PBKDF2-SHA-512 + HKDF-SHA-512',
            saltPreviewHex: sessionKeys.saltPreviewHex,
            fingerprintSha384: sessionKeys.fingerprintSha384,
            monotonicCounter: vault.header.monotonicCounter,
          }
        : undefined,
  };
}

function getAccountsForOrigin(
  entries: StoredVault['entries'],
  origin: string,
): PortalMatchAccount[] {
  return entries
    .filter((entry) => entry.origin === origin)
    .sort(
      (a, b) =>
        Number(b.autoFillPreferred) - Number(a.autoFillPreferred) || b.updatedAt - a.updatedAt,
    )
    .map((entry) => ({
      id: entry.id,
      portalName: entry.portalName,
      username: entry.username,
      autoFillPreferred: entry.autoFillPreferred,
      updatedAt: entry.updatedAt,
    }));
}

async function getActiveLockoutFailure(): Promise<Extract<RpcResponse, { ok: false }> | null> {
  const lockout = await getLockoutState();
  if (lockout.lockedUntil && lockout.lockedUntil > Date.now()) {
    return {
      ok: false,
      error: 'Demasiados intentos fallidos. Espera antes de reintentar.',
      lockedUntil: lockout.lockedUntil,
    };
  }
  return null;
}

type UnlockedContextResult =
  | { ok: false; error: string }
  | {
      ok: true;
      vault: StoredVault;
      sessionKeys: UnlockedSessionKeys;
      settings: ExtensionSettings;
    };

async function requireUnlockedVault(
  lockedError = 'Bóveda bloqueada',
): Promise<UnlockedContextResult> {
  const [vault, sessionKeys, settings] = await Promise.all([
    loadStoredVault(),
    getSessionKeys(),
    loadSettings(),
  ]);
  if (!vault || !sessionKeys) {
    return { ok: false, error: lockedError };
  }
  await refreshAutoLockAlarm(settings);
  return { ok: true, vault, sessionKeys, settings };
}

export function createRpcHandler(options: RpcHandlerOptions = {}) {
  const kdfParams = options.kdfParams ?? {};

  return async function handleRpc(
    message: RpcRequest,
    sender: chrome.runtime.MessageSender,
  ): Promise<RpcResponse> {
    switch (message.type) {
      case 'VAULT_STATUS': {
        return { ok: true, status: await buildStatusResponse() };
      }

      case 'VAULT_INITIALIZE': {
        assertTrustedExtensionSender(sender);
        const existing = await loadStoredVault();
        if (existing) {
          return { ok: false, error: 'La bóveda ya fue inicializada' };
        }
        if (message.masterPassword.length < 10) {
          return { ok: false, error: 'La clave maestra debe tener al menos 10 caracteres' };
        }
        const { vault, sessionKeys } = await createNewVault(message.masterPassword, kdfParams);
        await saveStoredVault(vault);
        await setSessionKeys(sessionKeys);
        await resetLockoutState();
        const settings = await loadSettings();
        await refreshAutoLockAlarm(settings);
        return { ok: true, status: await buildStatusResponse() };
      }

      case 'VAULT_UNLOCK': {
        assertTrustedExtensionSender(sender);
        const lockedFailure = await getActiveLockoutFailure();
        if (lockedFailure) return lockedFailure;

        const vault = await loadStoredVault();
        if (!vault) {
          return { ok: false, error: 'No existe bóveda inicializada' };
        }
        try {
          const sessionKeys = await unlockVault(vault, message.masterPassword);
          // Migra firmas heredadas al formato JSON canónico sin alterar el contador
          if (!isVaultCanonicalSignatureValid(vault)) {
            await saveStoredVault(resignVaultCanonical(vault, sessionKeys));
          }
          await setSessionKeys(sessionKeys);
          await resetLockoutState();
          const settings = await loadSettings();
          await refreshAutoLockAlarm(settings);
          return { ok: true, status: await buildStatusResponse() };
        } catch (err) {
          const nextLockout = await recordFailedUnlockAttempt();
          const msg =
            err instanceof Error && err.message.includes('ML-DSA-87')
              ? err.message
              : 'Clave maestra incorrecta';
          return { ok: false, error: msg, lockedUntil: nextLockout.lockedUntil };
        }
      }

      case 'VAULT_LOCK': {
        assertTrustedExtensionSender(sender);
        await clearSessionKeys();
        return { ok: true, status: await buildStatusResponse() };
      }

      case 'VAULT_ROTATE_MASTER': {
        assertTrustedExtensionSender(sender);
        const lockedFailure = await getActiveLockoutFailure();
        if (lockedFailure) return lockedFailure;

        const ctx = await requireUnlockedVault();
        if (!ctx.ok) return ctx;

        if (message.newPassword.length < 10) {
          return {
            ok: false,
            error: 'La nueva clave maestra debe tener al menos 10 caracteres',
          };
        }
        try {
          const verifiedKeys = await unlockVault(ctx.vault, message.currentPassword);
          const rotated = await rotateMasterPassword(
            ctx.vault,
            verifiedKeys,
            message.newPassword,
            kdfParams,
          );
          await saveStoredVault(rotated.vault);
          await setSessionKeys(rotated.sessionKeys);
          await resetLockoutState();
          await refreshAutoLockAlarm(ctx.settings);
          return { ok: true, status: await buildStatusResponse() };
        } catch (err) {
          if (err instanceof Error && err.message.includes('ML-DSA-87')) {
            return { ok: false, error: err.message };
          }
          const nextLockout = await recordFailedUnlockAttempt();
          return {
            ok: false,
            error: 'La clave maestra actual no es válida',
            lockedUntil: nextLockout.lockedUntil,
          };
        }
      }

      case 'CREDENTIALS_LIST_MASKED': {
        assertTrustedExtensionSender(sender);
        const ctx = await requireUnlockedVault();
        if (!ctx.ok) return ctx;

        let activeOrigin: string | undefined;
        if (message.tabUrl) {
          try {
            activeOrigin = canonicalizeOrigin(message.tabUrl);
          } catch {
            activeOrigin = undefined;
          }
        }

        const credentials: CredentialSummary[] = ctx.vault.entries
          .map((entry) => ({
            id: entry.id,
            portalName: entry.portalName,
            origin: entry.origin,
            loginUrl: entry.loginUrl,
            username: entry.username,
            autoFillPreferred: entry.autoFillPreferred,
            createdAt: entry.createdAt,
            updatedAt: entry.updatedAt,
            maskedPassword: CNSA2_CONSTANTS.MASKED_DISPLAY,
          }))
          .sort((a, b) => {
            const aMatch = activeOrigin && a.origin === activeOrigin ? 1 : 0;
            const bMatch = activeOrigin && b.origin === activeOrigin ? 1 : 0;
            if (aMatch !== bMatch) return bMatch - aMatch;
            return b.updatedAt - a.updatedAt;
          });

        return { ok: true, credentials, activeOrigin };
      }

      case 'CREDENTIAL_REVEAL': {
        assertTrustedExtensionSender(sender);
        const ctx = await requireUnlockedVault();
        if (!ctx.ok) return ctx;

        const entry = ctx.vault.entries.find((item) => item.id === message.id);
        if (!entry) {
          return { ok: false, error: 'Credencial no encontrada' };
        }
        const plain = await unsealCredentialEntry(ctx.sessionKeys, entry);
        return {
          ok: true,
          revealed: {
            id: plain.id,
            username: plain.username,
            password: plain.password,
            notes: plain.notes,
          },
        };
      }

      case 'CREDENTIAL_SAVE': {
        assertTrustedExtensionSender(sender);
        const ctx = await requireUnlockedVault();
        if (!ctx.ok) return ctx;

        const id = message.payload.id || crypto.randomUUID();
        const existing = ctx.vault.entries.find((e) => e.id === id);
        const sealed = await sealCredentialEntry(ctx.sessionKeys, {
          id,
          portalName: message.payload.portalName,
          origin: message.payload.origin,
          loginUrl: message.payload.loginUrl,
          username: message.payload.username,
          password: message.payload.password,
          notes: message.payload.notes,
          autoFillPreferred: message.payload.autoFillPreferred,
          createdAt: existing?.createdAt,
          updatedAt: Date.now(),
        });

        const nextEntries = existing
          ? ctx.vault.entries.map((e) => (e.id === id ? sealed : e))
          : [...ctx.vault.entries, sealed];

        const nextVault = commitVaultEntries(ctx.vault, ctx.sessionKeys, nextEntries);
        await saveStoredVault(nextVault);
        return { ok: true, savedId: id };
      }

      case 'CREDENTIAL_DELETE': {
        assertTrustedExtensionSender(sender);
        const ctx = await requireUnlockedVault();
        if (!ctx.ok) return ctx;

        const nextEntries = ctx.vault.entries.filter((e) => e.id !== message.id);
        const nextVault = commitVaultEntries(ctx.vault, ctx.sessionKeys, nextEntries);
        await saveStoredVault(nextVault);
        return { ok: true, deleted: true };
      }

      case 'NOTES_LIST_MASKED': {
        assertTrustedExtensionSender(sender);
        const ctx = await requireUnlockedVault();
        if (!ctx.ok) return ctx;

        const notes: NoteSummary[] = (ctx.vault.notes ?? [])
          .map((note) => ({
            id: note.id,
            title: note.title,
            category: note.category,
            pinned: note.pinned,
            createdAt: note.createdAt,
            updatedAt: note.updatedAt,
            maskedContent: CNSA2_CONSTANTS.MASKED_NOTE_PREVIEW,
          }))
          .sort((a, b) => Number(b.pinned) - Number(a.pinned) || b.updatedAt - a.updatedAt);

        return { ok: true, notes };
      }

      case 'NOTE_REVEAL': {
        assertTrustedExtensionSender(sender);
        const ctx = await requireUnlockedVault();
        if (!ctx.ok) return ctx;

        const note = (ctx.vault.notes ?? []).find((item) => item.id === message.id);
        if (!note) {
          return { ok: false, error: 'Nota cifrada no encontrada' };
        }
        const revealedNote = await unsealSignedNoteEntry(ctx.sessionKeys, note);
        return { ok: true, revealedNote };
      }

      case 'NOTE_SAVE': {
        assertTrustedExtensionSender(sender);
        const ctx = await requireUnlockedVault();
        if (!ctx.ok) return ctx;

        const title = message.payload.title.replace(/[\r\n]+/g, ' ').trim();
        const content = message.payload.content.replace(/\r\n/g, '\n');
        if (!title) {
          return { ok: false, error: 'El título de la nota es obligatorio' };
        }
        if (!content.trim()) {
          return { ok: false, error: 'El contenido de la nota es obligatorio' };
        }

        const currentNotes = ctx.vault.notes ?? [];
        const id = message.payload.id || crypto.randomUUID();
        const existing = currentNotes.find((n) => n.id === id);
        const sealed = await sealSignedNoteEntry(ctx.sessionKeys, {
          id,
          title,
          content,
          category: message.payload.category,
          pinned: message.payload.pinned,
          createdAt: existing?.createdAt,
          updatedAt: Date.now(),
        });

        const nextNotes = existing
          ? currentNotes.map((n) => (n.id === id ? sealed : n))
          : [...currentNotes, sealed];

        const nextVault = commitVaultNotes(ctx.vault, ctx.sessionKeys, nextNotes);
        await saveStoredVault(nextVault);
        return { ok: true, savedId: id };
      }

      case 'NOTE_TOGGLE_PIN': {
        assertTrustedExtensionSender(sender);
        const ctx = await requireUnlockedVault();
        if (!ctx.ok) return ctx;

        const currentNotes = ctx.vault.notes ?? [];
        const existing = currentNotes.find((n) => n.id === message.id);
        if (!existing) {
          return { ok: false, error: 'Nota cifrada no encontrada' };
        }

        const nextNotes = currentNotes.map((n) =>
          n.id === message.id ? { ...n, pinned: !n.pinned, updatedAt: Date.now() } : n,
        );
        const nextVault = commitVaultNotes(ctx.vault, ctx.sessionKeys, nextNotes);
        await saveStoredVault(nextVault);
        return { ok: true, savedId: existing.id };
      }

      case 'NOTE_DELETE': {
        assertTrustedExtensionSender(sender);
        const ctx = await requireUnlockedVault();
        if (!ctx.ok) return ctx;

        const currentNotes = ctx.vault.notes ?? [];
        const nextNotes = currentNotes.filter((n) => n.id !== message.id);
        const nextVault = commitVaultNotes(ctx.vault, ctx.sessionKeys, nextNotes);
        await saveStoredVault(nextVault);
        return { ok: true, deleted: true };
      }

      case 'NOTE_VERIFY_MESSAGE': {
        assertTrustedExtensionSender(sender);
        const ctx = await requireUnlockedVault();
        if (!ctx.ok) return ctx;

        const verification = verifySignedMessageInput(
          message.rawInput,
          ctx.vault.header.pqcPublicKeys.mlDsa87Pk,
        );
        return { ok: true, verification };
      }

      case 'SETTINGS_UPDATE': {
        assertTrustedExtensionSender(sender);
        const current = await loadSettings();
        const next = { ...current, ...message.patch };
        await saveSettings(next);
        await refreshAutoLockAlarm(next);
        return { ok: true, settings: next };
      }

      case 'BACKUP_EXPORT': {
        assertTrustedExtensionSender(sender);
        const lockedFailure = await getActiveLockoutFailure();
        if (lockedFailure) return lockedFailure;

        const ctx = await requireUnlockedVault('Desbloquea la bóveda antes de exportar');
        if (!ctx.ok) return ctx;

        try {
          const backup = await exportEncryptedBackup(
            ctx.vault,
            ctx.sessionKeys,
            message.masterPassword,
          );
          await resetLockoutState();
          return { ok: true, backup };
        } catch (err) {
          if (err instanceof Error && err.message.includes('ML-DSA-87')) {
            return { ok: false, error: err.message };
          }
          const nextLockout = await recordFailedUnlockAttempt();
          return {
            ok: false,
            error: 'Clave maestra incorrecta para autorizar exportación',
            lockedUntil: nextLockout.lockedUntil,
          };
        }
      }

      case 'BACKUP_IMPORT': {
        assertTrustedExtensionSender(sender);
        const lockedFailure = await getActiveLockoutFailure();
        if (lockedFailure) return lockedFailure;

        try {
          const importedVault = await importEncryptedBackup(
            message.backup,
            message.masterPassword,
          );
          const sessionKeys = await unlockVault(importedVault, message.masterPassword);
          const canonicalVault = isVaultCanonicalSignatureValid(importedVault)
            ? importedVault
            : resignVaultCanonical(importedVault, sessionKeys);
          await saveStoredVault(canonicalVault);
          await setSessionKeys(sessionKeys);
          await resetLockoutState();
          const settings = await loadSettings();
          await refreshAutoLockAlarm(settings);
          return { ok: true, status: await buildStatusResponse() };
        } catch (err) {
          if (err instanceof Error && err.message.includes('Clave maestra incorrecta')) {
            const nextLockout = await recordFailedUnlockAttempt();
            return {
              ok: false,
              error: err.message,
              lockedUntil: nextLockout.lockedUntil,
            };
          }
          return {
            ok: false,
            error: err instanceof Error ? err.message : 'No se pudo importar el respaldo',
          };
        }
      }

      case 'CLIPBOARD_SCHEDULE_CLEAR': {
        assertTrustedExtensionSender(sender);
        const settings = await loadSettings();
        await scheduleClipboardClearAlarm(settings.clipboardClearSeconds);
        return { ok: true, ack: true };
      }

      case 'POPUP_FILL_ACTIVE_TAB': {
        assertTrustedExtensionSender(sender);
        const ctx = await requireUnlockedVault();
        if (!ctx.ok) return ctx;

        const [activeTab] = await chrome.tabs.query({ active: true, currentWindow: true });
        if (!activeTab?.id || !activeTab.url) {
          return { ok: false, error: 'No hay pestaña activa válida' };
        }
        const tabOrigin = canonicalizeOrigin(activeTab.url);
        const entry = ctx.vault.entries.find((e) => e.id === message.id);
        if (!entry || entry.origin !== tabOrigin) {
          return {
            ok: false,
            error: 'La credencial seleccionada no coincide con el dominio activo',
          };
        }
        const plain = await unsealCredentialEntry(ctx.sessionKeys, entry);
        try {
          await chrome.tabs.sendMessage(activeTab.id, {
            type: 'AEGIS_INJECT_FROM_POPUP',
            username: plain.username,
            password: plain.password,
            portalName: plain.portalName,
            language: resolveLanguage(ctx.settings.language),
          });
        } catch {
          return {
            ok: false,
            error: 'Recarga la pestaña del portal para habilitar el autocompletado',
          };
        }
        return { ok: true, ack: true };
      }

      case 'CONTENT_QUERY_PORTAL': {
        const settings = await loadSettings();
        const language = resolveLanguage(settings.language);
        const verification = verifyContentSenderOrigin(
          sender,
          settings.strictHttpsAutoFill,
          settings.excludedOrigins,
        );
        if (!verification.allowed || !verification.origin) {
          return {
            ok: true,
            portalState: {
              unlocked: false,
              autoFillAllowed: false,
              promptSaveCredentials: false,
              origin: verification.origin ?? '',
              language,
              accounts: [],
            },
          };
        }

        const [vault, sessionKeys] = await Promise.all([loadStoredVault(), getSessionKeys()]);
        const unlocked = Boolean(vault && sessionKeys);
        const accounts =
          vault && unlocked ? getAccountsForOrigin(vault.entries, verification.origin) : [];
        const autoFillAllowed =
          unlocked &&
          accounts.length > 0 &&
          isAutoFillPermittedForOrigin(
            verification,
            settings.autoFillEnabled,
            settings.strictHttpsAutoFill,
          );

        return {
          ok: true,
          portalState: {
            unlocked,
            autoFillAllowed,
            promptSaveCredentials: unlocked && settings.promptSaveCredentials,
            origin: verification.origin,
            language,
            accounts,
          },
        };
      }

      case 'CONTENT_REQUEST_FILL': {
        const settings = await loadSettings();
        const verification = verifyContentSenderOrigin(
          sender,
          settings.strictHttpsAutoFill,
          settings.excludedOrigins,
        );
        if (!verification.allowed || !verification.origin) {
          return { ok: false, error: verification.reason ?? 'Origen no autorizado' };
        }
        const ctx = await requireUnlockedVault();
        if (!ctx.ok) return ctx;

        const candidates = ctx.vault.entries.filter((e) => e.origin === verification.origin);
        if (candidates.length === 0) {
          return { ok: false, error: 'Sin credenciales guardadas para este portal' };
        }

        const chosen = message.id
          ? candidates.find((e) => e.id === message.id)
          : candidates.sort(
              (a, b) =>
                Number(b.autoFillPreferred) - Number(a.autoFillPreferred) ||
                b.updatedAt - a.updatedAt,
            )[0];

        if (!chosen) {
          return { ok: false, error: 'Credencial no válida para este portal' };
        }

        const plain = await unsealCredentialEntry(ctx.sessionKeys, chosen);
        return {
          ok: true,
          filled: {
            username: plain.username,
            password: plain.password,
            portalName: plain.portalName,
          },
        };
      }

      case 'CONTENT_OFFER_SAVE': {
        const settings = await loadSettings();
        const verification = verifyContentSenderOrigin(
          sender,
          settings.strictHttpsAutoFill,
          settings.excludedOrigins,
        );
        if (!verification.allowed || !verification.origin || !settings.promptSaveCredentials) {
          return { ok: false, error: 'Guardado omitido por política' };
        }
        const ctx = await requireUnlockedVault();
        if (!ctx.ok) return ctx;

        const existing = ctx.vault.entries.find(
          (e) => e.origin === verification.origin && e.username === message.username,
        );
        const id = existing?.id ?? crypto.randomUUID();
        const sealed = await sealCredentialEntry(ctx.sessionKeys, {
          id,
          portalName: message.portalName || new URL(verification.origin).hostname,
          origin: verification.origin,
          loginUrl: sender.tab?.url || verification.origin,
          username: message.username,
          password: message.password,
          autoFillPreferred: existing?.autoFillPreferred ?? true,
          createdAt: existing?.createdAt,
          updatedAt: Date.now(),
        });

        const nextEntries = existing
          ? ctx.vault.entries.map((e) => (e.id === id ? sealed : e))
          : [...ctx.vault.entries, sealed];
        const nextVault = commitVaultEntries(ctx.vault, ctx.sessionKeys, nextEntries);
        await saveStoredVault(nextVault);
        return { ok: true, savedId: id };
      }
    }
  };
}
