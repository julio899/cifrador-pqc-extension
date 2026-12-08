import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { base64ToBytes, bytesToBase64, utf8ToBytes } from '../src/crypto/encoding.js';
import { signVaultDigest } from '../src/crypto/pqc.js';
import {
  createNewVault,
  isVaultCanonicalSignatureValid,
  sealCredentialEntry,
  commitVaultEntries,
} from '../src/crypto/vault-envelope.js';
import { createRpcHandler } from '../src/background/rpc-handler.js';
import { ALARM_NAMES } from '../src/background/session-manager.js';
import { parseBackupFileText } from '../src/ui/backup-io.js';
import type { StoredVault } from '../src/shared/types.js';

const FAST_KDF = { m: 1024, t: 1, p: 1, pbkdf2Iterations: 1000 };
const EXT_ID = 'aegis-test-extension-id';

function sortKeysAlphabetically(value: unknown): unknown {
  if (Array.isArray(value)) {
    return value.map(sortKeysAlphabetically);
  }
  if (value !== null && typeof value === 'object') {
    const rec = value as Record<string, unknown>;
    const out: Record<string, unknown> = {};
    for (const key of Object.keys(rec).sort()) {
      if (rec[key] !== undefined) {
        out[key] = sortKeysAlphabetically(rec[key]);
      }
    }
    return out;
  }
  return value;
}

function createChromeMock() {
  const localStore = new Map<string, unknown>();
  const sessionStore = new Map<string, unknown>();
  const alarms = new Map<string, chrome.alarms.AlarmCreateInfo>();
  let activeTabUrl = 'https://github.com/login';
  const injectedMessages: unknown[] = [];

  const makeArea = (store: Map<string, unknown>, sortOnWrite: boolean) => ({
    async get(keys?: string | string[] | Record<string, unknown> | null) {
      if (!keys) {
        return Object.fromEntries(store.entries());
      }
      if (typeof keys === 'string') {
        return store.has(keys) ? { [keys]: structuredClone(store.get(keys)) } : {};
      }
      const keyList = Array.isArray(keys) ? keys : Object.keys(keys);
      const out: Record<string, unknown> = {};
      for (const k of keyList) {
        if (store.has(k)) {
          out[k] = structuredClone(store.get(k));
        }
      }
      return out;
    },
    async set(items: Record<string, unknown>) {
      for (const [k, v] of Object.entries(items)) {
        const cloned = JSON.parse(JSON.stringify(v));
        // Simula la serialización C++ base::Value::Dict de chrome.storage.local
        store.set(k, sortOnWrite ? sortKeysAlphabetically(cloned) : cloned);
      }
    },
    async remove(keys: string | string[]) {
      const list = Array.isArray(keys) ? keys : [keys];
      for (const k of list) store.delete(k);
    },
    async clear() {
      store.clear();
    },
    async setAccessLevel() {},
  });

  const chromeMock = {
    runtime: {
      id: EXT_ID,
      sendMessage: vi.fn(),
      getURL: (path: string) => `chrome-extension://${EXT_ID}/${path}`,
    },
    storage: {
      local: makeArea(localStore, true),
      session: makeArea(sessionStore, false),
    },
    alarms: {
      async create(name: string, info: chrome.alarms.AlarmCreateInfo) {
        alarms.set(name, info);
      },
      async clear(name: string) {
        return alarms.delete(name);
      },
      async get(name: string) {
        return alarms.get(name);
      },
    },
    tabs: {
      async query() {
        return [{ id: 101, url: activeTabUrl }];
      },
      async sendMessage(_tabId: number, payload: unknown) {
        injectedMessages.push(payload);
      },
    },
  };

  return {
    chromeMock,
    localStore,
    sessionStore,
    alarms,
    injectedMessages,
    setActiveTabUrl(url: string) {
      activeTabUrl = url;
    },
  };
}

function extensionSender(): chrome.runtime.MessageSender {
  return {
    id: EXT_ID,
    origin: `chrome-extension://${EXT_ID}`,
    url: `chrome-extension://${EXT_ID}/popup.html`,
  };
}

function webSender(url = 'https://github.com/login'): chrome.runtime.MessageSender {
  const origin = new URL(url).origin;
  return {
    id: EXT_ID,
    origin,
    frameId: 0,
    tab: { id: 101, url } as chrome.tabs.Tab,
  };
}

describe('Flujos End-to-End de Bóveda, Bloqueo/Desbloqueo y Respaldo', () => {
  let env: ReturnType<typeof createChromeMock>;

  beforeEach(() => {
    env = createChromeMock();
    vi.stubGlobal('chrome', env.chromeMock);
  });

  afterEach(() => {
    vi.restoreAllMocks();
    vi.unstubAllGlobals();
  });

  it('crea Clave Maestra, guarda credenciales, bloquea y desbloquea correctamente tras persistencia en Chrome Storage', async () => {
    const handleRpc = createRpcHandler({ kdfParams: FAST_KDF });
    const master = 'Mi-Clave-Maestra-Segura-2026!';

    // Rechaza clave corta (< 10 caracteres)
    const shortRes = await handleRpc(
      { type: 'VAULT_INITIALIZE', masterPassword: 'corta' },
      extensionSender(),
    );
    expect(shortRes.ok).toBe(false);

    // Creación de Clave Maestra
    const initRes = await handleRpc(
      { type: 'VAULT_INITIALIZE', masterPassword: master },
      extensionSender(),
    );
    expect(initRes.ok).toBe(true);
    if (!initRes.ok || !('status' in initRes)) throw new Error('Expected status');
    expect(initRes.status.initialized).toBe(true);
    expect(initRes.status.unlocked).toBe(true);
    expect(env.alarms.has(ALARM_NAMES.AUTO_LOCK)).toBe(true);

    // No debe existir doble inicialización
    const dupRes = await handleRpc(
      { type: 'VAULT_INITIALIZE', masterPassword: master },
      extensionSender(),
    );
    expect(dupRes.ok).toBe(false);

    // Guardar una credencial cifrada
    const saveRes = await handleRpc(
      {
        type: 'CREDENTIAL_SAVE',
        payload: {
          portalName: 'GitHub',
          origin: 'https://github.com',
          loginUrl: 'https://github.com/login',
          username: 'julio899',
          password: 'GitHubSecret#Password2026',
          notes: 'Cuenta personal',
          autoFillPreferred: true,
        },
      },
      extensionSender(),
    );
    expect(saveRes.ok).toBe(true);
    if (!saveRes.ok || !('savedId' in saveRes)) throw new Error('Expected savedId');
    const savedId = saveRes.savedId;

    // Verificar que en storage.local nunca se guarda la Clave Maestra ni la contraseña en claro
    const rawLocalJson = JSON.stringify(Array.from(env.localStore.entries()));
    expect(rawLocalJson).not.toContain(master);
    expect(rawLocalJson).not.toContain('GitHubSecret#Password2026');

    // Bloqueo explícito (Bóveda Bloqueada)
    const lockRes = await handleRpc({ type: 'VAULT_LOCK' }, extensionSender());
    expect(lockRes.ok).toBe(true);
    if (!lockRes.ok || !('status' in lockRes)) throw new Error('Expected status');
    expect(lockRes.status.unlocked).toBe(false);
    expect(lockRes.status.entryCount).toBe(1);
    expect(env.alarms.has(ALARM_NAMES.AUTO_LOCK)).toBe(false);

    // Mientras está bloqueada, toda operación sensible debe fallar con "Bóveda bloqueada"
    const listLocked = await handleRpc({ type: 'CREDENTIALS_LIST_MASKED' }, extensionSender());
    expect(listLocked).toEqual({ ok: false, error: 'Bóveda bloqueada' });

    const revealLocked = await handleRpc({ type: 'CREDENTIAL_REVEAL', id: savedId }, extensionSender());
    expect(revealLocked).toEqual({ ok: false, error: 'Bóveda bloqueada' });

    const exportLocked = await handleRpc(
      { type: 'BACKUP_EXPORT', masterPassword: master },
      extensionSender(),
    );
    expect(exportLocked).toEqual({ ok: false, error: 'Desbloquea la bóveda antes de exportar' });

    const portalLocked = await handleRpc({ type: 'CONTENT_QUERY_PORTAL' }, webSender());
    expect(portalLocked.ok).toBe(true);
    if (portalLocked.ok && 'portalState' in portalLocked) {
      expect(portalLocked.portalState.unlocked).toBe(false);
      expect(portalLocked.portalState.accounts).toEqual([]);
    }

    // Desbloqueo tras Bóveda Bloqueada usando la Clave Maestra (con llaves reordenadas en storage.local)
    const unlockRes = await handleRpc(
      { type: 'VAULT_UNLOCK', masterPassword: master },
      extensionSender(),
    );
    expect(unlockRes.ok).toBe(true);
    if (!unlockRes.ok || !('status' in unlockRes)) throw new Error('Expected status');
    expect(unlockRes.status.unlocked).toBe(true);
    expect(env.alarms.has(ALARM_NAMES.AUTO_LOCK)).toBe(true);

    // Verificar que las credenciales se descifran íntegras después de desbloquear
    const revealRes = await handleRpc({ type: 'CREDENTIAL_REVEAL', id: savedId }, extensionSender());
    expect(revealRes.ok).toBe(true);
    if (revealRes.ok && 'revealed' in revealRes) {
      expect(revealRes.revealed.username).toBe('julio899');
      expect(revealRes.revealed.password).toBe('GitHubSecret#Password2026');
      expect(revealRes.revealed.notes).toBe('Cuenta personal');
    }

    // Simular bloqueo automático por expiración de sesión (pérdida de chrome.storage.session)
    await env.chromeMock.storage.session.clear();
    const afterAutoLock = await handleRpc({ type: 'VAULT_STATUS' }, extensionSender());
    expect(afterAutoLock.ok).toBe(true);
    if (afterAutoLock.ok && 'status' in afterAutoLock) {
      expect(afterAutoLock.status.unlocked).toBe(false);
    }

    const unlockAgain = await handleRpc(
      { type: 'VAULT_UNLOCK', masterPassword: master },
      extensionSender(),
    );
    expect(unlockAgain.ok).toBe(true);
  });

  it('activa bloqueo temporal exponencial tras 3 intentos fallidos y lo limpia al desbloquear con Clave Maestra válida', async () => {
    const handleRpc = createRpcHandler({ kdfParams: FAST_KDF });
    const master = 'Clave-Con-Lockout-2026!';
    await handleRpc({ type: 'VAULT_INITIALIZE', masterPassword: master }, extensionSender());
    await handleRpc({ type: 'VAULT_LOCK' }, extensionSender());

    let now = 1_700_000_000_000;
    vi.spyOn(Date, 'now').mockImplementation(() => now);

    const fail1 = await handleRpc({ type: 'VAULT_UNLOCK', masterPassword: 'wrong-1' }, extensionSender());
    expect(fail1.ok).toBe(false);
    if (!fail1.ok) expect(fail1.lockedUntil).toBeUndefined();

    const fail2 = await handleRpc({ type: 'VAULT_UNLOCK', masterPassword: 'wrong-2' }, extensionSender());
    expect(fail2.ok).toBe(false);
    if (!fail2.ok) expect(fail2.lockedUntil).toBeUndefined();

    const fail3 = await handleRpc({ type: 'VAULT_UNLOCK', masterPassword: 'wrong-3' }, extensionSender());
    expect(fail3.ok).toBe(false);
    if (!fail3.ok) {
      expect(fail3.lockedUntil).toBe(now + 5000);
    }

    // Durante los 5s de espera incluso la clave correcta debe ser bloqueada temporalmente
    const duringLockout = await handleRpc({ type: 'VAULT_UNLOCK', masterPassword: master }, extensionSender());
    expect(duringLockout.ok).toBe(false);
    if (!duringLockout.ok) {
      expect(duringLockout.error).toMatch(/Demasiados intentos/);
      expect(duringLockout.lockedUntil).toBe(now + 5000);
    }

    // Al pasar los 5 segundos, la Clave Maestra desbloquea y resetea intentos fallidos
    now += 6000;
    const unlocked = await handleRpc({ type: 'VAULT_UNLOCK', masterPassword: master }, extensionSender());
    expect(unlocked.ok).toBe(true);
    if (unlocked.ok && 'status' in unlocked) {
      expect(unlocked.status.unlocked).toBe(true);
      expect(unlocked.status.failedAttempts).toBe(0);
      expect(unlocked.status.lockedUntil).toBeUndefined();
    }
  });

  it('exporta un respaldo .pqc-vault descargable y permite restaurarlo tanto sobre bóveda nueva como bloqueada', async () => {
    const handleRpc = createRpcHandler({ kdfParams: FAST_KDF });
    const master = 'Clave-Para-Respaldo-2026!';

    await handleRpc({ type: 'VAULT_INITIALIZE', masterPassword: master }, extensionSender());
    const saved = await handleRpc(
      {
        type: 'CREDENTIAL_SAVE',
        payload: {
          portalName: 'Banco Nacional',
          origin: 'https://banco.example.com',
          loginUrl: 'https://banco.example.com/acceso',
          username: 'cliente01',
          password: 'Bank#Vault#Secret2026',
          notes: 'PIN 4321',
          autoFillPreferred: true,
        },
      },
      extensionSender(),
    );
    if (!saved.ok || !('savedId' in saved)) throw new Error('Expected savedId');

    // Rechaza exportación si la clave de confirmación es incorrecta
    const badExport = await handleRpc(
      { type: 'BACKUP_EXPORT', masterPassword: 'clave-incorrecta' },
      extensionSender(),
    );
    expect(badExport.ok).toBe(false);

    // Exporta el respaldo válido y simula guardado como archivo JSON en el equipo del usuario
    const exportRes = await handleRpc(
      { type: 'BACKUP_EXPORT', masterPassword: master },
      extensionSender(),
    );
    expect(exportRes.ok).toBe(true);
    if (!exportRes.ok || !('backup' in exportRes)) throw new Error('Expected backup');
    const serializedFile = JSON.stringify(exportRes.backup, null, 2);

    // El usuario carga posteriormente el archivo desde su equipo
    const parsedBackup = parseBackupFileText(serializedFile);

    // Escenario A: restauración tras borrar almacenamiento (reinstalación / nuevo equipo)
    await env.chromeMock.storage.local.clear();
    await env.chromeMock.storage.session.clear();

    const emptyStatus = await handleRpc({ type: 'VAULT_STATUS' }, extensionSender());
    expect(emptyStatus.ok).toBe(true);
    if (emptyStatus.ok && 'status' in emptyStatus) {
      expect(emptyStatus.status.initialized).toBe(false);
    }

    // Rechaza clave incorrecta al intentar restaurar
    const wrongImport = await handleRpc(
      { type: 'BACKUP_IMPORT', backup: parsedBackup, masterPassword: 'incorrecta' },
      extensionSender(),
    );
    expect(wrongImport.ok).toBe(false);

    // Restauración exitosa
    const importRes = await handleRpc(
      { type: 'BACKUP_IMPORT', backup: parsedBackup, masterPassword: master },
      extensionSender(),
    );
    expect(importRes.ok).toBe(true);
    if (!importRes.ok || !('status' in importRes)) throw new Error('Expected status');
    expect(importRes.status.initialized).toBe(true);
    expect(importRes.status.unlocked).toBe(true);
    expect(importRes.status.entryCount).toBe(1);
    expect(env.alarms.has(ALARM_NAMES.AUTO_LOCK)).toBe(true);

    const restoredReveal = await handleRpc(
      { type: 'CREDENTIAL_REVEAL', id: saved.savedId },
      extensionSender(),
    );
    expect(restoredReveal.ok).toBe(true);
    if (restoredReveal.ok && 'revealed' in restoredReveal) {
      expect(restoredReveal.revealed.password).toBe('Bank#Vault#Secret2026');
      expect(restoredReveal.revealed.notes).toBe('PIN 4321');
    }

    // Escenario B: eliminar credencial localmente, bloquear la bóveda y restaurar desde Bóveda Bloqueada
    await handleRpc({ type: 'CREDENTIAL_DELETE', id: saved.savedId }, extensionSender());
    await handleRpc({ type: 'VAULT_LOCK' }, extensionSender());

    const reImportRes = await handleRpc(
      { type: 'BACKUP_IMPORT', backup: parsedBackup, masterPassword: master },
      extensionSender(),
    );
    expect(reImportRes.ok).toBe(true);
    if (reImportRes.ok && 'status' in reImportRes) {
      expect(reImportRes.status.unlocked).toBe(true);
      expect(reImportRes.status.entryCount).toBe(1);
    }

    // Bloquea nuevamente la bóveda restaurada y valida que la Clave Maestra la desbloquea
    await handleRpc({ type: 'VAULT_LOCK' }, extensionSender());
    const unlockRestored = await handleRpc(
      { type: 'VAULT_UNLOCK', masterPassword: master },
      extensionSender(),
    );
    expect(unlockRestored.ok).toBe(true);
    const listAfterRestore = await handleRpc({ type: 'CREDENTIALS_LIST_MASKED' }, extensionSender());
    expect(listAfterRestore.ok).toBe(true);
    if (listAfterRestore.ok && 'credentials' in listAfterRestore) {
      expect(listAfterRestore.credentials).toHaveLength(1);
      expect(listAfterRestore.credentials[0]?.portalName).toBe('Banco Nacional');
    }
  });

  it('rota la Clave Maestra, invalida la anterior y desbloquea con la nueva tras bloqueo', async () => {
    const handleRpc = createRpcHandler({ kdfParams: FAST_KDF });
    const oldMaster = 'Clave-Inicial-2026!';
    const newMaster = 'Clave-Rotada-2027!';

    await handleRpc({ type: 'VAULT_INITIALIZE', masterPassword: oldMaster }, extensionSender());
    const saved = await handleRpc(
      {
        type: 'CREDENTIAL_SAVE',
        payload: {
          portalName: 'Cloud',
          origin: 'https://cloud.example.com',
          loginUrl: 'https://cloud.example.com',
          username: 'root',
          password: 'Cloud#RootPassword',
          autoFillPreferred: true,
        },
      },
      extensionSender(),
    );
    if (!saved.ok || !('savedId' in saved)) throw new Error('Expected savedId');

    const badRotate = await handleRpc(
      { type: 'VAULT_ROTATE_MASTER', currentPassword: 'wrong', newPassword: newMaster },
      extensionSender(),
    );
    expect(badRotate.ok).toBe(false);

    const rotateRes = await handleRpc(
      { type: 'VAULT_ROTATE_MASTER', currentPassword: oldMaster, newPassword: newMaster },
      extensionSender(),
    );
    expect(rotateRes.ok).toBe(true);

    await handleRpc({ type: 'VAULT_LOCK' }, extensionSender());

    const tryOld = await handleRpc(
      { type: 'VAULT_UNLOCK', masterPassword: oldMaster },
      extensionSender(),
    );
    expect(tryOld.ok).toBe(false);

    const tryNew = await handleRpc(
      { type: 'VAULT_UNLOCK', masterPassword: newMaster },
      extensionSender(),
    );
    expect(tryNew.ok).toBe(true);

    const revealed = await handleRpc({ type: 'CREDENTIAL_REVEAL', id: saved.savedId }, extensionSender());
    expect(revealed.ok).toBe(true);
    if (revealed.ok && 'revealed' in revealed) {
      expect(revealed.revealed.password).toBe('Cloud#RootPassword');
    }
  });

  it('migra automáticamente una bóveda heredada de chrome.storage al desbloquear', async () => {
    const master = 'Clave-Heredada-2026!';
    const { vault, sessionKeys } = await createNewVault(master, FAST_KDF);
    const entry = await sealCredentialEntry(sessionKeys, {
      id: 'legacy-1',
      portalName: 'Portal Heredado',
      origin: 'https://legacy.test',
      loginUrl: 'https://legacy.test/login',
      username: 'user',
      password: 'LegacyPassword!123',
      autoFillPreferred: true,
    });
    const canonical = commitVaultEntries(vault, sessionKeys, [entry]);
    // Re-firmar con JSON.stringify en orden original antes de guardar en chrome.storage.local
    const legacySig = signVaultDigest(
      base64ToBytes(sessionKeys.mlDsaSk),
      utf8ToBytes(JSON.stringify({ header: canonical.header, entries: canonical.entries })),
    );
    const legacyVault: StoredVault = {
      ...canonical,
      signatureMlDsa87: bytesToBase64(legacySig),
    };
    await env.chromeMock.storage.local.set({ aegis_vault_v1: legacyVault });

    const handleRpc = createRpcHandler({ kdfParams: FAST_KDF });
    const unlockRes = await handleRpc(
      { type: 'VAULT_UNLOCK', masterPassword: master },
      extensionSender(),
    );
    expect(unlockRes.ok).toBe(true);

    const storedAfter = (await env.chromeMock.storage.local.get('aegis_vault_v1'))
      .aegis_vault_v1 as StoredVault;
    expect(isVaultCanonicalSignatureValid(storedAfter)).toBe(true);
  });

  it('valida ciclo completo con parámetros KDF reales de producción CNSA 2.0 (64 MiB Argon2id + 600k PBKDF2)', async () => {
    const handleRpc = createRpcHandler();
    const master = 'Produccion-CNSA2-Master-2026!';

    const init = await handleRpc(
      { type: 'VAULT_INITIALIZE', masterPassword: master },
      extensionSender(),
    );
    expect(init.ok).toBe(true);

    const saved = await handleRpc(
      {
        type: 'CREDENTIAL_SAVE',
        payload: {
          portalName: 'Prod Portal',
          origin: 'https://prod.example.com',
          loginUrl: 'https://prod.example.com',
          username: 'admin',
          password: 'ProdSecret#Value99',
          autoFillPreferred: true,
        },
      },
      extensionSender(),
    );
    expect(saved.ok).toBe(true);
    if (!saved.ok || !('savedId' in saved)) throw new Error('Expected savedId');

    await handleRpc({ type: 'VAULT_LOCK' }, extensionSender());

    const unlocked = await handleRpc(
      { type: 'VAULT_UNLOCK', masterPassword: master },
      extensionSender(),
    );
    expect(unlocked.ok).toBe(true);

    const backupRes = await handleRpc(
      { type: 'BACKUP_EXPORT', masterPassword: master },
      extensionSender(),
    );
    expect(backupRes.ok).toBe(true);
    if (!backupRes.ok || !('backup' in backupRes)) throw new Error('Expected backup');

    await env.chromeMock.storage.local.clear();
    await env.chromeMock.storage.session.clear();

    const imported = await handleRpc(
      { type: 'BACKUP_IMPORT', backup: backupRes.backup, masterPassword: master },
      extensionSender(),
    );
    expect(imported.ok).toBe(true);

    const revealed = await handleRpc(
      { type: 'CREDENTIAL_REVEAL', id: saved.savedId },
      extensionSender(),
    );
    expect(revealed.ok).toBe(true);
    if (revealed.ok && 'revealed' in revealed) {
      expect(revealed.revealed.password).toBe('ProdSecret#Value99');
    }
  });

  it('gestiona notas cifradas, firma/verificación ML-DSA-87, rotación y respaldo .pqc-vault', async () => {
    const handleRpc = createRpcHandler({ kdfParams: FAST_KDF });
    const master = 'Notas-Workflow-Master-2026!';
    const rotatedMaster = 'Notas-Workflow-Rotated-2027!';

    await handleRpc({ type: 'VAULT_INITIALIZE', masterPassword: master }, extensionSender());

    const first = await handleRpc(
      {
        type: 'NOTE_SAVE',
        payload: {
          title: 'Credenciales SSH',
          content: 'Host bastion.internal\nFingerprint: 0xAA11',
          category: 'apikey',
          pinned: false,
        },
      },
      extensionSender(),
    );
    expect(first.ok).toBe(true);
    if (!first.ok || !('savedId' in first)) throw new Error('Expected savedId');

    const second = await handleRpc(
      {
        type: 'NOTE_SAVE',
        payload: {
          title: 'Declaración Firmada',
          content: 'Mensaje secreto firmado con ML-DSA-87',
          category: 'signed-message',
          pinned: true,
        },
      },
      extensionSender(),
    );
    expect(second.ok).toBe(true);
    if (!second.ok || !('savedId' in second)) throw new Error('Expected savedId');

    const rawStorage = JSON.stringify(Array.from(env.localStore.entries()));
    expect(rawStorage).not.toContain('Mensaje secreto firmado con ML-DSA-87');
    expect(rawStorage).not.toContain('Host bastion.internal');

    const listed = await handleRpc({ type: 'NOTES_LIST_MASKED' }, extensionSender());
    expect(listed.ok).toBe(true);
    if (!listed.ok || !('notes' in listed)) throw new Error('Expected notes');
    expect(listed.notes).toHaveLength(2);
    expect(listed.notes[0]?.id).toBe(second.savedId);
    expect(listed.notes[0]?.pinned).toBe(true);

    const revealed = await handleRpc({ type: 'NOTE_REVEAL', id: second.savedId }, extensionSender());
    expect(revealed.ok).toBe(true);
    if (!revealed.ok || !('revealedNote' in revealed)) throw new Error('Expected revealedNote');
    expect(revealed.revealedNote.content).toBe('Mensaje secreto firmado con ML-DSA-87');
    expect(revealed.revealedNote.signatureValid).toBe(true);
    expect(rawStorage).not.toContain(revealed.revealedNote.contentSha384);

    const verifyOk = await handleRpc(
      {
        type: 'NOTE_VERIFY_MESSAGE',
        rawInput: JSON.stringify(revealed.revealedNote.signedEnvelope),
      },
      extensionSender(),
    );
    expect(verifyOk.ok).toBe(true);
    if (verifyOk.ok && 'verification' in verifyOk) {
      expect(verifyOk.verification.valid).toBe(true);
      expect(verifyOk.verification.trustedOwnVault).toBe(true);
    }

    const pinRes = await handleRpc({ type: 'NOTE_TOGGLE_PIN', id: first.savedId }, extensionSender());
    expect(pinRes.ok).toBe(true);

    const rotRes = await handleRpc(
      {
        type: 'VAULT_ROTATE_MASTER',
        currentPassword: master,
        newPassword: rotatedMaster,
      },
      extensionSender(),
    );
    expect(rotRes.ok).toBe(true);

    const bkpRes = await handleRpc(
      { type: 'BACKUP_EXPORT', masterPassword: rotatedMaster },
      extensionSender(),
    );
    expect(bkpRes.ok).toBe(true);
    if (!bkpRes.ok || !('backup' in bkpRes)) throw new Error('Expected backup');

    await env.chromeMock.storage.local.clear();
    await env.chromeMock.storage.session.clear();

    const restoredRes = await handleRpc(
      { type: 'BACKUP_IMPORT', backup: bkpRes.backup, masterPassword: rotatedMaster },
      extensionSender(),
    );
    expect(restoredRes.ok).toBe(true);
    if (restoredRes.ok && 'status' in restoredRes) {
      expect(restoredRes.status.noteCount).toBe(2);
    }

    const delRes = await handleRpc({ type: 'NOTE_DELETE', id: first.savedId }, extensionSender());
    expect(delRes.ok).toBe(true);
    const listAfterDel = await handleRpc({ type: 'NOTES_LIST_MASKED' }, extensionSender());
    if (listAfterDel.ok && 'notes' in listAfterDel) {
      expect(listAfterDel.notes).toHaveLength(1);
    }

    await handleRpc({ type: 'VAULT_LOCK' }, extensionSender());
    const lockedReveal = await handleRpc(
      { type: 'NOTE_REVEAL', id: second.savedId },
      extensionSender(),
    );
    expect(lockedReveal).toEqual({ ok: false, error: 'Bóveda bloqueada' });
  });
});
