import { afterEach, describe, expect, it, vi } from 'vitest';
import { createSignedMessageEnvelope } from '../src/crypto/signed-notes.js';
import { createNewVault, exportEncryptedBackup } from '../src/crypto/vault-envelope.js';
import { base64ToBytes, bytesToBase64 } from '../src/crypto/encoding.js';
import {
  MAX_BACKUP_FILE_BYTES,
  buildBackupFilename,
  downloadBackupFile,
  parseBackupFileText,
} from '../src/ui/backup-io.js';
import {
  downloadArmoredSignedNote,
  downloadJsonSignedNote,
  slugifyNoteTitle,
} from '../src/ui/note-io.js';
import { RpcError, callRpc, copySecretWithAutoClear } from '../src/ui/rpc-client.js';

const TEST_KDF = { m: 1024, t: 1, p: 1, pbkdf2Iterations: 1000 };

describe('Utilidades de Respaldo (.pqc-vault) y Cliente RPC', () => {
  afterEach(() => {
    vi.useRealTimers();
    vi.restoreAllMocks();
    vi.unstubAllGlobals();
  });

  it('genera nombre de archivo con extensión .pqc-vault y fecha ISO', () => {
    const date = new Date('2026-12-07T15:30:00.000Z');
    expect(buildBackupFilename(date)).toBe('aegis-pqc-backup-2026-12-07.pqc-vault');
  });

  it('descarga archivo .pqc-vault adjuntando enlace al DOM y difiriendo URL.revokeObjectURL', async () => {
    vi.useFakeTimers();

    const master = 'Download-Backup-Master-2026!';
    const { vault, sessionKeys } = await createNewVault(master, TEST_KDF);
    const backup = await exportEncryptedBackup(vault, sessionKeys, master);

    let capturedBlob: Blob | undefined;
    const createObjectURL = vi.fn((blob: Blob) => {
      capturedBlob = blob;
      return 'blob:aegis-pqc/test-backup';
    });
    const revokeObjectURL = vi.fn();

    const anchorMock = {
      href: '',
      download: '',
      style: { display: '' },
      click: vi.fn(),
      remove: vi.fn(),
    };
    const appendChild = vi.fn();
    const setTimeoutSpy = vi.fn((fn: () => void, ms?: number) => {
      return globalThis.setTimeout(fn, ms);
    });

    vi.stubGlobal('URL', { createObjectURL, revokeObjectURL });
    vi.stubGlobal('document', {
      createElement: vi.fn(() => anchorMock),
      body: { appendChild },
    });
    vi.stubGlobal('window', {
      setTimeout: setTimeoutSpy,
    });

    const filename = downloadBackupFile(backup, 30_000);

    expect(filename).toMatch(/^aegis-pqc-backup-\d{4}-\d{2}-\d{2}\.pqc-vault$/);
    expect(createObjectURL).toHaveBeenCalledTimes(1);
    expect(capturedBlob).toBeInstanceOf(Blob);
    expect(anchorMock.href).toBe('blob:aegis-pqc/test-backup');
    expect(anchorMock.download).toBe(filename);
    expect(appendChild).toHaveBeenCalledWith(anchorMock);
    expect(anchorMock.click).toHaveBeenCalledTimes(1);
    expect(anchorMock.remove).toHaveBeenCalledTimes(1);
    // No debe revocarse síncronamente para permitir guardar el archivo en el equipo
    expect(revokeObjectURL).not.toHaveBeenCalled();

    const parsed = parseBackupFileText(await capturedBlob!.text());
    expect(parsed.format).toBe('AEGIS-PQC-CNSA2-BACKUP');

    vi.advanceTimersByTime(30_000);
    expect(revokeObjectURL).toHaveBeenCalledWith('blob:aegis-pqc/test-backup');
  });

  it('rechaza archivos .pqc-vault con JSON inválido o estructura incompleta', () => {
    expect(() => parseBackupFileText('{not-json')).toThrow(/JSON válido/);
    expect(() => parseBackupFileText(JSON.stringify({ format: 'OTRO', version: 1 }))).toThrow(
      /respaldo válido/,
    );
  });

  it('propaga lockedUntil en RpcError cuando el Service Worker responde con bloqueo temporal', async () => {
    const lockedUntil = Date.now() + 15_000;
    vi.stubGlobal('chrome', {
      runtime: {
        sendMessage: vi.fn().mockResolvedValue({
          ok: false,
          error: 'Demasiados intentos fallidos',
          lockedUntil,
        }),
      },
    });

    await expect(
      callRpc({ type: 'VAULT_UNLOCK', masterPassword: 'bad' }),
    ).rejects.toSatisfy((err: unknown) => {
      return err instanceof RpcError && err.lockedUntil === lockedUntil;
    });
  });

  it('maneja fechas inválidas en buildBackupFilename sin lanzar RangeError', () => {
    expect(buildBackupFilename(new Date(Number.NaN))).toMatch(
      /^aegis-pqc-backup-\d{4}-\d{2}-\d{2}\.pqc-vault$/,
    );
  });

  it('rechaza backups sobredimensionados, arrays, prototype pollution, KDF fuera de rango y campos malformados', async () => {
    const master = 'Strict-Schema-Test-2026!';
    const { vault, sessionKeys } = await createNewVault(master, TEST_KDF);
    const backup = await exportEncryptedBackup(vault, sessionKeys, master);

    // Tamaño máximo DoS
    expect(() => parseBackupFileText(' '.repeat(MAX_BACKUP_FILE_BYTES + 1))).toThrow(
      /tamaño máximo/,
    );

    // Array en raíz
    expect(() => parseBackupFileText('[]')).toThrow(/inválido/);

    // Prototype pollution (__proto__, constructor, prototype)
    const withProto = `{"__proto__":{"polluted":true},${JSON.stringify(backup).slice(1)}`;
    expect(() => parseBackupFileText(withProto)).toThrow(/inválido/);

    const withConstructor = `{"constructor":{"prototype":{"x":1}},${JSON.stringify(backup).slice(1)}`;
    expect(() => parseBackupFileText(withConstructor)).toThrow(/inválido/);

    // KDF fuera de rango
    const badKdf = {
      ...backup,
      kdf: { ...backup.kdf, argon2: { ...backup.kdf.argon2, m: 999_999 } },
    };
    expect(() => parseBackupFileText(JSON.stringify(badKdf))).toThrow(/rango seguro/);

    // saltBase64 discrepante en kdf
    const mismatchedSalt = {
      ...backup,
      kdf: { ...backup.kdf, saltBase64: bytesToBase64(new Uint8Array(32).fill(7)) },
    };
    expect(() => parseBackupFileText(JSON.stringify(mismatchedSalt))).toThrow(/respaldo válido/);

    // Propiedades extra no pasan al objeto devuelto
    const withExtra = { ...backup, extraUntrusted: 'drop-me' };
    const clean = parseBackupFileText(JSON.stringify(withExtra));
    expect('extraUntrusted' in clean).toBe(false);
    expect(clean.version === 1 || clean.version === 2).toBe(true);

    // Acepta versión 1 heredada con estructura válida
    const v1 = { ...backup, version: 1 };
    expect(parseBackupFileText(JSON.stringify(v1)).version).toBe(1);
  });

  it('sanitiza nombres de archivo de notas y tolera timestamps fuera de rango al descargar', () => {
    vi.useFakeTimers();

    expect(slugifyNoteTitle('../../etc/passwd?foo=bar')).toBe('etc-passwd-foo-bar');
    expect(slugifyNoteTitle('---')).toBe('nota');
    expect(slugifyNoteTitle('a'.repeat(35) + '-bcdef')).not.toMatch(/-$/);

    const anchorMock = {
      href: '',
      download: '',
      style: { display: '' },
      click: vi.fn(),
      remove: vi.fn(),
    };
    vi.stubGlobal('URL', {
      createObjectURL: vi.fn(() => 'blob:aegis-pqc/note'),
      revokeObjectURL: vi.fn(),
    });
    vi.stubGlobal('document', {
      createElement: vi.fn(() => anchorMock),
      body: { appendChild: vi.fn() },
    });
    vi.stubGlobal('window', {
      setTimeout: (fn: () => void, ms?: number) => globalThis.setTimeout(fn, ms),
    });

    const master = 'Note-Download-Test-2026!';
    return createNewVault(master, TEST_KDF).then(({ sessionKeys }) => {
      const sk = base64ToBytes(sessionKeys.mlDsaSk);
      const envelope = createSignedMessageEnvelope(sessionKeys.mlDsaPk, sk, {
        title: '../Secret Seed!',
        content: 'word1 word2',
      });
      const txtName = downloadArmoredSignedNote(envelope);
      expect(txtName).toMatch(/^aegis-signed-note-secret-seed-\d{4}-\d{2}-\d{2}\.txt$/);

      // Simular timestamp corrupto fuera de ECMAScript Date range
      envelope.payload.signedAt = 1e20;

      expect(() => downloadArmoredSignedNote(envelope)).toThrow(/Marca de tiempo inválida/);

      const jsonName = downloadJsonSignedNote(envelope);
      expect(jsonName).toMatch(/^aegis-signed-note-secret-seed-\d{4}-\d{2}-\d{2}\.pqc-note\.json$/);
    });
  });

  it('envuelve errores de runtime/lastError en RpcError y programa limpieza en página si falla alarma', async () => {
    vi.useFakeTimers();

    vi.stubGlobal('chrome', {
      runtime: {
        lastError: { message: 'Extension context invalidated.' },
        sendMessage: vi.fn().mockRejectedValue(new Error('Receiving end does not exist.')),
      },
    });

    await expect(callRpc({ type: 'VAULT_STATUS' })).rejects.toSatisfy(
      (err: unknown) => err instanceof RpcError && err.message === 'Sin respuesta del Service Worker',
    );

    const writeText = vi.fn().mockResolvedValue(undefined);
    vi.stubGlobal('navigator', { clipboard: { writeText } });
    vi.stubGlobal('chrome', {
      runtime: {
        sendMessage: vi.fn().mockRejectedValue(new Error('Receiving end does not exist.')),
      },
    });

    const msg = await copySecretWithAutoClear('my-secret', 15, 'en');
    expect(msg).toBe('Copied to clipboard (in-page clear in 15s)');
    expect(writeText).toHaveBeenCalledWith('my-secret');

    vi.advanceTimersByTime(15_000);
    expect(writeText).toHaveBeenLastCalledWith('');
  });
});
