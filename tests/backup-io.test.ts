import { afterEach, describe, expect, it, vi } from 'vitest';
import { createNewVault, exportEncryptedBackup } from '../src/crypto/vault-envelope.js';
import {
  buildBackupFilename,
  downloadBackupFile,
  parseBackupFileText,
} from '../src/ui/backup-io.js';
import { RpcError, callRpc } from '../src/ui/rpc-client.js';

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
});
