import type { BackupFileEnvelope } from '../crypto/vault-envelope.js';

export const MAX_BACKUP_FILE_BYTES = 16 * 1024 * 1024;
const ML_DSA_87_PUBLIC_KEY_BYTES = 2592;
const ML_DSA_87_SIGNATURE_BYTES = 4627;
const MASTER_SALT_BYTES = 32;
const AES_GCM_IV_BYTES = 12;
const AES_GCM_MIN_CIPHERTEXT_BYTES = 16;
const FORBIDDEN_JSON_KEYS = new Set(['__proto__', 'constructor', 'prototype']);

function isPlainRecord(value: unknown): value is Record<string, unknown> {
  return Boolean(value) && typeof value === 'object' && !Array.isArray(value);
}

function decodeStrictBase64(value: unknown): Uint8Array | null {
  if (typeof value !== 'string' || value.length === 0 || value.length % 4 !== 0) {
    return null;
  }
  if (!/^[A-Za-z0-9+/]+={0,2}$/.test(value)) {
    return null;
  }
  try {
    const binary = atob(value);
    const bytes = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i++) {
      bytes[i] = binary.charCodeAt(i);
    }
    return bytes;
  } catch {
    return null;
  }
}

export function buildBackupFilename(date: Date = new Date()): string {
  const safeDate = Number.isFinite(date.getTime()) ? date : new Date();
  return `aegis-pqc-backup-${safeDate.toISOString().slice(0, 10)}.pqc-vault`;
}

/**
 * Descarga el respaldo .pqc-vault en el equipo del usuario manteniendo la URL del Blob
 * vigente el tiempo suficiente para que el gestor de descargas complete la escritura.
 */
export function downloadBackupFile(
  backup: BackupFileEnvelope,
  revokeDelayMs = 30_000,
): string {
  const filename = buildBackupFilename();
  const blob = new Blob([JSON.stringify(backup, null, 2)], {
    type: 'application/json',
  });
  const url = URL.createObjectURL(blob);
  const anchor = document.createElement('a');
  anchor.href = url;
  anchor.download = filename;
  anchor.style.display = 'none';
  document.body.appendChild(anchor);
  anchor.click();
  anchor.remove();
  window.setTimeout(() => {
    URL.revokeObjectURL(url);
  }, revokeDelayMs);
  return filename;
}

/**
 * Parsea y valida estrictamente la estructura y límites de un archivo de respaldo .pqc-vault.
 */
export function parseBackupFileText(rawText: string): BackupFileEnvelope {
  if (typeof rawText !== 'string' || rawText.length > MAX_BACKUP_FILE_BYTES) {
    throw new Error('El archivo de respaldo excede el tamaño máximo permitido (16 MB)');
  }

  let parsed: unknown;
  let hasForbiddenKey = false;
  try {
    parsed = JSON.parse(rawText, (key, value) => {
      if (FORBIDDEN_JSON_KEYS.has(key)) {
        hasForbiddenKey = true;
        return undefined;
      }
      return value;
    });
  } catch {
    throw new Error('Archivo de respaldo inválido: no contiene JSON válido');
  }

  if (hasForbiddenKey || !isPlainRecord(parsed)) {
    throw new Error('Archivo de respaldo .pqc-vault inválido');
  }

  const version = parsed.version;
  const kdf = parsed.kdf;
  const encryptedVault = parsed.encryptedVault;

  if (
    parsed.format !== 'AEGIS-PQC-CNSA2-BACKUP' ||
    (version !== 1 && version !== 2) ||
    typeof parsed.exportedAt !== 'number' ||
    !Number.isFinite(parsed.exportedAt) ||
    parsed.exportedAt <= 0 ||
    !isPlainRecord(kdf) ||
    kdf.algorithm !== 'Argon2id+PBKDF2-SHA512+HKDF-SHA512' ||
    typeof kdf.saltBase64 !== 'string' ||
    kdf.saltBase64 !== parsed.saltBase64 ||
    !isPlainRecord(kdf.argon2) ||
    !isPlainRecord(encryptedVault)
  ) {
    throw new Error('El archivo no corresponde a un respaldo válido de Aegis PQC (.pqc-vault)');
  }

  const { m, t, p } = kdf.argon2;
  const { pbkdf2Iterations } = kdf;
  if (
    typeof m !== 'number' ||
    !Number.isInteger(m) ||
    m < 256 ||
    m > 262_144 ||
    typeof t !== 'number' ||
    !Number.isInteger(t) ||
    t < 1 ||
    t > 16 ||
    typeof p !== 'number' ||
    !Number.isInteger(p) ||
    p < 1 ||
    p > 8 ||
    typeof pbkdf2Iterations !== 'number' ||
    !Number.isInteger(pbkdf2Iterations) ||
    pbkdf2Iterations < 1_000 ||
    pbkdf2Iterations > 2_000_000
  ) {
    throw new Error('Parámetros KDF fuera de rango seguro');
  }

  const saltBytes = decodeStrictBase64(parsed.saltBase64);
  const ivBytes = decodeStrictBase64(encryptedVault.iv);
  const ciphertextBytes = decodeStrictBase64(encryptedVault.ciphertext);
  const pkBytes = decodeStrictBase64(parsed.mlDsaPk);
  const sigBytes = decodeStrictBase64(parsed.signatureMlDsa87);

  if (
    !saltBytes ||
    saltBytes.length !== MASTER_SALT_BYTES ||
    !ivBytes ||
    ivBytes.length !== AES_GCM_IV_BYTES ||
    !ciphertextBytes ||
    ciphertextBytes.length < AES_GCM_MIN_CIPHERTEXT_BYTES ||
    !pkBytes ||
    pkBytes.length !== ML_DSA_87_PUBLIC_KEY_BYTES ||
    !sigBytes ||
    sigBytes.length !== ML_DSA_87_SIGNATURE_BYTES
  ) {
    throw new Error('El archivo no corresponde a un respaldo válido de Aegis PQC (.pqc-vault)');
  }

  return {
    format: 'AEGIS-PQC-CNSA2-BACKUP',
    version: version as BackupFileEnvelope['version'],
    exportedAt: parsed.exportedAt,
    saltBase64: parsed.saltBase64 as string,
    kdf: {
      algorithm: 'Argon2id+PBKDF2-SHA512+HKDF-SHA512',
      saltBase64: kdf.saltBase64 as string,
      argon2: { m, t, p },
      pbkdf2Iterations,
    },
    encryptedVault: {
      iv: encryptedVault.iv as string,
      ciphertext: encryptedVault.ciphertext as string,
    },
    mlDsaPk: parsed.mlDsaPk as string,
    signatureMlDsa87: parsed.signatureMlDsa87 as string,
  };
}

export function isExtensionOptionsPage(): boolean {
  return window.location.pathname.endsWith('options.html');
}

export function isRestoreViewRequested(): boolean {
  return new URLSearchParams(window.location.search).get('view') === 'restore';
}

/**
 * Abre la vista completa de opciones enfocada en restauración para evitar que Chrome
 * cierre el popup al abrir el selector nativo de archivos del sistema operativo.
 */
export async function openRestoreInOptionsPage(): Promise<void> {
  if (typeof chrome !== 'undefined' && chrome.tabs?.create && chrome.runtime?.getURL) {
    await chrome.tabs.create({
      url: chrome.runtime.getURL('options.html?view=restore'),
    });
    return;
  }
  if (typeof chrome !== 'undefined' && chrome.runtime?.openOptionsPage) {
    await chrome.runtime.openOptionsPage();
  }
}
