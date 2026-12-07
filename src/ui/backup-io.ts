import type { BackupFileEnvelope } from '../crypto/vault-envelope.js';

export function buildBackupFilename(date: Date = new Date()): string {
  return `aegis-pqc-backup-${date.toISOString().slice(0, 10)}.pqc-vault`;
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
 * Parsea y valida la estructura mínima de un archivo de respaldo .pqc-vault.
 */
export function parseBackupFileText(rawText: string): BackupFileEnvelope {
  let parsed: unknown;
  try {
    parsed = JSON.parse(rawText);
  } catch {
    throw new Error('Archivo de respaldo inválido: no contiene JSON válido');
  }

  if (!parsed || typeof parsed !== 'object') {
    throw new Error('Archivo de respaldo .pqc-vault inválido');
  }
  const obj = parsed as Partial<BackupFileEnvelope>;
  if (
    obj.format !== 'AEGIS-PQC-CNSA2-BACKUP' ||
    obj.version !== 1 ||
    typeof obj.exportedAt !== 'number' ||
    typeof obj.saltBase64 !== 'string' ||
    !obj.saltBase64 ||
    !obj.kdf ||
    !obj.kdf.argon2 ||
    !obj.encryptedVault ||
    typeof obj.encryptedVault.iv !== 'string' ||
    typeof obj.encryptedVault.ciphertext !== 'string' ||
    typeof obj.mlDsaPk !== 'string' ||
    !obj.mlDsaPk ||
    typeof obj.signatureMlDsa87 !== 'string' ||
    !obj.signatureMlDsa87
  ) {
    throw new Error('El archivo no corresponde a un respaldo válido de Aegis PQC (.pqc-vault)');
  }

  return obj as BackupFileEnvelope;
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
