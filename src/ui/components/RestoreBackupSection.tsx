import { useState, type FormEvent } from 'react';
import { ExternalLink, Eye, EyeOff, KeyRound, Upload } from 'lucide-react';
import type { BackupFileEnvelope } from '../../crypto/vault-envelope.js';
import type { VaultStatusResponse } from '../../shared/types.js';
import {
  isExtensionOptionsPage,
  openRestoreInOptionsPage,
  parseBackupFileText,
} from '../backup-io.js';
import { RpcError, callRpc } from '../rpc-client.js';

interface Props {
  requireOverwriteConfirm: boolean;
  disabled?: boolean;
  submitLabel?: string;
  onRestored: (status: VaultStatusResponse) => void;
  onLockedUntil?: (lockedUntil?: number) => void;
}

export function RestoreBackupSection({
  requireOverwriteConfirm,
  disabled = false,
  submitLabel = 'Verificar firma e importar',
  onRestored,
  onLockedUntil,
}: Props) {
  const [backupFile, setBackupFile] = useState<BackupFileEnvelope | null>(null);
  const [fileName, setFileName] = useState<string | null>(null);
  const [masterPassword, setMasterPassword] = useState('');
  const [showPwd, setShowPwd] = useState(false);
  const [confirmOverwrite, setConfirmOverwrite] = useState(!requireOverwriteConfirm);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const inOptionsPage = isExtensionOptionsPage();

  if (!inOptionsPage) {
    return (
      <div className="space-y-2">
        <p className="text-[11px] text-[var(--text-secondary)] leading-relaxed">
          Para evitar que Chrome cierre la ventana emergente al abrir el explorador de archivos,
          la restauración se realiza en la vista completa.
        </p>
        <button
          type="button"
          onClick={() => {
            openRestoreInOptionsPage().catch(() => {});
          }}
          className="w-full py-2 px-3 rounded-lg text-xs font-semibold bg-[var(--bg-elevated)] hover:border-[var(--accent-primary)] border border-[var(--border-subtle)] flex items-center justify-center gap-1.5 cursor-pointer"
        >
          <ExternalLink className="w-3.5 h-3.5 text-[var(--accent-primary)]" />
          Abrir restaurador de respaldo .pqc-vault
        </button>
      </div>
    );
  }

  async function handleSubmit(e: FormEvent) {
    e.preventDefault();
    if (disabled || busy) return;
    if (!backupFile) {
      setError('Selecciona un archivo .pqc-vault primero.');
      return;
    }
    if (requireOverwriteConfirm && !confirmOverwrite) {
      setError('Confirma que deseas reemplazar la bóveda local actual.');
      return;
    }
    setBusy(true);
    setError(null);
    try {
      const res = await callRpc<{ ok: true; status: VaultStatusResponse }>({
        type: 'BACKUP_IMPORT',
        backup: backupFile,
        masterPassword,
      });
      setMasterPassword('');
      setBackupFile(null);
      setFileName(null);
      if (requireOverwriteConfirm) {
        setConfirmOverwrite(false);
      }
      onRestored(res.status);
    } catch (err) {
      if (err instanceof RpcError && err.lockedUntil) {
        onLockedUntil?.(err.lockedUntil);
      }
      setError(err instanceof Error ? err.message : 'Error importando respaldo');
    } finally {
      setBusy(false);
    }
  }

  return (
    <form onSubmit={handleSubmit} className="space-y-2.5">
      <label className="flex items-center gap-2 p-2.5 rounded-xl border border-dashed border-[var(--border-subtle)] bg-[var(--bg-base)] cursor-pointer text-xs text-[var(--text-secondary)] hover:border-[var(--accent-primary)]">
        <Upload className="w-4 h-4 text-[var(--accent-primary)] shrink-0" />
        <span className="truncate">
          {fileName ? `${fileName} (ML-DSA-87 listo)` : 'Seleccionar archivo .pqc-vault'}
        </span>
        <input
          type="file"
          accept=".pqc-vault,.json"
          className="hidden"
          onChange={async (e) => {
            const file = e.target.files?.[0];
            if (!file) return;
            try {
              const parsed = parseBackupFileText(await file.text());
              setBackupFile(parsed);
              setFileName(file.name);
              setError(null);
            } catch (err) {
              setBackupFile(null);
              setFileName(null);
              setError(err instanceof Error ? err.message : 'Archivo de respaldo inválido');
            }
          }}
        />
      </label>

      <div className="relative">
        <input
          type={showPwd ? 'text' : 'password'}
          value={masterPassword}
          onChange={(e) => setMasterPassword(e.target.value)}
          placeholder="Clave Maestra del respaldo"
          className="w-full px-3 py-2 pr-9 rounded-lg text-xs font-mono-secure bg-[var(--bg-base)] border border-[var(--border-subtle)] focus:outline-none focus:border-[var(--accent-primary)]"
          required
        />
        <button
          type="button"
          onClick={() => setShowPwd(!showPwd)}
          className="absolute right-2.5 top-1/2 -translate-y-1/2 text-[var(--text-secondary)] hover:text-[var(--text-primary)] cursor-pointer"
          title={showPwd ? 'Ocultar' : 'Mostrar'}
        >
          {showPwd ? <EyeOff className="w-4 h-4" /> : <Eye className="w-4 h-4" />}
        </button>
      </div>

      {requireOverwriteConfirm && (
        <label className="flex items-start gap-2 text-[11px] text-[var(--text-secondary)] cursor-pointer select-none">
          <input
            type="checkbox"
            checked={confirmOverwrite}
            onChange={(e) => setConfirmOverwrite(e.target.checked)}
            className="mt-0.5 accent-[var(--accent-primary)]"
          />
          <span>
            Entiendo que al restaurar este respaldo se reemplazará la bóveda local actual.
          </span>
        </label>
      )}

      {error && (
        <div className="p-2 rounded-lg text-xs bg-rose-500/10 border border-rose-500/40 text-rose-400">
          {error}
        </div>
      )}

      <button
        type="submit"
        disabled={busy || disabled}
        className="w-full py-2 px-3 rounded-lg text-xs font-semibold bg-[var(--accent-solid)] hover:opacity-95 text-white flex items-center justify-center gap-1.5 disabled:opacity-60 cursor-pointer"
      >
        <KeyRound className="w-3.5 h-3.5" />
        {busy ? 'Verificando ML-DSA-87 y descifrando...' : submitLabel}
      </button>
    </form>
  );
}
