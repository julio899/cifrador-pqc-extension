import { useRef, useState, type FormEvent } from 'react';
import { ExternalLink, Eye, EyeOff, KeyRound, Upload } from 'lucide-react';
import type { BackupFileEnvelope } from '../../crypto/vault-envelope.js';
import type { VaultStatusResponse } from '../../shared/types.js';
import {
  MAX_BACKUP_FILE_BYTES,
  isExtensionOptionsPage,
  openRestoreInOptionsPage,
  parseBackupFileText,
} from '../backup-io.js';
import { useI18n } from '../i18n-context.js';
import { RpcError, callRpc } from '../rpc-client.js';

interface Props {
  requireOverwriteConfirm: boolean;
  disabled?: boolean;
  submitLabel?: string;
  onRestored: (status: VaultStatusResponse) => void;
  onLockedUntil?: (lockedUntil?: number) => void;
  onBusyChange?: (busy: boolean) => void;
}

export function RestoreBackupSection({
  requireOverwriteConfirm,
  disabled = false,
  submitLabel,
  onRestored,
  onLockedUntil,
  onBusyChange,
}: Props) {
  const { t, formatError } = useI18n();
  const [backupFile, setBackupFile] = useState<BackupFileEnvelope | null>(null);
  const [fileName, setFileName] = useState<string | null>(null);
  const [masterPassword, setMasterPassword] = useState('');
  const [showPwd, setShowPwd] = useState(false);
  const [confirmOverwrite, setConfirmOverwrite] = useState(!requireOverwriteConfirm);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const submittingRef = useRef(false);
  const fileReadSeqRef = useRef(0);

  const inOptionsPage = isExtensionOptionsPage();

  if (!inOptionsPage) {
    return (
      <div className="space-y-2">
        <p className="text-[11px] text-[var(--text-secondary)] leading-relaxed">
          {t('restore.fullViewNotice')}
        </p>
        <button
          type="button"
          onClick={() => {
            openRestoreInOptionsPage().catch(() => {});
          }}
          className="w-full py-2 px-3 rounded-lg text-xs font-semibold bg-[var(--bg-elevated)] hover:border-[var(--accent-primary)] border border-[var(--border-subtle)] flex items-center justify-center gap-1.5 cursor-pointer"
        >
          <ExternalLink className="w-3.5 h-3.5 text-[var(--accent-primary)]" />
          {t('restore.openRestorerBtn')}
        </button>
      </div>
    );
  }

  async function handleSubmit(e: FormEvent) {
    e.preventDefault();
    if (disabled || busy || submittingRef.current) return;
    if (!backupFile) {
      setError(t('restore.errSelectFileFirst'));
      return;
    }
    if (requireOverwriteConfirm && !confirmOverwrite) {
      setError(t('restore.errConfirmOverwrite'));
      return;
    }
    submittingRef.current = true;
    setBusy(true);
    onBusyChange?.(true);
    setError(null);
    try {
      const res = await callRpc<{ ok: true; status: VaultStatusResponse }>({
        type: 'BACKUP_IMPORT',
        backup: backupFile,
        masterPassword,
      });
      setMasterPassword('');
      setShowPwd(false);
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
      setError(formatError(err, 'restore.errImportFallback'));
    } finally {
      submittingRef.current = false;
      setBusy(false);
      onBusyChange?.(false);
    }
  }

  return (
    <form onSubmit={handleSubmit} className="space-y-2.5">
      <label className="flex items-center gap-2 p-2.5 rounded-xl border border-dashed border-[var(--border-subtle)] bg-[var(--bg-base)] cursor-pointer text-xs text-[var(--text-secondary)] hover:border-[var(--accent-primary)]">
        <Upload className="w-4 h-4 text-[var(--accent-primary)] shrink-0" />
        <span className="truncate">
          {fileName ? t('restore.fileReady', { fileName }) : t('restore.selectFilePrompt')}
        </span>
        <input
          type="file"
          accept=".pqc-vault,.json"
          className="hidden"
          onChange={async (e) => {
            const inputEl = e.currentTarget;
            const file = inputEl.files?.[0];
            if (!file) return;
            const seq = ++fileReadSeqRef.current;
            try {
              if (file.size > MAX_BACKUP_FILE_BYTES) {
                throw new Error('El archivo de respaldo excede el tamaño máximo permitido (16 MB)');
              }
              const text = await file.text();
              if (seq !== fileReadSeqRef.current) return;
              const parsed = parseBackupFileText(text);
              setBackupFile(parsed);
              setFileName(file.name);
              setError(null);
            } catch (err) {
              if (seq !== fileReadSeqRef.current) return;
              setBackupFile(null);
              setFileName(null);
              setError(formatError(err, 'restore.errInvalidFileFallback'));
            } finally {
              inputEl.value = '';
            }
          }}
        />
      </label>

      <div className="relative">
        <input
          type={showPwd ? 'text' : 'password'}
          value={masterPassword}
          onChange={(e) => setMasterPassword(e.target.value)}
          placeholder={t('restore.masterPasswordPlaceholder')}
          className="w-full px-3 py-2 pr-9 rounded-lg text-xs font-mono-secure bg-[var(--bg-base)] border border-[var(--border-subtle)] focus:outline-none focus:border-[var(--accent-primary)]"
          required
        />
        <button
          type="button"
          onClick={() => setShowPwd(!showPwd)}
          className="absolute right-2.5 top-1/2 -translate-y-1/2 text-[var(--text-secondary)] hover:text-[var(--text-primary)] cursor-pointer"
          title={showPwd ? t('restore.hidePassword') : t('restore.showPassword')}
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
          <span>{t('restore.overwriteConfirmLabel')}</span>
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
        {busy ? t('restore.verifyingAndDecrypting') : (submitLabel ?? t('restore.defaultSubmit'))}
      </button>
    </form>
  );
}
