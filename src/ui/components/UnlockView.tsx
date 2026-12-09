import { useEffect, useRef, useState, type FormEvent } from 'react';
import { ChevronDown, ChevronUp, Eye, EyeOff, ShieldAlert, ShieldCheck, Upload } from 'lucide-react';
import type { VaultStatusResponse } from '../../shared/types.js';
import { useI18n } from '../i18n-context.js';
import { RpcError, callRpc } from '../rpc-client.js';
import { AegisAppIcon } from './AegisAppIcon.js';
import { LanguageSelector } from './LanguageSelector.js';
import { RestoreBackupSection } from './RestoreBackupSection.js';

interface Props {
  status: VaultStatusResponse;
  initialShowRestore?: boolean;
  onUnlocked: (nextStatus: VaultStatusResponse) => void;
}

export function UnlockView({ status, initialShowRestore = false, onUnlocked }: Props) {
  const { t, formatError } = useI18n();
  const [masterPassword, setMasterPassword] = useState('');
  const [showPwd, setShowPwd] = useState(false);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [lockedUntil, setLockedUntil] = useState<number | undefined>(status.lockedUntil);
  const [secondsLeft, setSecondsLeft] = useState(0);
  const [showRestore, setShowRestore] = useState(initialShowRestore);
  const submittingRef = useRef(false);

  useEffect(() => {
    setLockedUntil(status.lockedUntil);
  }, [status.lockedUntil]);

  useEffect(() => {
    if (!lockedUntil) {
      setSecondsLeft(0);
      return;
    }
    const update = () => {
      const diff = Math.max(0, Math.ceil((lockedUntil - Date.now()) / 1000));
      setSecondsLeft(diff);
      if (diff === 0) {
        setLockedUntil(undefined);
      }
    };
    update();
    const id = window.setInterval(update, 1000);
    return () => window.clearInterval(id);
  }, [lockedUntil]);

  async function handleUnlock(e: FormEvent) {
    e.preventDefault();
    if (loading || submittingRef.current || !masterPassword || secondsLeft > 0) return;
    submittingRef.current = true;
    setLoading(true);
    setError(null);
    try {
      const res = await callRpc<{ ok: true; status: VaultStatusResponse }>({
        type: 'VAULT_UNLOCK',
        masterPassword,
      });
      setMasterPassword('');
      setLockedUntil(undefined);
      onUnlocked(res.status);
    } catch (err) {
      if (err instanceof RpcError && err.lockedUntil) {
        setLockedUntil(err.lockedUntil);
      }
      setError(formatError(err, 'unlock.errUnlockFallback'));
    } finally {
      submittingRef.current = false;
      setLoading(false);
    }
  }

  return (
    <div className="flex flex-col h-full p-5 justify-between overflow-y-auto">
      <div>
        <div className="flex justify-end mb-1">
          <LanguageSelector />
        </div>

        <AegisAppIcon className="w-12 h-12 rounded-2xl mx-auto mb-4" />
        <h1 className="font-display text-lg font-bold text-center">{t('unlock.title')}</h1>
        <p className="text-xs text-center text-[var(--text-secondary)] mt-1">
          {status.entryCount}{' '}
          {status.entryCount === 1 ? t('unlock.portalSingular') : t('unlock.portalPlural')}{' '}
          {t('unlock.encryptedWith')}{' '}
          <span className="font-mono-secure text-[var(--status-verified)]">ML-KEM-1024</span>
        </p>

        <form onSubmit={handleUnlock} className="mt-5 space-y-3">
          <div>
            <label className="block text-xs font-medium text-[var(--text-secondary)] mb-1.5">
              {t('unlock.masterPasswordLabel')}
            </label>
            <div className="relative">
              <input
                type={showPwd ? 'text' : 'password'}
                autoFocus={!initialShowRestore}
                value={masterPassword}
                onChange={(e) => setMasterPassword(e.target.value)}
                placeholder={t('unlock.masterPasswordPlaceholder')}
                className="w-full px-3.5 py-2.5 pr-10 rounded-xl text-sm font-mono-secure bg-[var(--bg-surface)] border border-[var(--border-subtle)] focus:outline-none focus:border-[var(--accent-primary)]"
                required
              />
              <button
                type="button"
                onClick={() => setShowPwd(!showPwd)}
                aria-label={showPwd ? t('unlock.hidePassword') : t('unlock.showPassword')}
                title={showPwd ? t('unlock.hidePassword') : t('unlock.showPassword')}
                className="absolute right-3 top-1/2 -translate-y-1/2 text-[var(--text-secondary)] hover:text-[var(--text-primary)] cursor-pointer"
              >
                {showPwd ? <EyeOff className="w-4 h-4" /> : <Eye className="w-4 h-4" />}
              </button>
            </div>
          </div>

          {error && (
            <div className="p-2.5 rounded-lg text-xs bg-rose-500/10 border border-rose-500/40 text-rose-400">
              {error}
            </div>
          )}

          {secondsLeft > 0 && (
            <div className="p-2.5 rounded-lg text-xs bg-amber-500/10 border border-amber-500/40 text-amber-400">
              {t('unlock.lockoutBanner', { seconds: secondsLeft })}
            </div>
          )}

          <button
            type="submit"
            disabled={loading || secondsLeft > 0}
            className="w-full py-2.5 px-4 rounded-xl bg-[var(--accent-solid)] hover:opacity-95 text-white text-sm font-semibold flex items-center justify-center gap-2 disabled:opacity-60 cursor-pointer"
          >
            <ShieldCheck className="w-4 h-4" />
            {loading ? t('unlock.unlocking') : t('unlock.unlockBtn')}
          </button>
        </form>

        <div className="mt-4 pt-3 border-t border-[var(--border-subtle)]">
          <button
            type="button"
            onClick={() => setShowRestore((curr) => !curr)}
            className="w-full flex items-center justify-between text-xs font-medium text-[var(--text-secondary)] hover:text-[var(--text-primary)] cursor-pointer py-1"
          >
            <span className="flex items-center gap-1.5">
              <Upload className="w-3.5 h-3.5 text-[var(--accent-primary)]" />
              {t('unlock.restorePrompt')}
            </span>
            {showRestore ? <ChevronUp className="w-3.5 h-3.5" /> : <ChevronDown className="w-3.5 h-3.5" />}
          </button>

          {showRestore && (
            <div className="mt-2.5 p-3 rounded-xl bg-[var(--bg-surface)] border border-[var(--border-subtle)]">
              <RestoreBackupSection
                requireOverwriteConfirm
                disabled={secondsLeft > 0}
                submitLabel={t('unlock.restoreSubmit')}
                onRestored={onUnlocked}
                onLockedUntil={(until) => setLockedUntil(until)}
              />
            </div>
          )}
        </div>
      </div>

      <div className="pt-3 text-[11px] text-center text-[var(--text-secondary)]">
        <div>{t('unlock.footerKdf')}</div>
        <div className="mt-1">{t('unlock.footerLocal')}</div>
        <div className="mt-1.5 flex items-center justify-center gap-1.5">
          <ShieldCheck className="w-3.5 h-3.5 text-[var(--accent-primary)]" />
          <span>{t('unlock.footerReassurance')}</span>
        </div>
        <div className="mt-1.5 flex items-center justify-center gap-1.5">
          <ShieldAlert className="w-3.5 h-3.5 text-[var(--text-secondary)]" />
          <span>{t('unlock.footerOwnership')}</span>
        </div>
      </div>
    </div>
  );
}
