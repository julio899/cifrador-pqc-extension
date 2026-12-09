import { useRef, useState, type FormEvent } from 'react';
import { Eye, EyeOff, KeyRound } from 'lucide-react';
import { estimatePasswordEntropyBits } from '../../crypto/password-generator.js';
import type { VaultStatusResponse } from '../../shared/types.js';
import { useI18n } from '../i18n-context.js';
import { callRpc } from '../rpc-client.js';
import { AegisAppIcon } from './AegisAppIcon.js';
import { LanguageSelector } from './LanguageSelector.js';
import { RestoreBackupSection } from './RestoreBackupSection.js';

interface Props {
  initialImportMode?: boolean;
  onComplete: (status: VaultStatusResponse) => void;
}

export function OnboardingView({ initialImportMode = false, onComplete }: Props) {
  const { t, formatError } = useI18n();
  const [masterPassword, setMasterPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [showPwd, setShowPwd] = useState(false);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [importMode, setImportMode] = useState(initialImportMode);
  const submittingRef = useRef(false);

  const entropy = estimatePasswordEntropyBits(masterPassword);
  const strengthLabel =
    entropy >= 90
      ? t('onboarding.strengthHigh')
      : entropy >= 60
        ? t('onboarding.strengthAcceptable')
        : t('onboarding.strengthWeak');

  async function handleCreate(e: FormEvent) {
    e.preventDefault();
    if (loading || submittingRef.current) return;
    setError(null);
    if (masterPassword.length < 10) {
      setError(t('onboarding.errMinLength'));
      return;
    }
    if (masterPassword !== confirmPassword) {
      setError(t('onboarding.errMismatch'));
      return;
    }

    submittingRef.current = true;
    setLoading(true);
    try {
      const res = await callRpc<{ ok: true; status: VaultStatusResponse }>({
        type: 'VAULT_INITIALIZE',
        masterPassword,
      });
      setMasterPassword('');
      setConfirmPassword('');
      setShowPwd(false);
      onComplete(res.status);
    } catch (err) {
      setError(formatError(err, 'onboarding.errInitFallback'));
    } finally {
      submittingRef.current = false;
      setLoading(false);
    }
  }

  return (
    <div className="flex flex-col h-full p-5 justify-between overflow-y-auto">
      <div>
        <div className="flex items-start justify-between gap-2 mb-4">
          <div className="flex items-center gap-3 min-w-0">
            <AegisAppIcon className="w-10 h-10 rounded-xl shrink-0" />
            <div className="min-w-0">
              <h1 className="font-display text-lg font-bold tracking-tight">Aegis PQC</h1>
              <p className="text-xs text-[var(--text-secondary)]">
                {t('onboarding.subtitle')}
              </p>
            </div>
          </div>

          <LanguageSelector />
        </div>

        <div className="rounded-xl p-3.5 mb-4 border border-[var(--border-subtle)] bg-[var(--bg-surface)] text-xs leading-relaxed text-[var(--text-secondary)]">
          <div className="font-semibold text-[var(--text-primary)] mb-1">
            {t('onboarding.cardTitle')}
          </div>
          {t('onboarding.cardBodyBeforeSalt')}{' '}
          <span className="text-[var(--accent-primary)] font-medium">
            {t('onboarding.cardSaltHighlight')}
          </span>{' '}
          {t('onboarding.cardBodyMiddle')}{' '}
          <span className="font-mono-secure">ML-KEM-1024</span> +{' '}
          <span className="font-mono-secure">ML-DSA-87</span>
          {t('onboarding.cardBodyAfterKeys') ? ` ${t('onboarding.cardBodyAfterKeys')}` : ''}.
        </div>

        <div className="flex gap-2 mb-4">
          <button
            type="button"
            onClick={() => {
              setImportMode(false);
              setError(null);
            }}
            className={`flex-1 py-1.5 px-3 rounded-lg text-xs font-medium border transition cursor-pointer ${
              !importMode
                ? 'bg-[var(--accent-solid)] text-white border-transparent'
                : 'bg-[var(--bg-surface)] text-[var(--text-secondary)] border-[var(--border-subtle)]'
            }`}
          >
            {t('onboarding.tabNewVault')}
          </button>
          <button
            type="button"
            onClick={() => {
              setImportMode(true);
              setMasterPassword('');
              setConfirmPassword('');
              setShowPwd(false);
              setError(null);
            }}
            className={`flex-1 py-1.5 px-3 rounded-lg text-xs font-medium border transition cursor-pointer ${
              importMode
                ? 'bg-[var(--accent-solid)] text-white border-transparent'
                : 'bg-[var(--bg-surface)] text-[var(--text-secondary)] border-[var(--border-subtle)]'
            }`}
          >
            {t('onboarding.tabRestoreVault')}
          </button>
        </div>

        {importMode ? (
          <RestoreBackupSection
            requireOverwriteConfirm={false}
            onRestored={onComplete}
            submitLabel={t('onboarding.restoreSubmit')}
          />
        ) : (
          <form onSubmit={handleCreate} className="space-y-3">
            <div>
              <label className="block text-xs font-medium text-[var(--text-secondary)] mb-1">
                {t('onboarding.masterPasswordLabel')}
              </label>
              <div className="relative">
                <input
                  type={showPwd ? 'text' : 'password'}
                  value={masterPassword}
                  onChange={(e) => setMasterPassword(e.target.value)}
                  placeholder={t('onboarding.masterPasswordPlaceholder')}
                  className="w-full px-3 py-2 pr-9 rounded-lg text-sm font-mono-secure bg-[var(--bg-surface)] border border-[var(--border-subtle)] focus:outline-none focus:border-[var(--accent-primary)]"
                  required
                />
                <button
                  type="button"
                  onClick={() => setShowPwd(!showPwd)}
                  className="absolute right-2.5 top-1/2 -translate-y-1/2 text-[var(--text-secondary)] hover:text-[var(--text-primary)] cursor-pointer"
                  title={showPwd ? t('onboarding.hidePassword') : t('onboarding.showPassword')}
                >
                  {showPwd ? <EyeOff className="w-4 h-4" /> : <Eye className="w-4 h-4" />}
                </button>
              </div>
              {masterPassword.length > 0 && (
                <div className="mt-1.5 flex items-center justify-between text-[11px]">
                  <span className="text-[var(--text-secondary)]">{strengthLabel}</span>
                  <span className="font-mono-secure text-[var(--accent-primary)]">{entropy} bits</span>
                </div>
              )}
            </div>

            <div>
              <label className="block text-xs font-medium text-[var(--text-secondary)] mb-1">
                {t('onboarding.confirmPasswordLabel')}
              </label>
              <input
                type={showPwd ? 'text' : 'password'}
                value={confirmPassword}
                onChange={(e) => setConfirmPassword(e.target.value)}
                placeholder={t('onboarding.confirmPasswordPlaceholder')}
                className="w-full px-3 py-2 rounded-lg text-sm font-mono-secure bg-[var(--bg-surface)] border border-[var(--border-subtle)] focus:outline-none focus:border-[var(--accent-primary)]"
                required
              />
            </div>

            {error && (
              <div className="p-2.5 rounded-lg text-xs bg-rose-500/10 border border-rose-500/40 text-rose-400">
                {error}
              </div>
            )}

            <button
              type="submit"
              disabled={loading}
              className="w-full py-2.5 px-4 rounded-xl bg-[var(--accent-solid)] hover:opacity-95 text-white text-sm font-semibold flex items-center justify-center gap-2 disabled:opacity-60 cursor-pointer"
            >
              <KeyRound className="w-4 h-4" />
              {loading ? t('onboarding.creatingKeys') : t('onboarding.createVaultBtn')}
            </button>
          </form>
        )}
      </div>

      <div className="pt-3 text-[11px] text-center text-[var(--text-secondary)]">
        {t('onboarding.footerBeforePolicy')}{' '}
        <span className="font-mono-secure">connect-src &apos;none&apos;</span>
      </div>
    </div>
  );
}
