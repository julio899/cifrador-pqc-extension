import { useEffect, useRef, useState, type FormEvent } from 'react';
import {
  Download,
  KeyRound,
  Palette,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
  Upload,
  Zap,
} from 'lucide-react';
import type { BackupFileEnvelope } from '../../crypto/vault-envelope.js';
import { SUPPORTED_LANGUAGES } from '../../shared/i18n.js';
import type {
  AppLanguage,
  ExtensionSettings,
  ListDensity,
  ThemeMode,
  VaultStatusResponse,
} from '../../shared/types.js';
import { downloadBackupFile } from '../backup-io.js';
import { useI18n } from '../i18n-context.js';
import { RpcError, callRpc } from '../rpc-client.js';
import { RestoreBackupSection } from './RestoreBackupSection.js';

interface Props {
  status: VaultStatusResponse;
  initialHighlightRestore?: boolean;
  onSettingsChanged: (settings: ExtensionSettings) => void;
  onStatusUpdated: (status: VaultStatusResponse) => void;
  onToast: (msg: string) => void;
}

export function SettingsView({
  status,
  initialHighlightRestore = false,
  onSettingsChanged,
  onStatusUpdated,
  onToast,
}: Props) {
  const { lang, setLanguage, t, formatError } = useI18n();
  const s = status.settings;
  const [currentPwd, setCurrentPwd] = useState('');
  const [newPwd, setNewPwd] = useState('');
  const [confirmNewPwd, setConfirmNewPwd] = useState('');
  const [backupPwd, setBackupPwd] = useState('');
  const [busy, setBusy] = useState(false);
  const [restoreBusy, setRestoreBusy] = useState(false);
  const [lockedUntil, setLockedUntil] = useState<number | undefined>(status.lockedUntil);
  const [secondsLeft, setSecondsLeft] = useState(0);
  const busyRef = useRef(false);
  const backupSectionRef = useRef<HTMLElement | null>(null);

  const anyBusy = busy || restoreBusy;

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

  useEffect(() => {
    if (initialHighlightRestore) {
      backupSectionRef.current?.scrollIntoView({ behavior: 'smooth', block: 'start' });
    }
  }, [initialHighlightRestore]);

  async function updateSetting(patch: Partial<ExtensionSettings>) {
    try {
      const res = await callRpc<{ ok: true; settings: ExtensionSettings }>({
        type: 'SETTINGS_UPDATE',
        patch,
      });
      onSettingsChanged(res.settings);
      onToast(t('settings.toasts.updated'));
    } catch (err) {
      onToast(formatError(err, 'settings.toasts.errSave'));
    }
  }

  async function handleLanguageChange(nextLang: AppLanguage) {
    await setLanguage(nextLang);
  }

  async function handleRotateMaster(e: FormEvent) {
    e.preventDefault();
    if (anyBusy || busyRef.current || secondsLeft > 0) return;
    if (newPwd.length < 10) {
      onToast(t('settings.toasts.errMinLength'));
      return;
    }
    if (newPwd !== confirmNewPwd) {
      onToast(t('settings.toasts.errMismatch'));
      return;
    }
    busyRef.current = true;
    setBusy(true);
    try {
      const res = await callRpc<{ ok: true; status: VaultStatusResponse }>({
        type: 'VAULT_ROTATE_MASTER',
        currentPassword: currentPwd,
        newPassword: newPwd,
      });
      setCurrentPwd('');
      setNewPwd('');
      setConfirmNewPwd('');
      setLockedUntil(undefined);
      onStatusUpdated(res.status);
      onToast(t('settings.toasts.rotatedSuccess'));
    } catch (err) {
      if (err instanceof RpcError && err.lockedUntil) {
        setLockedUntil(err.lockedUntil);
      }
      onToast(formatError(err, 'settings.toasts.errRotate'));
    } finally {
      busyRef.current = false;
      setBusy(false);
    }
  }

  async function handleExportBackup(e: FormEvent) {
    e.preventDefault();
    if (anyBusy || busyRef.current || secondsLeft > 0 || !backupPwd) return;
    busyRef.current = true;
    setBusy(true);
    try {
      const res = await callRpc<{ ok: true; backup: BackupFileEnvelope }>({
        type: 'BACKUP_EXPORT',
        masterPassword: backupPwd,
      });
      const filename = downloadBackupFile(res.backup);
      setBackupPwd('');
      setLockedUntil(undefined);
      onToast(t('settings.toasts.exportedSuccess', { filename }));
    } catch (err) {
      if (err instanceof RpcError && err.lockedUntil) {
        setLockedUntil(err.lockedUntil);
      }
      onToast(formatError(err, 'settings.toasts.errExport'));
    } finally {
      busyRef.current = false;
      setBusy(false);
    }
  }

  return (
    <div className="h-full overflow-y-auto p-3.5 space-y-3.5">
      {/* Sección: Autocompletado y Modo Auto */}
      <section className="rounded-xl p-3.5 bg-[var(--bg-surface)] border border-[var(--border-subtle)] space-y-3">
        <div className="flex items-center gap-2">
          <Zap className="w-4 h-4 text-[var(--accent-primary)]" />
          <h2 className="font-display text-xs font-bold uppercase tracking-wider">
            {t('settings.autofill.sectionTitle')}
          </h2>
        </div>

        <label className="flex items-start justify-between gap-3 cursor-pointer">
          <div>
            <div className="text-xs font-semibold">{t('settings.autofill.enableAutoTitle')}</div>
            <div className="text-[11px] text-[var(--text-secondary)]">
              {t('settings.autofill.enableAutoDesc')}
            </div>
          </div>
          <input
            type="checkbox"
            checked={s.autoFillEnabled}
            onChange={(e) => updateSetting({ autoFillEnabled: e.target.checked })}
            className="mt-0.5 accent-[var(--accent-primary)] w-4 h-4"
          />
        </label>

        <label className="flex items-start justify-between gap-3 cursor-pointer">
          <div>
            <div className="text-xs font-semibold">{t('settings.autofill.strictHttpsTitle')}</div>
            <div className="text-[11px] text-[var(--text-secondary)]">
              {t('settings.autofill.strictHttpsDesc')}
            </div>
          </div>
          <input
            type="checkbox"
            checked={s.strictHttpsAutoFill}
            onChange={(e) => updateSetting({ strictHttpsAutoFill: e.target.checked })}
            className="mt-0.5 accent-[var(--accent-primary)] w-4 h-4"
          />
        </label>

        <label className="flex items-start justify-between gap-3 cursor-pointer">
          <div>
            <div className="text-xs font-semibold">{t('settings.autofill.promptSaveTitle')}</div>
            <div className="text-[11px] text-[var(--text-secondary)]">
              {t('settings.autofill.promptSaveDesc')}
            </div>
          </div>
          <input
            type="checkbox"
            checked={s.promptSaveCredentials}
            onChange={(e) => updateSetting({ promptSaveCredentials: e.target.checked })}
            className="mt-0.5 accent-[var(--accent-primary)] w-4 h-4"
          />
        </label>
      </section>

      {/* Sección: Tiempos y Seguridad de Sesión */}
      <section className="rounded-xl p-3.5 bg-[var(--bg-surface)] border border-[var(--border-subtle)] space-y-2.5">
        <div className="flex items-center gap-2">
          <ShieldAlert className="w-4 h-4 text-[var(--accent-primary)]" />
          <h2 className="font-display text-xs font-bold uppercase tracking-wider">
            {t('settings.timers.sectionTitle')}
          </h2>
        </div>

        <div className="grid grid-cols-3 gap-2">
          <div>
            <label className="block text-[10px] text-[var(--text-secondary)] mb-1">
              {t('settings.timers.autoLockLabel')}
            </label>
            <select
              value={s.autoLockMinutes}
              onChange={(e) => updateSetting({ autoLockMinutes: Number(e.target.value) })}
              className="w-full px-2 py-1.5 rounded-lg text-xs bg-[var(--bg-base)] border border-[var(--border-subtle)]"
            >
              <option value={1}>1 min</option>
              <option value={5}>5 min</option>
              <option value={15}>15 min</option>
              <option value={30}>30 min</option>
              <option value={0}>{t('settings.timers.manualOption')}</option>
            </select>
          </div>

          <div>
            <label className="block text-[10px] text-[var(--text-secondary)] mb-1">
              {t('settings.timers.clearCopyLabel')}
            </label>
            <select
              value={s.clipboardClearSeconds}
              onChange={(e) => updateSetting({ clipboardClearSeconds: Number(e.target.value) })}
              className="w-full px-2 py-1.5 rounded-lg text-xs bg-[var(--bg-base)] border border-[var(--border-subtle)]"
            >
              <option value={15}>15 s</option>
              <option value={30}>30 s</option>
              <option value={60}>60 s</option>
              <option value={0}>{t('settings.timers.neverOption')}</option>
            </select>
          </div>

          <div>
            <label className="block text-[10px] text-[var(--text-secondary)] mb-1">
              {t('settings.timers.hideEyeLabel')}
            </label>
            <select
              value={s.revealTimeoutSeconds}
              onChange={(e) => updateSetting({ revealTimeoutSeconds: Number(e.target.value) })}
              className="w-full px-2 py-1.5 rounded-lg text-xs bg-[var(--bg-base)] border border-[var(--border-subtle)]"
            >
              <option value={10}>10 s</option>
              <option value={15}>15 s</option>
              <option value={30}>30 s</option>
            </select>
          </div>
        </div>
      </section>

      {/* Sección: Personalización */}
      <section className="rounded-xl p-3.5 bg-[var(--bg-surface)] border border-[var(--border-subtle)] space-y-2.5">
        <div className="flex items-center gap-2">
          <Palette className="w-4 h-4 text-[var(--accent-primary)]" />
          <h2 className="font-display text-xs font-bold uppercase tracking-wider">
            {t('settings.customization.sectionTitle')}
          </h2>
        </div>

        <div className="grid grid-cols-3 gap-2">
          <div>
            <label className="block text-[10px] text-[var(--text-secondary)] mb-1">
              {t('settings.customization.languageLabel')}
            </label>
            <select
              value={lang}
              onChange={(e) => handleLanguageChange(e.target.value as AppLanguage).catch(() => {})}
              className="w-full px-2 py-1.5 rounded-lg text-xs bg-[var(--bg-base)] border border-[var(--border-subtle)]"
            >
              {SUPPORTED_LANGUAGES.map((item) => (
                <option key={item.code} value={item.code}>
                  {item.label}
                </option>
              ))}
            </select>
          </div>

          <div>
            <label className="block text-[10px] text-[var(--text-secondary)] mb-1">
              {t('settings.customization.themeLabel')}
            </label>
            <select
              value={s.theme}
              onChange={(e) => updateSetting({ theme: e.target.value as ThemeMode })}
              className="w-full px-2 py-1.5 rounded-lg text-xs bg-[var(--bg-base)] border border-[var(--border-subtle)]"
            >
              <option value="dark">{t('settings.customization.themeDark')}</option>
              <option value="light">{t('settings.customization.themeLight')}</option>
              <option value="system">{t('settings.customization.themeSystem')}</option>
            </select>
          </div>

          <div>
            <label className="block text-[10px] text-[var(--text-secondary)] mb-1">
              {t('settings.customization.densityLabel')}
            </label>
            <select
              value={s.density}
              onChange={(e) => updateSetting({ density: e.target.value as ListDensity })}
              className="w-full px-2 py-1.5 rounded-lg text-xs bg-[var(--bg-base)] border border-[var(--border-subtle)]"
            >
              <option value="comfortable">{t('settings.customization.densityComfortable')}</option>
              <option value="compact">{t('settings.customization.densityCompact')}</option>
            </select>
          </div>
        </div>
      </section>

      {/* Sección: Rotación de Clave Maestra y Salt */}
      <section className="rounded-xl p-3.5 bg-[var(--bg-surface)] border border-[var(--border-subtle)] space-y-2.5">
        <div className="flex items-center gap-2">
          <KeyRound className="w-4 h-4 text-[var(--accent-primary)]" />
          <h2 className="font-display text-xs font-bold uppercase tracking-wider">
            {t('settings.rotate.sectionTitle')}
          </h2>
        </div>

        <form onSubmit={handleRotateMaster} className="space-y-2">
          <input
            type="password"
            value={currentPwd}
            onChange={(e) => setCurrentPwd(e.target.value)}
            placeholder={t('settings.rotate.currentPlaceholder')}
            className="w-full px-2.5 py-1.5 rounded-lg text-xs font-mono-secure bg-[var(--bg-base)] border border-[var(--border-subtle)]"
            required
          />
          <input
            type="password"
            value={newPwd}
            onChange={(e) => setNewPwd(e.target.value)}
            placeholder={t('settings.rotate.newPlaceholder')}
            className="w-full px-2.5 py-1.5 rounded-lg text-xs font-mono-secure bg-[var(--bg-base)] border border-[var(--border-subtle)]"
            required
          />
          <input
            type="password"
            value={confirmNewPwd}
            onChange={(e) => setConfirmNewPwd(e.target.value)}
            placeholder={t('settings.rotate.confirmPlaceholder')}
            className="w-full px-2.5 py-1.5 rounded-lg text-xs font-mono-secure bg-[var(--bg-base)] border border-[var(--border-subtle)]"
            required
          />
          <button
            type="submit"
            disabled={anyBusy || secondsLeft > 0}
            className="w-full py-1.5 px-3 rounded-lg text-xs font-semibold bg-[var(--bg-elevated)] hover:border-[var(--accent-primary)] border border-[var(--border-subtle)] flex items-center justify-center gap-1.5 disabled:opacity-60 cursor-pointer"
          >
            <RefreshCw className="w-3.5 h-3.5" />
            {t('settings.rotate.submitBtn')}
          </button>
        </form>
      </section>

      {/* Sección: Respaldo Poscuántico (Exportar y Restaurar) */}
      <section
        ref={backupSectionRef}
        className={`rounded-xl p-3.5 bg-[var(--bg-surface)] border space-y-3 ${
          initialHighlightRestore
            ? 'border-[var(--accent-primary)]'
            : 'border-[var(--border-subtle)]'
        }`}
      >
        <div className="flex items-center gap-2">
          <Download className="w-4 h-4 text-[var(--accent-primary)]" />
          <h2 className="font-display text-xs font-bold uppercase tracking-wider">
            {t('settings.backup.sectionTitle')}
          </h2>
        </div>

        <div className="space-y-1.5">
          <div className="text-[11px] text-[var(--text-secondary)]">
            {t('settings.backup.exportDesc')}
          </div>
          <form onSubmit={handleExportBackup} className="flex gap-2">
            <input
              type="password"
              value={backupPwd}
              onChange={(e) => setBackupPwd(e.target.value)}
              placeholder={t('settings.backup.confirmMasterPlaceholder')}
              className="flex-1 px-2.5 py-1.5 rounded-lg text-xs font-mono-secure bg-[var(--bg-base)] border border-[var(--border-subtle)]"
              required
            />
            <button
              type="submit"
              disabled={anyBusy || secondsLeft > 0}
              className="px-3 py-1.5 rounded-lg text-xs font-semibold bg-[var(--accent-solid)] text-white disabled:opacity-60 cursor-pointer"
            >
              {t('settings.backup.exportBtn')}
            </button>
          </form>
        </div>

        {secondsLeft > 0 && (
          <div className="p-2.5 rounded-lg text-xs bg-amber-500/10 border border-amber-500/40 text-amber-400">
            {t('unlock.lockoutBanner', { seconds: secondsLeft })}
          </div>
        )}

        <div className="pt-2.5 border-t border-[var(--border-subtle)] space-y-2">
          <div className="flex items-center gap-1.5 text-xs font-semibold">
            <Upload className="w-3.5 h-3.5 text-[var(--accent-primary)]" />
            {t('settings.backup.restoreTitle')}
          </div>
          <RestoreBackupSection
            requireOverwriteConfirm
            disabled={busy || secondsLeft > 0}
            submitLabel={t('settings.backup.restoreSubmit')}
            onRestored={(nextStatus) => {
              setLockedUntil(undefined);
              onStatusUpdated(nextStatus);
              onToast(t('settings.toasts.restoredSuccess'));
            }}
            onLockedUntil={(until) => setLockedUntil(until)}
            onBusyChange={setRestoreBusy}
          />
        </div>
      </section>

      {/* Auditoría CNSA 2.0 en Vivo */}
      {status.cryptoAudit && (
        <section className="rounded-xl p-3.5 bg-[var(--bg-surface)] border border-[var(--status-verified)]/40 space-y-1.5 text-[11px]">
          <div className="flex items-center gap-1.5 font-display font-bold text-[var(--status-verified)]">
            <ShieldCheck className="w-4 h-4" />
            {t('settings.audit.activeTitle', { suite: status.cryptoAudit.suite })}
          </div>
          <div className="text-[var(--text-secondary)] font-mono-secure space-y-0.5">
            <div>
              {t('settings.audit.kemLabel')} {status.cryptoAudit.kem}
            </div>
            <div>
              {t('settings.audit.signatureLabel')} {status.cryptoAudit.signature}
            </div>
            <div>
              {t('settings.audit.aeadLabel')} {status.cryptoAudit.aead}
            </div>
            <div>
              {t('settings.audit.kdfLabel')} {status.cryptoAudit.kdf}
            </div>
            <div>
              {t('settings.audit.saltIdLabel')} {status.cryptoAudit.saltPreviewHex}… ({t('settings.audit.saltBits')})
            </div>
            <div className="truncate">
              {t('settings.audit.fpLabel')} {status.cryptoAudit.fingerprintSha384.slice(0, 32)}…
            </div>
            <div>
              {t('settings.audit.antiRollbackLabel')} #{status.cryptoAudit.monotonicCounter}
            </div>
          </div>
        </section>
      )}
    </div>
  );
}
