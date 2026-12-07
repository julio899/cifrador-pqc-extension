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
import type {
  ExtensionSettings,
  ListDensity,
  ThemeMode,
  VaultStatusResponse,
} from '../../shared/types.js';
import { downloadBackupFile } from '../backup-io.js';
import { callRpc } from '../rpc-client.js';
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
  const s = status.settings;
  const [currentPwd, setCurrentPwd] = useState('');
  const [newPwd, setNewPwd] = useState('');
  const [confirmNewPwd, setConfirmNewPwd] = useState('');
  const [backupPwd, setBackupPwd] = useState('');
  const [busy, setBusy] = useState(false);
  const backupSectionRef = useRef<HTMLElement | null>(null);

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
      onToast('Configuración actualizada');
    } catch (err) {
      onToast(err instanceof Error ? err.message : 'Error guardando configuración');
    }
  }

  async function handleRotateMaster(e: FormEvent) {
    e.preventDefault();
    if (newPwd.length < 10) {
      onToast('La nueva Clave Maestra requiere mínimo 10 caracteres');
      return;
    }
    if (newPwd !== confirmNewPwd) {
      onToast('Las nuevas claves maestras no coinciden');
      return;
    }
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
      onStatusUpdated(res.status);
      onToast('Clave Maestra y Salt 256-bit rotados con éxito');
    } catch (err) {
      onToast(err instanceof Error ? err.message : 'Error rotando clave maestra');
    } finally {
      setBusy(false);
    }
  }

  async function handleExportBackup(e: FormEvent) {
    e.preventDefault();
    if (!backupPwd) return;
    setBusy(true);
    try {
      const res = await callRpc<{ ok: true; backup: BackupFileEnvelope }>({
        type: 'BACKUP_EXPORT',
        masterPassword: backupPwd,
      });
      const filename = downloadBackupFile(res.backup);
      setBackupPwd('');
      onToast(`Respaldo ${filename} firmado con ML-DSA-87 exportado`);
    } catch (err) {
      onToast(err instanceof Error ? err.message : 'Error exportando respaldo');
    } finally {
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
            Autocompletado y Modo Auto
          </h2>
        </div>

        <label className="flex items-start justify-between gap-3 cursor-pointer">
          <div>
            <div className="text-xs font-semibold">Activar Modo Auto</div>
            <div className="text-[11px] text-[var(--text-secondary)]">
              Completa automáticamente usuario y contraseña al detectar un portal guardado.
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
            <div className="text-xs font-semibold">Exigir HTTPS en Modo Auto</div>
            <div className="text-[11px] text-[var(--text-secondary)]">
              Bloquea el relleno automático en sitios HTTP no cifrados (salvo localhost).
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
            <div className="text-xs font-semibold">Sugerir guardar claves nuevas</div>
            <div className="text-[11px] text-[var(--text-secondary)]">
              Muestra aviso cifrado al iniciar sesión en un portal nuevo.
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
            Temporizadores de Seguridad
          </h2>
        </div>

        <div className="grid grid-cols-3 gap-2">
          <div>
            <label className="block text-[10px] text-[var(--text-secondary)] mb-1">
              Auto-bloqueo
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
              <option value={0}>Manual</option>
            </select>
          </div>

          <div>
            <label className="block text-[10px] text-[var(--text-secondary)] mb-1">
              Limpiar copia
            </label>
            <select
              value={s.clipboardClearSeconds}
              onChange={(e) => updateSetting({ clipboardClearSeconds: Number(e.target.value) })}
              className="w-full px-2 py-1.5 rounded-lg text-xs bg-[var(--bg-base)] border border-[var(--border-subtle)]"
            >
              <option value={15}>15 s</option>
              <option value={30}>30 s</option>
              <option value={60}>60 s</option>
              <option value={0}>Nunca</option>
            </select>
          </div>

          <div>
            <label className="block text-[10px] text-[var(--text-secondary)] mb-1">
              Ocultar ojo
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
            Personalización
          </h2>
        </div>

        <div className="grid grid-cols-2 gap-2">
          <div>
            <label className="block text-[10px] text-[var(--text-secondary)] mb-1">Tema</label>
            <select
              value={s.theme}
              onChange={(e) => updateSetting({ theme: e.target.value as ThemeMode })}
              className="w-full px-2.5 py-1.5 rounded-lg text-xs bg-[var(--bg-base)] border border-[var(--border-subtle)]"
            >
              <option value="dark">Titanio Oscuro</option>
              <option value="light">Porcelana Claro</option>
              <option value="system">Sistema</option>
            </select>
          </div>

          <div>
            <label className="block text-[10px] text-[var(--text-secondary)] mb-1">Densidad</label>
            <select
              value={s.density}
              onChange={(e) => updateSetting({ density: e.target.value as ListDensity })}
              className="w-full px-2.5 py-1.5 rounded-lg text-xs bg-[var(--bg-base)] border border-[var(--border-subtle)]"
            >
              <option value="comfortable">Cómoda</option>
              <option value="compact">Compacta</option>
            </select>
          </div>
        </div>
      </section>

      {/* Sección: Rotación de Clave Maestra y Salt */}
      <section className="rounded-xl p-3.5 bg-[var(--bg-surface)] border border-[var(--border-subtle)] space-y-2.5">
        <div className="flex items-center gap-2">
          <KeyRound className="w-4 h-4 text-[var(--accent-primary)]" />
          <h2 className="font-display text-xs font-bold uppercase tracking-wider">
            Rotar Clave Maestra y Salt
          </h2>
        </div>

        <form onSubmit={handleRotateMaster} className="space-y-2">
          <input
            type="password"
            value={currentPwd}
            onChange={(e) => setCurrentPwd(e.target.value)}
            placeholder="Clave Maestra actual"
            className="w-full px-2.5 py-1.5 rounded-lg text-xs font-mono-secure bg-[var(--bg-base)] border border-[var(--border-subtle)]"
            required
          />
          <input
            type="password"
            value={newPwd}
            onChange={(e) => setNewPwd(e.target.value)}
            placeholder="Nueva Clave Maestra (mín. 10 caracteres)"
            className="w-full px-2.5 py-1.5 rounded-lg text-xs font-mono-secure bg-[var(--bg-base)] border border-[var(--border-subtle)]"
            required
          />
          <input
            type="password"
            value={confirmNewPwd}
            onChange={(e) => setConfirmNewPwd(e.target.value)}
            placeholder="Confirmar nueva Clave Maestra"
            className="w-full px-2.5 py-1.5 rounded-lg text-xs font-mono-secure bg-[var(--bg-base)] border border-[var(--border-subtle)]"
            required
          />
          <button
            type="submit"
            disabled={busy}
            className="w-full py-1.5 px-3 rounded-lg text-xs font-semibold bg-[var(--bg-elevated)] hover:border-[var(--accent-primary)] border border-[var(--border-subtle)] flex items-center justify-center gap-1.5 cursor-pointer"
          >
            <RefreshCw className="w-3.5 h-3.5" />
            Regenerar Salt 256-bit y Re-envolver Llaves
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
            Respaldo Cifrado (.pqc-vault)
          </h2>
        </div>

        <div className="space-y-1.5">
          <div className="text-[11px] text-[var(--text-secondary)]">
            Exportar copia firmada con ML-DSA-87 para guardar en tu equipo:
          </div>
          <form onSubmit={handleExportBackup} className="flex gap-2">
            <input
              type="password"
              value={backupPwd}
              onChange={(e) => setBackupPwd(e.target.value)}
              placeholder="Confirma Clave Maestra"
              className="flex-1 px-2.5 py-1.5 rounded-lg text-xs font-mono-secure bg-[var(--bg-base)] border border-[var(--border-subtle)]"
              required
            />
            <button
              type="submit"
              disabled={busy}
              className="px-3 py-1.5 rounded-lg text-xs font-semibold bg-[var(--accent-solid)] text-white cursor-pointer"
            >
              Exportar
            </button>
          </form>
        </div>

        <div className="pt-2.5 border-t border-[var(--border-subtle)] space-y-2">
          <div className="flex items-center gap-1.5 text-xs font-semibold">
            <Upload className="w-3.5 h-3.5 text-[var(--accent-primary)]" />
            Restaurar desde archivo .pqc-vault
          </div>
          <RestoreBackupSection
            requireOverwriteConfirm
            submitLabel="Restaurar respaldo cifrado"
            onRestored={(nextStatus) => {
              onStatusUpdated(nextStatus);
              onToast('Respaldo .pqc-vault verificado y restaurado');
            }}
          />
        </div>
      </section>

      {/* Auditoría CNSA 2.0 en Vivo */}
      {status.cryptoAudit && (
        <section className="rounded-xl p-3.5 bg-[var(--bg-surface)] border border-[var(--status-verified)]/40 space-y-1.5 text-[11px]">
          <div className="flex items-center gap-1.5 font-display font-bold text-[var(--status-verified)]">
            <ShieldCheck className="w-4 h-4" />
            Auditoría Activa · {status.cryptoAudit.suite}
          </div>
          <div className="text-[var(--text-secondary)] font-mono-secure space-y-0.5">
            <div>KEM: {status.cryptoAudit.kem}</div>
            <div>FIRMA: {status.cryptoAudit.signature}</div>
            <div>AEAD: {status.cryptoAudit.aead}</div>
            <div>KDF: {status.cryptoAudit.kdf}</div>
            <div>SALT ID: {status.cryptoAudit.saltPreviewHex}… (256-bit)</div>
            <div className="truncate">
              FP SHA-384: {status.cryptoAudit.fingerprintSha384.slice(0, 32)}…
            </div>
            <div>VERSIÓN ANTI-ROLLBACK: #{status.cryptoAudit.monotonicCounter}</div>
          </div>
        </section>
      )}
    </div>
  );
}
