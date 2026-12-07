import { useState, type FormEvent } from 'react';
import { Eye, EyeOff, KeyRound, ShieldCheck } from 'lucide-react';
import { estimatePasswordEntropyBits } from '../../crypto/password-generator.js';
import { callRpc } from '../rpc-client.js';
import type { VaultStatusResponse } from '../../shared/types.js';
import { RestoreBackupSection } from './RestoreBackupSection.js';

interface Props {
  initialImportMode?: boolean;
  onComplete: (status: VaultStatusResponse) => void;
}

export function OnboardingView({ initialImportMode = false, onComplete }: Props) {
  const [masterPassword, setMasterPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [showPwd, setShowPwd] = useState(false);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [importMode, setImportMode] = useState(initialImportMode);

  const entropy = estimatePasswordEntropyBits(masterPassword);
  const strengthLabel =
    entropy >= 90 ? 'Fortaleza Poscuántica Alta' : entropy >= 60 ? 'Aceptable' : 'Débil (añade más variedad)';

  async function handleCreate(e: FormEvent) {
    e.preventDefault();
    setError(null);
    if (masterPassword.length < 10) {
      setError('La Clave Maestra debe tener al menos 10 caracteres.');
      return;
    }
    if (masterPassword !== confirmPassword) {
      setError('Las claves maestras no coinciden.');
      return;
    }

    setLoading(true);
    try {
      const res = await callRpc<{ ok: true; status: VaultStatusResponse }>({
        type: 'VAULT_INITIALIZE',
        masterPassword,
      });
      onComplete(res.status);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Error inicializando bóveda');
    } finally {
      setLoading(false);
    }
  }

  return (
    <div className="flex flex-col h-full p-5 justify-between overflow-y-auto">
      <div>
        <div className="flex items-center gap-3 mb-4">
          <div className="w-10 h-10 rounded-xl flex items-center justify-center border border-[var(--border-subtle)] bg-[var(--bg-surface)] text-[var(--accent-primary)]">
            <ShieldCheck className="w-5 h-5" />
          </div>
          <div>
            <h1 className="font-display text-lg font-bold tracking-tight">Aegis PQC</h1>
            <p className="text-xs text-[var(--text-secondary)]">
              Estándar NSA CNSA 2.0 · Zero-Knowledge
            </p>
          </div>
        </div>

        <div className="rounded-xl p-3.5 mb-4 border border-[var(--border-subtle)] bg-[var(--bg-surface)] text-xs leading-relaxed text-[var(--text-secondary)]">
          <div className="font-semibold text-[var(--text-primary)] mb-1">
            Arquitectura Poscuántica Nivel 5
          </div>
          Tu Clave Maestra nunca se guarda. Al crear la bóveda se genera un{' '}
          <span className="text-[var(--accent-primary)] font-medium">Salt CSPRNG de 256 bits</span>{' '}
          y un par de llaves <span className="font-mono-secure">ML-KEM-1024</span> +{' '}
          <span className="font-mono-secure">ML-DSA-87</span>.
        </div>

        <div className="flex gap-2 mb-4">
          <button
            type="button"
            onClick={() => {
              setImportMode(false);
              setError(null);
            }}
            className={`flex-1 py-1.5 px-3 rounded-lg text-xs font-medium border transition ${
              !importMode
                ? 'bg-[var(--accent-solid)] text-white border-transparent'
                : 'bg-[var(--bg-surface)] text-[var(--text-secondary)] border-[var(--border-subtle)]'
            }`}
          >
            Nueva Bóveda
          </button>
          <button
            type="button"
            onClick={() => {
              setImportMode(true);
              setError(null);
            }}
            className={`flex-1 py-1.5 px-3 rounded-lg text-xs font-medium border transition ${
              importMode
                ? 'bg-[var(--accent-solid)] text-white border-transparent'
                : 'bg-[var(--bg-surface)] text-[var(--text-secondary)] border-[var(--border-subtle)]'
            }`}
          >
            Restaurar .pqc-vault
          </button>
        </div>

        {importMode ? (
          <RestoreBackupSection
            requireOverwriteConfirm={false}
            onRestored={onComplete}
            submitLabel="Verificar firma e importar"
          />
        ) : (
          <form onSubmit={handleCreate} className="space-y-3">
            <div>
              <label className="block text-xs font-medium text-[var(--text-secondary)] mb-1">
                Clave Maestra (solo tú la posees)
              </label>
              <div className="relative">
                <input
                  type={showPwd ? 'text' : 'password'}
                  value={masterPassword}
                  onChange={(e) => setMasterPassword(e.target.value)}
                  placeholder="Mínimo 10 caracteres robustos"
                  className="w-full px-3 py-2 pr-9 rounded-lg text-sm font-mono-secure bg-[var(--bg-surface)] border border-[var(--border-subtle)] focus:outline-none focus:border-[var(--accent-primary)]"
                  required
                />
                <button
                  type="button"
                  onClick={() => setShowPwd(!showPwd)}
                  className="absolute right-2.5 top-1/2 -translate-y-1/2 text-[var(--text-secondary)] hover:text-[var(--text-primary)]"
                  title={showPwd ? 'Ocultar' : 'Mostrar'}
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
                Confirmar Clave Maestra
              </label>
              <input
                type={showPwd ? 'text' : 'password'}
                value={confirmPassword}
                onChange={(e) => setConfirmPassword(e.target.value)}
                placeholder="Repite tu clave maestra"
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
              {loading
                ? 'Generando llaves ML-KEM-1024 / ML-DSA-87...'
                : 'Crear Bóveda Poscuántica'}
            </button>
          </form>
        )}
      </div>

      <div className="pt-3 text-[11px] text-center text-[var(--text-secondary)]">
        Cifrado 100% local · Sin servidores · Política <span className="font-mono-secure">connect-src &apos;none&apos;</span>
      </div>
    </div>
  );
}
