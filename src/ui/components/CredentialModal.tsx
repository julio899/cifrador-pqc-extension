import { useEffect, useRef, useState, type FormEvent } from 'react';
import { Check, Copy, Dices, Eye, EyeOff, X } from 'lucide-react';
import {
  estimatePasswordEntropyBits,
  generateSecurePassword,
} from '../../crypto/password-generator.js';
import { canonicalizeOrigin } from '../../crypto/encoding.js';
import { callRpc, copySecretWithAutoClear } from '../rpc-client.js';

export interface CredentialDraft {
  id?: string;
  portalName: string;
  origin: string;
  loginUrl: string;
  username: string;
  password: string;
  notes?: string;
  autoFillPreferred: boolean;
}

interface Props {
  initial: CredentialDraft;
  clipboardClearSeconds?: number;
  onClose: () => void;
  onSaved: () => void;
  onToast?: (msg: string) => void;
}

export function CredentialModal({
  initial,
  clipboardClearSeconds = 30,
  onClose,
  onSaved,
  onToast,
}: Props) {
  const [portalName, setPortalName] = useState(initial.portalName);
  const [loginUrl, setLoginUrl] = useState(initial.loginUrl);
  const [username, setUsername] = useState(initial.username);
  const [password, setPassword] = useState(initial.password);
  const [notes, setNotes] = useState(initial.notes ?? '');
  const [autoFillPreferred, setAutoFillPreferred] = useState(initial.autoFillPreferred);
  const [showPwd, setShowPwd] = useState(false);
  const [copied, setCopied] = useState(false);
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const copyTimerRef = useRef<number | null>(null);

  useEffect(() => {
    return () => {
      if (copyTimerRef.current) {
        window.clearTimeout(copyTimerRef.current);
      }
    };
  }, []);

  const entropy = estimatePasswordEntropyBits(password);

  function handleGenerate() {
    const generated = generateSecurePassword({
      length: 20,
      uppercase: true,
      lowercase: true,
      numbers: true,
      symbols: true,
    });
    setPassword(generated);
    setShowPwd(true);
    setCopied(false);
  }

  async function handleCopyPassword() {
    if (!password) return;
    try {
      const msg = await copySecretWithAutoClear(password, clipboardClearSeconds);
      setCopied(true);
      onToast?.(msg);
      if (copyTimerRef.current) {
        window.clearTimeout(copyTimerRef.current);
      }
      copyTimerRef.current = window.setTimeout(() => {
        setCopied(false);
      }, 2000);
    } catch (err) {
      onToast?.(err instanceof Error ? err.message : 'No se pudo copiar al portapapeles');
    }
  }

  async function handleSubmit(e: FormEvent) {
    e.preventDefault();
    setError(null);
    let canonicalOrigin: string;
    try {
      canonicalOrigin = canonicalizeOrigin(loginUrl || initial.origin);
    } catch {
      setError('Introduce una URL o dominio válido (ej. https://portal.com).');
      return;
    }

    setSaving(true);
    try {
      await callRpc({
        type: 'CREDENTIAL_SAVE',
        payload: {
          id: initial.id,
          portalName: portalName.trim() || new URL(canonicalOrigin).hostname,
          origin: canonicalOrigin,
          loginUrl: loginUrl.trim() || canonicalOrigin,
          username: username.trim(),
          password,
          notes: notes.trim() || undefined,
          autoFillPreferred,
        },
      });
      onSaved();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'No se pudo cifrar la credencial');
    } finally {
      setSaving(false);
    }
  }

  return (
    <div className="fixed inset-0 z-50 bg-black/65 backdrop-blur-[2px] flex items-center justify-center p-3">
      <div className="w-full max-w-md rounded-2xl bg-[var(--bg-surface)] border border-[var(--border-subtle)] shadow-2xl overflow-hidden">
        <div className="flex items-center justify-between px-4 py-3 border-b border-[var(--border-subtle)] bg-[var(--bg-elevated)]">
          <h2 className="font-display text-sm font-bold">
            {initial.id ? 'Editar Portal Cifrado' : 'Nuevo Portal Cifrado'}
          </h2>
          <button
            type="button"
            onClick={onClose}
            className="text-[var(--text-secondary)] hover:text-[var(--text-primary)] cursor-pointer"
          >
            <X className="w-4 h-4" />
          </button>
        </div>

        <form onSubmit={handleSubmit} className="p-4 space-y-3 max-h-[460px] overflow-y-auto">
          <div>
            <label className="block text-xs font-medium text-[var(--text-secondary)] mb-1">
              URL o Dominio del Portal
            </label>
            <input
              type="text"
              value={loginUrl}
              onChange={(e) => setLoginUrl(e.target.value)}
              placeholder="https://github.com/login"
              className="w-full px-3 py-2 rounded-lg text-xs bg-[var(--bg-base)] border border-[var(--border-subtle)] focus:outline-none focus:border-[var(--accent-primary)]"
              required
            />
          </div>

          <div>
            <label className="block text-xs font-medium text-[var(--text-secondary)] mb-1">
              Nombre del Portal
            </label>
            <input
              type="text"
              value={portalName}
              onChange={(e) => setPortalName(e.target.value)}
              placeholder="GitHub Corporativo"
              className="w-full px-3 py-2 rounded-lg text-xs bg-[var(--bg-base)] border border-[var(--border-subtle)] focus:outline-none focus:border-[var(--accent-primary)]"
            />
          </div>

          <div>
            <label className="block text-xs font-medium text-[var(--text-secondary)] mb-1">
              Usuario o Correo
            </label>
            <input
              type="text"
              value={username}
              onChange={(e) => setUsername(e.target.value)}
              placeholder="usuario@empresa.com"
              className="w-full px-3 py-2 rounded-lg text-xs bg-[var(--bg-base)] border border-[var(--border-subtle)] focus:outline-none focus:border-[var(--accent-primary)]"
              required
            />
          </div>

          <div>
            <div className="flex items-center justify-between mb-1">
              <label className="text-xs font-medium text-[var(--text-secondary)]">
                Contraseña ({entropy} bits)
              </label>
              <button
                type="button"
                onClick={handleGenerate}
                className="flex items-center gap-1 text-[11px] font-medium text-[var(--accent-primary)] hover:underline cursor-pointer"
              >
                <Dices className="w-3.5 h-3.5" />
                Generar CSPRNG
              </button>
            </div>
            <div className="flex items-center gap-1.5">
              <div className="relative flex-1">
                <input
                  type={showPwd ? 'text' : 'password'}
                  value={password}
                  onChange={(e) => {
                    setPassword(e.target.value);
                    setCopied(false);
                  }}
                  placeholder="Contraseña secreta"
                  className="w-full px-3 py-2 pr-9 rounded-lg text-xs font-mono-secure bg-[var(--bg-base)] border border-[var(--border-subtle)] focus:outline-none focus:border-[var(--accent-primary)]"
                  required
                />
                <button
                  type="button"
                  onClick={() => setShowPwd(!showPwd)}
                  aria-label={showPwd ? 'Ocultar clave' : 'Mostrar clave'}
                  title={showPwd ? 'Ocultar clave' : 'Mostrar clave'}
                  className="absolute right-2.5 top-1/2 -translate-y-1/2 text-[var(--text-secondary)] hover:text-[var(--text-primary)] cursor-pointer"
                >
                  {showPwd ? <EyeOff className="w-4 h-4" /> : <Eye className="w-4 h-4" />}
                </button>
              </div>
              <button
                type="button"
                onClick={handleCopyPassword}
                disabled={!password}
                aria-label="Copiar clave generada"
                title="Copiar clave al portapapeles"
                className={`p-2 rounded-lg border transition cursor-pointer disabled:opacity-40 disabled:cursor-not-allowed ${
                  copied
                    ? 'border-emerald-500/40 bg-emerald-500/10 text-[var(--status-verified)]'
                    : 'border-[var(--border-subtle)] bg-[var(--bg-base)] text-[var(--text-secondary)] hover:text-[var(--text-primary)] hover:border-[var(--accent-primary)]'
                }`}
              >
                {copied ? <Check className="w-4 h-4" /> : <Copy className="w-4 h-4" />}
              </button>
            </div>
          </div>

          <div>
            <label className="block text-xs font-medium text-[var(--text-secondary)] mb-1">
              Notas (opcional)
            </label>
            <textarea
              rows={2}
              value={notes}
              onChange={(e) => setNotes(e.target.value)}
              placeholder="Detalles adicionales cifrados con ML-KEM-1024..."
              className="w-full px-3 py-1.5 rounded-lg text-xs bg-[var(--bg-base)] border border-[var(--border-subtle)] focus:outline-none focus:border-[var(--accent-primary)] resize-none"
            />
          </div>

          <label className="flex items-center gap-2 text-xs text-[var(--text-secondary)] cursor-pointer select-none">
            <input
              type="checkbox"
              checked={autoFillPreferred}
              onChange={(e) => setAutoFillPreferred(e.target.checked)}
              className="accent-[var(--accent-primary)]"
            />
            Cuenta prioritaria para autocompletado en este portal
          </label>

          {error && (
            <div className="p-2 rounded-lg text-xs bg-rose-500/10 border border-rose-500/40 text-rose-400">
              {error}
            </div>
          )}

          <div className="flex justify-end gap-2 pt-2">
            <button
              type="button"
              onClick={onClose}
              className="px-3 py-2 rounded-lg text-xs border border-[var(--border-subtle)] text-[var(--text-secondary)] hover:text-[var(--text-primary)] cursor-pointer"
            >
              Cancelar
            </button>
            <button
              type="submit"
              disabled={saving}
              className="px-4 py-2 rounded-lg text-xs font-semibold bg-[var(--accent-solid)] text-white hover:opacity-95 disabled:opacity-60 cursor-pointer"
            >
              {saving ? 'Cifrando ML-KEM-1024...' : 'Guardar Cifrado'}
            </button>
          </div>
        </form>
      </div>
    </div>
  );
}
