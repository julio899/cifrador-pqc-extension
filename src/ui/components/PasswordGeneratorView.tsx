import { useEffect, useRef, useState } from 'react';
import { Check, Copy, Plus, RefreshCw, ShieldCheck } from 'lucide-react';
import {
  estimatePasswordEntropyBits,
  generateSecurePassword,
  type PasswordGeneratorOptions,
} from '../../crypto/password-generator.js';
import { copySecretWithAutoClear } from '../rpc-client.js';

interface Props {
  clipboardClearSeconds: number;
  onSaveAsCredential: (generatedPassword: string) => void;
  onToast: (msg: string) => void;
}

const DEFAULT_OPTIONS: PasswordGeneratorOptions = {
  length: 24,
  uppercase: true,
  lowercase: true,
  numbers: true,
  symbols: true,
  avoidAmbiguous: true,
};

const QUICK_LENGTHS = [16, 24, 32, 48] as const;

type CharsetToggleKey = 'uppercase' | 'lowercase' | 'numbers' | 'symbols';

const CHARSET_TOGGLES: Array<{ key: CharsetToggleKey; label: string }> = [
  { key: 'uppercase', label: 'Mayúsculas (A-Z)' },
  { key: 'lowercase', label: 'Minúsculas (a-z)' },
  { key: 'numbers', label: 'Números (0-9)' },
  { key: 'symbols', label: 'Símbolos (!@#$)' },
];

function describeEntropyStrength(entropy: number): {
  label: string;
  barClass: string;
  percent: number;
} {
  const percent = Math.min(100, Math.max(15, Math.round((entropy / 160) * 100)));
  if (entropy >= 128) {
    return {
      label: 'Fortaleza Poscuántica CNSA 2.0',
      barClass: 'bg-emerald-500',
      percent,
    };
  }
  if (entropy >= 80) {
    return { label: 'Muy Fuerte', barClass: 'bg-sky-500', percent };
  }
  if (entropy >= 60) {
    return { label: 'Aceptable', barClass: 'bg-amber-500', percent };
  }
  return { label: 'Moderada', barClass: 'bg-rose-500', percent };
}

export function PasswordGeneratorView({
  clipboardClearSeconds,
  onSaveAsCredential,
  onToast,
}: Props) {
  const [options, setOptions] = useState<PasswordGeneratorOptions>(DEFAULT_OPTIONS);
  const [password, setPassword] = useState<string>(() =>
    generateSecurePassword(DEFAULT_OPTIONS),
  );
  const [copied, setCopied] = useState(false);
  const copyTimerRef = useRef<number | null>(null);

  useEffect(() => {
    return () => {
      if (copyTimerRef.current) {
        window.clearTimeout(copyTimerRef.current);
      }
    };
  }, []);

  function updateAndRegenerate(patch: Partial<PasswordGeneratorOptions>) {
    const next = { ...options, ...patch };
    setOptions(next);
    setPassword(generateSecurePassword(next));
    setCopied(false);
  }

  function handleCharsetToggle(key: CharsetToggleKey, checked: boolean) {
    if (!checked) {
      const activeCount = CHARSET_TOGGLES.filter((item) => options[item.key]).length;
      if (activeCount <= 1) {
        onToast('Mantén al menos un tipo de carácter activo');
        return;
      }
    }
    updateAndRegenerate({ [key]: checked });
  }

  async function handleCopy() {
    if (!password) return;
    try {
      const message = await copySecretWithAutoClear(password, clipboardClearSeconds);
      setCopied(true);
      onToast(message);
      if (copyTimerRef.current) {
        window.clearTimeout(copyTimerRef.current);
      }
      copyTimerRef.current = window.setTimeout(() => {
        setCopied(false);
      }, 2000);
    } catch (err) {
      onToast(err instanceof Error ? err.message : 'No se pudo copiar al portapapeles');
    }
  }

  const entropy = estimatePasswordEntropyBits(password);
  const strength = describeEntropyStrength(entropy);

  return (
    <div className="h-full overflow-y-auto p-3.5 space-y-3">
      {/* Resultado generado con botón de copiar al lado */}
      <section className="rounded-xl p-3.5 bg-[var(--bg-surface)] border border-[var(--border-subtle)] space-y-2.5">
        <div className="flex items-center justify-between gap-2">
          <span className="font-display text-xs font-bold uppercase tracking-wider">
            Contraseña Segura (CSPRNG)
          </span>
          <span className="text-[11px] font-mono-secure text-[var(--accent-primary)]">
            {entropy} bits
          </span>
        </div>

        <div className="flex items-center gap-1.5">
          <div className="flex-1 min-w-0 max-h-20 overflow-y-auto px-3 py-2 rounded-lg bg-[var(--bg-base)] border border-[var(--border-subtle)] font-mono-secure text-xs text-[var(--accent-primary)] leading-relaxed break-all select-all">
            {password}
          </div>

          <div className="flex items-center gap-1 shrink-0">
            <button
              type="button"
              onClick={() => updateAndRegenerate({})}
              aria-label="Generar nueva contraseña"
              title="Generar nueva contraseña"
              className="p-2 rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-base)] text-[var(--text-secondary)] hover:text-[var(--text-primary)] hover:border-[var(--accent-primary)] transition cursor-pointer"
            >
              <RefreshCw className="w-4 h-4" />
            </button>

            <button
              type="button"
              onClick={handleCopy}
              aria-label="Copiar contraseña generada"
              title="Copiar contraseña al portapapeles"
              className={`px-2.5 py-2 rounded-lg border text-xs font-semibold flex items-center gap-1 transition cursor-pointer ${
                copied
                  ? 'border-emerald-500/40 bg-emerald-500/10 text-[var(--status-verified)]'
                  : 'border-transparent bg-[var(--accent-solid)] text-white hover:opacity-95'
              }`}
            >
              {copied ? <Check className="w-4 h-4" /> : <Copy className="w-4 h-4" />}
              <span>{copied ? 'Copiado' : 'Copiar'}</span>
            </button>
          </div>
        </div>

        <div className="space-y-1">
          <div className="h-1.5 w-full rounded-full bg-[var(--bg-base)] overflow-hidden">
            <div
              className={`h-full rounded-full transition-all duration-200 ${strength.barClass}`}
              style={{ width: `${strength.percent}%` }}
            />
          </div>
          <div className="flex items-center justify-between text-[11px] text-[var(--text-secondary)]">
            <span className="flex items-center gap-1">
              <ShieldCheck className="w-3.5 h-3.5 text-[var(--status-verified)]" />
              {strength.label}
            </span>
            <span>{options.length} caracteres</span>
          </div>
        </div>
      </section>

      {/* Controles de longitud y tipos de caracteres */}
      <section className="rounded-xl p-3.5 bg-[var(--bg-surface)] border border-[var(--border-subtle)] space-y-3">
        <div className="space-y-2">
          <div className="flex items-center justify-between">
            <label className="text-xs font-semibold">Longitud</label>
            <div className="flex items-center gap-1">
              {QUICK_LENGTHS.map((preset) => (
                <button
                  key={preset}
                  type="button"
                  onClick={() => updateAndRegenerate({ length: preset })}
                  className={`px-2 py-0.5 rounded text-[11px] font-mono-secure border transition cursor-pointer ${
                    options.length === preset
                      ? 'bg-[var(--accent-solid)] text-white border-transparent'
                      : 'bg-[var(--bg-base)] text-[var(--text-secondary)] border-[var(--border-subtle)] hover:text-[var(--text-primary)]'
                  }`}
                >
                  {preset}
                </button>
              ))}
            </div>
          </div>

          <input
            type="range"
            min={12}
            max={64}
            value={options.length}
            onChange={(e) => updateAndRegenerate({ length: Number(e.target.value) })}
            className="w-full accent-[var(--accent-primary)] cursor-pointer"
          />
        </div>

        <div className="grid grid-cols-2 gap-2">
          {CHARSET_TOGGLES.map((item) => (
            <label
              key={item.key}
              className="flex items-center gap-2 px-2.5 py-2 rounded-lg bg-[var(--bg-base)] border border-[var(--border-subtle)] text-xs cursor-pointer select-none"
            >
              <input
                type="checkbox"
                checked={options[item.key]}
                onChange={(e) => handleCharsetToggle(item.key, e.target.checked)}
                className="accent-[var(--accent-primary)]"
              />
              <span>{item.label}</span>
            </label>
          ))}
        </div>

        <label className="flex items-center justify-between gap-2 pt-1 text-xs text-[var(--text-secondary)] cursor-pointer select-none">
          <span>Evitar caracteres ambiguos (0/O, 1/l/I)</span>
          <input
            type="checkbox"
            checked={options.avoidAmbiguous ?? true}
            onChange={(e) => updateAndRegenerate({ avoidAmbiguous: e.target.checked })}
            className="accent-[var(--accent-primary)]"
          />
        </label>
      </section>

      <button
        type="button"
        onClick={() => onSaveAsCredential(password)}
        className="w-full py-2.5 px-4 rounded-xl bg-[var(--bg-surface)] hover:border-[var(--accent-primary)] border border-[var(--border-subtle)] text-xs font-semibold flex items-center justify-center gap-1.5 transition cursor-pointer"
      >
        <Plus className="w-4 h-4 text-[var(--accent-primary)]" />
        Guardar en nuevo portal cifrado
      </button>
    </div>
  );
}
