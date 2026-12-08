import { useEffect, useRef, useState } from 'react';
import { Check, ChevronDown, Globe } from 'lucide-react';
import { SUPPORTED_LANGUAGES } from '../../shared/i18n.js';
import { useI18n } from '../i18n-context.js';

interface Props {
  className?: string;
}

export function LanguageSelector({ className = '' }: Props) {
  const { lang, setLanguage, t } = useI18n();
  const [open, setOpen] = useState(false);
  const containerRef = useRef<HTMLDivElement | null>(null);

  const current = SUPPORTED_LANGUAGES.find((item) => item.code === lang) ?? SUPPORTED_LANGUAGES[0]!;

  useEffect(() => {
    if (!open) return;
    const handleOutside = (event: MouseEvent) => {
      if (containerRef.current && !containerRef.current.contains(event.target as Node)) {
        setOpen(false);
      }
    };
    const handleEscape = (event: KeyboardEvent) => {
      if (event.key === 'Escape') {
        setOpen(false);
      }
    };
    document.addEventListener('mousedown', handleOutside);
    document.addEventListener('keydown', handleEscape);
    return () => {
      document.removeEventListener('mousedown', handleOutside);
      document.removeEventListener('keydown', handleEscape);
    };
  }, [open]);

  return (
    <div ref={containerRef} className={`relative shrink-0 ${className}`}>
      <button
        type="button"
        onClick={() => setOpen((curr) => !curr)}
        aria-haspopup="listbox"
        aria-expanded={open}
        aria-label={t('meta.selectorAriaLabel')}
        title={t('meta.selectorAriaLabel')}
        className="h-7 px-2 rounded-lg bg-[var(--bg-surface)] hover:bg-[var(--bg-elevated)] border border-[var(--border-subtle)] hover:border-[var(--accent-primary)]/70 transition flex items-center gap-1.5 text-[11px] font-semibold text-[var(--text-primary)] cursor-pointer"
      >
        <Globe className="w-3.5 h-3.5 text-[var(--accent-primary)] shrink-0" />
        <span className="font-mono-secure tracking-wide">{current.shortLabel}</span>
        <ChevronDown
          className={`w-3 h-3 text-[var(--text-secondary)] transition-transform ${
            open ? 'rotate-180' : ''
          }`}
        />
      </button>

      {open && (
        <div
          role="listbox"
          aria-label={t('meta.selectorAriaLabel')}
          className="absolute right-0 top-full mt-1.5 w-36 rounded-xl bg-[var(--bg-surface)] border border-[var(--border-subtle)] shadow-2xl p-1 z-50"
        >
          {SUPPORTED_LANGUAGES.map((option) => {
            const active = option.code === lang;
            return (
              <button
                key={option.code}
                type="button"
                role="option"
                aria-selected={active}
                onClick={() => {
                  setOpen(false);
                  if (!active) {
                    setLanguage(option.code).catch(() => {});
                  }
                }}
                className={`w-full px-2.5 py-1.5 rounded-lg text-xs flex items-center justify-between gap-2 transition cursor-pointer ${
                  active
                    ? 'bg-[var(--bg-elevated)] text-[var(--accent-primary)] font-semibold'
                    : 'text-[var(--text-primary)] hover:bg-[var(--bg-elevated)]/70'
                }`}
              >
                <span className="flex items-center gap-2">
                  <span className="font-mono-secure text-[10px] text-[var(--text-secondary)]">
                    {option.shortLabel}
                  </span>
                  <span>{option.label}</span>
                </span>
                {active && <Check className="w-3.5 h-3.5 shrink-0" />}
              </button>
            );
          })}
        </div>
      )}
    </div>
  );
}
