import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useMemo,
  useState,
  type ReactNode,
} from 'react';
import {
  TRANSLATION_CATALOGS,
  detectDefaultLanguage,
  isSupportedLanguage,
  translate,
  translateSystemMessage,
  type TranslationKey,
} from '../shared/i18n.js';
import type { AppLanguage } from '../shared/types.js';
import { isExtensionOptionsPage } from './backup-io.js';
import { callRpc } from './rpc-client.js';

interface I18nContextValue {
  lang: AppLanguage;
  setLanguage: (next: AppLanguage) => Promise<void>;
  t: (key: TranslationKey, params?: Record<string, string | number>) => string;
  formatError: (err: unknown, fallbackKey: TranslationKey) => string;
}

const I18nContext = createContext<I18nContextValue | null>(null);

interface ProviderProps {
  settingsLanguage?: AppLanguage;
  onLanguagePersisted?: (next: AppLanguage) => void;
  children: ReactNode;
}

export function I18nProvider({
  settingsLanguage,
  onLanguagePersisted,
  children,
}: ProviderProps) {
  const [lang, setLang] = useState<AppLanguage>(() =>
    isSupportedLanguage(settingsLanguage) ? settingsLanguage : detectDefaultLanguage(),
  );

  useEffect(() => {
    if (isSupportedLanguage(settingsLanguage)) {
      setLang(settingsLanguage);
    }
  }, [settingsLanguage]);

  useEffect(() => {
    document.documentElement.lang = lang;
    document.title = isExtensionOptionsPage()
      ? translate(lang, 'meta.optionsTitle')
      : translate(lang, 'meta.popupTitle');
  }, [lang]);

  const setLanguage = useCallback(
    async (next: AppLanguage) => {
      setLang(next);
      onLanguagePersisted?.(next);
      try {
        await callRpc({
          type: 'SETTINGS_UPDATE',
          patch: { language: next },
        });
      } catch {
        // Si el almacenamiento falla temporalmente, mantenemos la selección activa en memoria
      }
    },
    [onLanguagePersisted],
  );

  const t = useCallback(
    (key: TranslationKey, params?: Record<string, string | number>) =>
      translate(lang, key, params),
    [lang],
  );

  const formatError = useCallback(
    (err: unknown, fallbackKey: TranslationKey) => {
      if (err instanceof Error && err.message) {
        const isKnownSystemError =
          Object.prototype.hasOwnProperty.call(TRANSLATION_CATALOGS.es.systemErrors, err.message) ||
          err.message.startsWith('Protocolo no soportado para credenciales: ');
        if (isKnownSystemError) {
          return translateSystemMessage(err.message, lang);
        }
      }
      return translate(lang, fallbackKey);
    },
    [lang],
  );

  const value = useMemo<I18nContextValue>(
    () => ({ lang, setLanguage, t, formatError }),
    [lang, setLanguage, t, formatError],
  );

  return <I18nContext.Provider value={value}>{children}</I18nContext.Provider>;
}

export function useI18n(): I18nContextValue {
  const ctx = useContext(I18nContext);
  if (!ctx) {
    throw new Error('useI18n must be used inside I18nProvider');
  }
  return ctx;
}
