import en from '../locales/en.json';
import es from '../locales/es.json';
import type { AppLanguage } from './types.js';

export type TranslationCatalog = typeof es;

export const TRANSLATION_CATALOGS: Record<AppLanguage, TranslationCatalog> = {
  es,
  en,
};

export const SUPPORTED_LANGUAGES: ReadonlyArray<{
  code: AppLanguage;
  label: string;
  shortLabel: string;
}> = [
  { code: 'es', label: es.meta.langEs, shortLabel: 'ES' },
  { code: 'en', label: en.meta.langEn, shortLabel: 'EN' },
];

type LeafKeys<T, Prefix extends string = ''> = {
  [K in keyof T & string]: T[K] extends string
    ? Prefix extends ''
      ? K
      : `${Prefix}.${K}`
    : T[K] extends Record<string, unknown>
      ? LeafKeys<T[K], Prefix extends '' ? K : `${Prefix}.${K}`>
      : never;
}[keyof T & string];

export type TranslationKey = LeafKeys<Omit<TranslationCatalog, 'systemErrors'>>;

export function isSupportedLanguage(value: unknown): value is AppLanguage {
  return value === 'es' || value === 'en';
}

function readBrowserLocale(): string {
  const chromeUiLang =
    typeof globalThis !== 'undefined' &&
    typeof (globalThis as { chrome?: { i18n?: { getUILanguage?: () => string } } }).chrome?.i18n
      ?.getUILanguage === 'function'
      ? (globalThis as { chrome: { i18n: { getUILanguage: () => string } } }).chrome.i18n.getUILanguage()
      : undefined;

  if (chromeUiLang) {
    return chromeUiLang;
  }

  if (typeof globalThis !== 'undefined' && typeof globalThis.navigator !== 'undefined') {
    return globalThis.navigator.language || globalThis.navigator.languages?.[0] || '';
  }

  return '';
}

/**
 * Detecta el idioma inicial a partir del navegador.
 * - Inglés ('en', 'en-US', 'en-GB', ...) -> 'en'
 * - Español ('es', 'es-ES', 'es-419', ...) -> 'es'
 * - Cualquier otro idioma -> 'es' por defecto
 */
export function detectDefaultLanguage(rawLocale?: string): AppLanguage {
  const candidate = rawLocale !== undefined ? rawLocale : readBrowserLocale();
  const primary = candidate.trim().toLowerCase().split(/[-_]/)[0];
  if (primary === 'en') {
    return 'en';
  }
  return 'es';
}

export function resolveLanguage(stored?: unknown, rawLocale?: string): AppLanguage {
  return isSupportedLanguage(stored) ? stored : detectDefaultLanguage(rawLocale);
}

function lookupCatalogValue(catalog: TranslationCatalog, key: string): string | undefined {
  const parts = key.split('.');
  let current: unknown = catalog;
  for (const part of parts) {
    if (
      !current ||
      typeof current !== 'object' ||
      !Object.prototype.hasOwnProperty.call(current, part)
    ) {
      return undefined;
    }
    current = (current as Record<string, unknown>)[part];
  }
  return typeof current === 'string' ? current : undefined;
}

export function translate(
  lang: AppLanguage,
  key: TranslationKey,
  params?: Record<string, string | number>,
): string {
  const template =
    lookupCatalogValue(TRANSLATION_CATALOGS[lang], key) ??
    lookupCatalogValue(TRANSLATION_CATALOGS.es, key) ??
    key;

  if (!params) {
    return template;
  }

  return template.replace(/\{([a-zA-Z0-9_]+)\}/g, (match, token: string) =>
    Object.prototype.hasOwnProperty.call(params, token) ? String(params[token]) : match,
  );
}

export function translateSystemMessage(message: string, lang: AppLanguage): string {
  if (!message || lang === 'es') {
    return message;
  }

  const dict = TRANSLATION_CATALOGS[lang].systemErrors as Record<string, string>;
  if (Object.prototype.hasOwnProperty.call(dict, message)) {
    return dict[message]!;
  }

  const esPrefix = 'Protocolo no soportado para credenciales: ';
  if (message.startsWith(esPrefix)) {
    const protocol = message.slice(esPrefix.length);
    return `${dict.__unsupportedProtocolPrefix ?? esPrefix}${protocol}`;
  }

  return message;
}

export function formatDateTime(
  timestamp: number,
  lang: AppLanguage,
  includeTime = true,
): string {
  const locale = lang === 'en' ? 'en-US' : 'es-ES';
  const date = new Date(timestamp);
  return includeTime ? date.toLocaleString(locale) : date.toLocaleDateString(locale);
}
