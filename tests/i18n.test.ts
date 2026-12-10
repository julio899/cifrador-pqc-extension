import { afterEach, describe, expect, it, vi } from 'vitest';
import en from '../src/locales/en.json';
import es from '../src/locales/es.json';
import {
  detectDefaultLanguage,
  resolveLanguage,
  translate,
  translateSystemMessage,
} from '../src/shared/i18n.js';
import { copySecretWithAutoClear } from '../src/ui/rpc-client.js';

function collectLeafEntries(
  obj: Record<string, unknown>,
  prefix = '',
): Array<[string, string]> {
  const entries: Array<[string, string]> = [];
  for (const [key, value] of Object.entries(obj)) {
    const path = prefix ? `${prefix}.${key}` : key;
    if (typeof value === 'string') {
      entries.push([path, value]);
    } else if (value && typeof value === 'object' && !Array.isArray(value)) {
      entries.push(...collectLeafEntries(value as Record<string, unknown>, path));
    }
  }
  return entries;
}

function extractPlaceholders(text: string): string[] {
  return [...text.matchAll(/\{([a-zA-Z0-9_]+)\}/g)].map((m) => m[1]!).sort();
}

describe('i18n · detección de idioma y catálogos JSON (es.json / en.json)', () => {
  afterEach(() => {
    vi.unstubAllGlobals();
  });

  it('detecta English y Español del navegador y usa Spanish como fallback para otros idiomas', () => {
    expect(detectDefaultLanguage('en')).toBe('en');
    expect(detectDefaultLanguage('en-US')).toBe('en');
    expect(detectDefaultLanguage('en-GB')).toBe('en');
    expect(detectDefaultLanguage('EN_au')).toBe('en');

    expect(detectDefaultLanguage('es')).toBe('es');
    expect(detectDefaultLanguage('es-ES')).toBe('es');
    expect(detectDefaultLanguage('es-419')).toBe('es');

    expect(detectDefaultLanguage('fr-FR')).toBe('es');
    expect(detectDefaultLanguage('pt-BR')).toBe('es');
    expect(detectDefaultLanguage('de-DE')).toBe('es');
    expect(detectDefaultLanguage('zh-CN')).toBe('es');
    expect(detectDefaultLanguage('ja')).toBe('es');
    expect(detectDefaultLanguage('')).toBe('es');

    vi.stubGlobal('chrome', { i18n: { getUILanguage: () => 'fr-CA' } });
    vi.stubGlobal('navigator', { language: 'fr-CA', languages: ['fr-CA'] });
    expect(detectDefaultLanguage()).toBe('es');

    vi.stubGlobal('chrome', { i18n: { getUILanguage: () => 'en-US' } });
    expect(detectDefaultLanguage()).toBe('en');
  });

  it('prioriza el idioma guardado por el usuario sobre la detección del navegador', () => {
    expect(resolveLanguage('en', 'es-ES')).toBe('en');
    expect(resolveLanguage('es', 'en-US')).toBe('es');
    expect(resolveLanguage(undefined, 'en-GB')).toBe('en');
    expect(resolveLanguage('fr', 'de-DE')).toBe('es');
  });

  it('mantiene paridad exacta de claves y placeholders entre es.json y en.json', () => {
    const esLeaves = collectLeafEntries(es);
    const enLeaves = collectLeafEntries(en);

    const esMap = new Map(esLeaves);
    const enMap = new Map(enLeaves);

    expect([...esMap.keys()].sort()).toEqual([...enMap.keys()].sort());

    const allowedEmptyKeys = new Set(['onboarding.cardBodyAfterKeys']);
    for (const [key, esValue] of esMap.entries()) {
      const enValue = enMap.get(key)!;
      if (!allowedEmptyKeys.has(key)) {
        expect(esValue.trim().length, `Claves vacías no permitidas en es.json: ${key}`).toBeGreaterThan(0);
      }
      expect(enValue.trim().length, `Claves vacías no permitidas en en.json: ${key}`).toBeGreaterThan(0);
      expect(
        extractPlaceholders(enValue),
        `Placeholders distintos en ${key}`,
      ).toEqual(extractPlaceholders(esValue));
    }
  });

  it('interpola parámetros y traduce mensajes de error del Service Worker y criptografía', () => {
    expect(translate('en', 'app.navPortals', { count: 4 })).toBe('Portals (4)');
    expect(translate('es', 'app.navPortals', { count: 4 })).toBe('Portales (4)');
    expect(translate('es', 'app.navNotes', { count: 2 })).toBe('Notas (2)');
    expect(translate('en', 'app.navNotes', { count: 2 })).toBe('Notes (2)');

    // No debe interpolar ni resolver propiedades de Object.prototype
    expect(translate('es', 'app.navPortals', {})).toBe('Portales ({count})');
    expect(translate('es', 'toString' as never)).toBe('toString');

    expect(translateSystemMessage('Bóveda bloqueada', 'en')).toBe('Vault locked');
    expect(translateSystemMessage('Bóveda bloqueada', 'es')).toBe('Bóveda bloqueada');
    expect(translateSystemMessage('Protocolo no soportado para credenciales: ftp:', 'en')).toBe(
      'Unsupported protocol for credentials: ftp:',
    );
    expect(
      translateSystemMessage('El archivo de respaldo excede el tamaño máximo permitido (16 MB)', 'en'),
    ).toBe('Backup file exceeds maximum allowed size (16 MB)');
  });

  it('devuelve mensajes de portapapeles en el idioma activo', async () => {
    const writeText = vi.fn().mockResolvedValue(undefined);
    const sendMessage = vi.fn().mockResolvedValue({ ok: true, ack: true });
    vi.stubGlobal('navigator', { clipboard: { writeText } });
    vi.stubGlobal('chrome', { runtime: { sendMessage } });

    expect(await copySecretWithAutoClear('secret', 30, 'en')).toBe(
      'Copied to clipboard (auto-clears in 30s)',
    );
    expect(await copySecretWithAutoClear('secret', 0, 'en')).toBe('Copied to clipboard');
  });
});
