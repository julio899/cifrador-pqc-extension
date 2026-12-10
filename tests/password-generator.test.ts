import { afterEach, describe, expect, it, vi } from 'vitest';
import {
  estimatePasswordEntropyBits,
  generateSecurePassword,
} from '../src/crypto/password-generator.js';
import { copySecretWithAutoClear } from '../src/ui/rpc-client.js';

describe('Generador de Contraseñas Seguras CSPRNG y Copiado', () => {
  afterEach(() => {
    vi.restoreAllMocks();
    vi.unstubAllGlobals();
  });

  it('respeta longitudes configuradas, límites min/max y manejo seguro de NaN', () => {
    expect(
      generateSecurePassword({
        length: 12,
        uppercase: true,
        lowercase: true,
        numbers: true,
        symbols: true,
      }).length,
    ).toBe(12);

    expect(
      generateSecurePassword({
        length: 4,
        uppercase: true,
        lowercase: true,
        numbers: true,
        symbols: true,
      }).length,
    ).toBe(12);

    expect(
      generateSecurePassword({
        length: 200,
        uppercase: true,
        lowercase: true,
        numbers: true,
        symbols: true,
      }).length,
    ).toBe(128);

    expect(
      generateSecurePassword({
        length: Number.NaN,
        uppercase: true,
        lowercase: true,
        numbers: true,
        symbols: true,
      }).length,
    ).toBe(20);
  });

  it('garantiza inclusión de cada categoría activada y excluye categorías desactivadas', () => {
    const full = generateSecurePassword({
      length: 24,
      uppercase: true,
      lowercase: true,
      numbers: true,
      symbols: true,
    });
    expect(full).toMatch(/[A-Z]/);
    expect(full).toMatch(/[a-z]/);
    expect(full).toMatch(/[0-9]/);
    expect(full).toMatch(/[^a-zA-Z0-9]/);

    const alphaNum = generateSecurePassword({
      length: 32,
      uppercase: true,
      lowercase: true,
      numbers: true,
      symbols: false,
    });
    expect(alphaNum).toMatch(/[A-Z]/);
    expect(alphaNum).toMatch(/[a-z]/);
    expect(alphaNum).toMatch(/[0-9]/);
    expect(alphaNum).toMatch(/^[a-zA-Z0-9]+$/);

    const digitsOnly = generateSecurePassword({
      length: 16,
      uppercase: false,
      lowercase: false,
      numbers: true,
      symbols: false,
    });
    expect(digitsOnly).toMatch(/^[0-9]{16}$/);
  });

  it('evita caracteres ambiguos por defecto y permite habilitar alfabeto completo', () => {
    for (let i = 0; i < 40; i++) {
      const safe = generateSecurePassword({
        length: 32,
        uppercase: true,
        lowercase: true,
        numbers: true,
        symbols: false,
        avoidAmbiguous: true,
      });
      expect(safe).not.toMatch(/[01IOl]/);
    }

    // Con avoidAmbiguous: false sobre dígitos, eventualmente aparecen 0 y 1
    let seenZeroOrOne = false;
    for (let i = 0; i < 30; i++) {
      const digits = generateSecurePassword({
        length: 24,
        uppercase: false,
        lowercase: false,
        numbers: true,
        symbols: false,
        avoidAmbiguous: false,
      });
      if (/[01]/.test(digits)) {
        seenZeroOrOne = true;
        break;
      }
    }
    expect(seenZeroOrOne).toBe(true);
  });

  it('genera contraseñas únicas y calcula entropía consistente', () => {
    const seen = new Set<string>();
    for (let i = 0; i < 50; i++) {
      const pwd = generateSecurePassword({
        length: 24,
        uppercase: true,
        lowercase: true,
        numbers: true,
        symbols: true,
      });
      seen.add(pwd);
      expect(estimatePasswordEntropyBits(pwd)).toBeGreaterThanOrEqual(120);
    }
    expect(seen.size).toBe(50);
    expect(estimatePasswordEntropyBits('')).toBe(0);
  });

  it('copia la contraseña generada al portapapeles y programa limpieza automática', async () => {
    const writeText = vi.fn().mockResolvedValue(undefined);
    const sendMessage = vi.fn().mockResolvedValue({ ok: true, ack: true });

    vi.stubGlobal('navigator', { clipboard: { writeText } });
    vi.stubGlobal('chrome', { runtime: { sendMessage } });

    const generated = generateSecurePassword({
      length: 24,
      uppercase: true,
      lowercase: true,
      numbers: true,
      symbols: true,
    });

    const msgWithTimer = await copySecretWithAutoClear(generated, 30);
    expect(writeText).toHaveBeenCalledWith(generated);
    expect(sendMessage).toHaveBeenCalledWith({ type: 'CLIPBOARD_SCHEDULE_CLEAR' });
    expect(msgWithTimer).toBe('Copiada al portapapeles (se limpiará en 30s)');

    const msgNoTimer = await copySecretWithAutoClear(generated, 0);
    expect(msgNoTimer).toBe('Copiada al portapapeles');
  });

  it('maneja límites extremos de longitud y desactivación de todas las clases sin error', () => {
    const fallbackAll = generateSecurePassword({
      length: 0,
      uppercase: false,
      lowercase: false,
      numbers: false,
      symbols: false,
    });
    expect(fallbackAll.length).toBe(12);

    const infLength = generateSecurePassword({
      length: Number.POSITIVE_INFINITY,
      uppercase: false,
      lowercase: false,
      numbers: false,
      symbols: true,
    });
    expect(infLength.length).toBe(20);
    expect(infLength).toMatch(/^[^a-zA-Z0-9]+$/);
  });
});
