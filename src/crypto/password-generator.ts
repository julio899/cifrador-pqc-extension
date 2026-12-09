export interface PasswordGeneratorOptions {
  length: number;
  uppercase: boolean;
  lowercase: boolean;
  numbers: boolean;
  symbols: boolean;
  avoidAmbiguous?: boolean;
}

const UPPER_SAFE = 'ABCDEFGHJKLMNPQRSTUVWXYZ';
const UPPER_FULL = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ';
const LOWER_SAFE = 'abcdefghijkmnopqrstuvwxyz';
const LOWER_FULL = 'abcdefghijklmnopqrstuvwxyz';
const NUMBERS_SAFE = '23456789';
const NUMBERS_FULL = '0123456789';
const SYMBOLS = '!@#$%^&*()-_=+[]{}|;:,.?';

/**
 * Índice aleatorio uniforme sin sesgo de módulo mediante rejection sampling.
 */
function secureRandomInt(maxExclusive: number): number {
  if (!Number.isInteger(maxExclusive) || maxExclusive <= 0 || maxExclusive > 0xffffffff) {
    throw new Error('Rango inválido para CSPRNG');
  }
  const limit = Math.floor(0x100000000 / maxExclusive) * maxExclusive;
  const buf = new Uint32Array(1);
  while (true) {
    crypto.getRandomValues(buf);
    const value = buf[0]!;
    if (value < limit) {
      return value % maxExclusive;
    }
  }
}

export function generateSecurePassword(options: PasswordGeneratorOptions): string {
  const rawLength = Number.isFinite(options.length) ? options.length : 20;
  const length = Math.min(128, Math.max(12, Math.floor(rawLength)));
  const avoidAmbiguous = options.avoidAmbiguous ?? true;
  const upperPool = avoidAmbiguous ? UPPER_SAFE : UPPER_FULL;
  const lowerPool = avoidAmbiguous ? LOWER_SAFE : LOWER_FULL;
  const numbersPool = avoidAmbiguous ? NUMBERS_SAFE : NUMBERS_FULL;

  const pools: string[] = [];
  if (options.uppercase) pools.push(upperPool);
  if (options.lowercase) pools.push(lowerPool);
  if (options.numbers) pools.push(numbersPool);
  if (options.symbols) pools.push(SYMBOLS);

  if (pools.length === 0) {
    pools.push(upperPool, lowerPool, numbersPool, SYMBOLS);
  }

  const combined = pools.join('');
  const chars: string[] = [];

  // Garantiza al menos un carácter de cada categoría seleccionada
  for (const pool of pools) {
    chars.push(pool[secureRandomInt(pool.length)]!);
  }

  while (chars.length < length) {
    chars.push(combined[secureRandomInt(combined.length)]!);
  }

  // Barajado Fisher-Yates criptográfico
  for (let i = chars.length - 1; i > 0; i--) {
    const j = secureRandomInt(i + 1);
    const tmp = chars[i]!;
    chars[i] = chars[j]!;
    chars[j] = tmp;
  }

  return chars.join('');
}

export function estimatePasswordEntropyBits(password: string): number {
  if (!password) return 0;
  let charset = 0;
  if (/[a-z]/.test(password)) charset += 26;
  if (/[A-Z]/.test(password)) charset += 26;
  if (/[0-9]/.test(password)) charset += 10;
  if (/[^a-zA-Z0-9]/.test(password)) charset += 32;
  if (charset === 0) return 0;
  return Math.round(password.length * Math.log2(charset));
}
