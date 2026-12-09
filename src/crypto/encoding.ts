const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder('utf-8', { fatal: true });
const BASE64_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
const STRICT_BASE64_RE = /^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/;

export function utf8ToBytes(value: string): Uint8Array {
  return textEncoder.encode(value);
}

export function bytesToUtf8(bytes: Uint8Array): string {
  return textDecoder.decode(bytes);
}

export function bytesToBase64(bytes: Uint8Array): string {
  const parts: string[] = [];
  const chunkSize = 0x4000;
  for (let i = 0; i < bytes.length; i += chunkSize) {
    const end = Math.min(i + chunkSize, bytes.length);
    let chunk = '';
    for (let j = i; j < end; j++) {
      chunk += String.fromCharCode(bytes[j]!);
    }
    parts.push(chunk);
  }
  return btoa(parts.join(''));
}

export function base64ToBytes(base64: string): Uint8Array {
  if (typeof base64 !== 'string' || !STRICT_BASE64_RE.test(base64)) {
    throw new Error('Cadena Base64 inválida o malformada');
  }
  if (base64.endsWith('==')) {
    const idx = BASE64_ALPHABET.indexOf(base64[base64.length - 3]!);
    if ((idx & 0x0f) !== 0) {
      throw new Error('Base64 inválido: bits de relleno no canónicos');
    }
  } else if (base64.endsWith('=')) {
    const idx = BASE64_ALPHABET.indexOf(base64[base64.length - 2]!);
    if ((idx & 0x03) !== 0) {
      throw new Error('Base64 inválido: bits de relleno no canónicos');
    }
  }

  const binary = atob(base64);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes;
}

export function bytesToHex(bytes: Uint8Array): string {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
}

function sortJsonKeys(value: unknown): unknown {
  if (Array.isArray(value)) {
    return value.map((item) => (item === undefined ? null : sortJsonKeys(item)));
  }
  if (value !== null && typeof value === 'object') {
    const record = value as Record<string, unknown>;
    const sorted = Object.create(null) as Record<string, unknown>;
    for (const key of Object.keys(record).sort()) {
      const prop = record[key];
      if (prop !== undefined) {
        Object.defineProperty(sorted, key, {
          value: sortJsonKeys(prop),
          enumerable: true,
          configurable: true,
          writable: true,
        });
      }
    }
    return sorted;
  }
  return value;
}

/**
 * Serializa cualquier valor JSON ordenando recursivamente las llaves de los objetos
 * de forma lexicográfica para garantizar firmas idénticas tras persistencia en Chrome Storage.
 */
export function canonicalJsonStringify(value: unknown): string {
  return JSON.stringify(sortJsonKeys(value));
}

export function concatBytes(...arrays: Uint8Array[]): Uint8Array {
  const total = arrays.reduce((sum, arr) => sum + arr.length, 0);
  const out = new Uint8Array(total);
  let offset = 0;
  for (const arr of arrays) {
    out.set(arr, offset);
    offset += arr.length;
  }
  return out;
}

export function randomBytes(length: number): Uint8Array {
  if (!Number.isInteger(length) || length < 0 || length > 65536) {
    throw new Error('Longitud inválida para randomBytes');
  }
  const buf = new Uint8Array(length);
  crypto.getRandomValues(buf);
  return buf;
}

/**
 * Sobrescribe buffers sensibles en memoria antes de liberar referencias.
 */
export function zeroize(...buffers: Array<Uint8Array | null | undefined>): void {
  for (const buf of buffers) {
    if (buf) {
      buf.fill(0);
    }
  }
}

/**
 * Convierte cualquier Uint8Array a ArrayBuffer limpio para WebCrypto.
 */
export function toArrayBuffer(bytes: Uint8Array): ArrayBuffer {
  const copy = new Uint8Array(bytes.byteLength);
  copy.set(bytes);
  return copy.buffer;
}

/**
 * Ejecuta una operación (p. ej. WebCrypto) sobre una copia ArrayBuffer temporal y
 * la zeroiza en memoria inmediatamente al finalizar o fallar.
 */
export async function withArrayBuffer<T>(
  bytes: Uint8Array,
  fn: (buffer: ArrayBuffer) => Promise<T> | T,
): Promise<T> {
  const copy = new Uint8Array(bytes.byteLength);
  copy.set(bytes);
  try {
    return await fn(copy.buffer);
  } finally {
    copy.fill(0);
  }
}

/**
 * Normaliza una URL o dominio a su origen canónico (`https://host[:port]`).
 */
export function canonicalizeOrigin(rawUrlOrDomain: string): string {
  const trimmed = rawUrlOrDomain.trim();
  if (!trimmed || trimmed.toLowerCase() === 'null') {
    throw new Error('URL o dominio vacío');
  }
  const hasExplicitDoubleSlashScheme = /^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//.test(trimmed);
  if (!hasExplicitDoubleSlashScheme) {
    const hasColonSchemePrefix = /^[a-zA-Z][a-zA-Z0-9+.-]*:/.test(trimmed);
    const looksLikeHostPort = /^[a-zA-Z0-9.-]+:\d+(?:[/?#]|$)/.test(trimmed);
    if (hasColonSchemePrefix && !looksLikeHostPort) {
      throw new Error('Protocolo no soportado para credenciales');
    }
  }
  const withScheme = hasExplicitDoubleSlashScheme ? trimmed : `https://${trimmed}`;
  const parsed = new URL(withScheme);
  if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') {
    throw new Error(`Protocolo no soportado para credenciales: ${parsed.protocol}`);
  }
  if (parsed.username || parsed.password) {
    throw new Error('No se permiten credenciales embebidas en la URL');
  }
  if (!parsed.hostname || parsed.hostname.toLowerCase() === 'null') {
    throw new Error('Host inválido en la URL');
  }
  return parsed.origin.toLowerCase();
}
