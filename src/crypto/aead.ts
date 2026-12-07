import type { EncryptedBlob } from '../shared/types.js';
import { CNSA2_CONSTANTS } from './constants.js';
import {
  base64ToBytes,
  bytesToBase64,
  bytesToUtf8,
  randomBytes,
  toArrayBuffer,
  utf8ToBytes,
} from './encoding.js';

/**
 * Cifra datos sensibles con AES-256-GCM (CNSA 2.0) vinculando AAD obligatorio.
 */
export async function encryptAes256Gcm(
  keyBytes: Uint8Array,
  plaintextBytes: Uint8Array,
  aadString: string,
): Promise<EncryptedBlob> {
  if (keyBytes.length !== CNSA2_CONSTANTS.AES_KEY_BYTES) {
    throw new Error('AES-256-GCM requiere una clave de exactamente 256 bits');
  }
  const iv = randomBytes(CNSA2_CONSTANTS.GCM_IV_BYTES);
  const cryptoKey = await crypto.subtle.importKey(
    'raw',
    toArrayBuffer(keyBytes),
    { name: 'AES-GCM', length: CNSA2_CONSTANTS.AES_KEY_BITS },
    false,
    ['encrypt'],
  );

  const encrypted = await crypto.subtle.encrypt(
    {
      name: 'AES-GCM',
      iv: toArrayBuffer(iv),
      additionalData: toArrayBuffer(utf8ToBytes(aadString)),
      tagLength: CNSA2_CONSTANTS.GCM_TAG_BITS,
    },
    cryptoKey,
    toArrayBuffer(plaintextBytes),
  );

  return {
    iv: bytesToBase64(iv),
    ciphertext: bytesToBase64(new Uint8Array(encrypted)),
  };
}

/**
 * Descifra un blob AES-256-GCM validando la etiqueta de autenticación y el AAD.
 */
export async function decryptAes256Gcm(
  keyBytes: Uint8Array,
  blob: EncryptedBlob,
  aadString: string,
): Promise<Uint8Array> {
  if (keyBytes.length !== CNSA2_CONSTANTS.AES_KEY_BYTES) {
    throw new Error('AES-256-GCM requiere una clave de exactamente 256 bits');
  }
  const iv = base64ToBytes(blob.iv);
  const ciphertext = base64ToBytes(blob.ciphertext);

  const cryptoKey = await crypto.subtle.importKey(
    'raw',
    toArrayBuffer(keyBytes),
    { name: 'AES-GCM', length: CNSA2_CONSTANTS.AES_KEY_BITS },
    false,
    ['decrypt'],
  );

  const decrypted = await crypto.subtle.decrypt(
    {
      name: 'AES-GCM',
      iv: toArrayBuffer(iv),
      additionalData: toArrayBuffer(utf8ToBytes(aadString)),
      tagLength: CNSA2_CONSTANTS.GCM_TAG_BITS,
    },
    cryptoKey,
    toArrayBuffer(ciphertext),
  );

  return new Uint8Array(decrypted);
}

export async function encryptJsonWithAes256Gcm<T>(
  keyBytes: Uint8Array,
  value: T,
  aadString: string,
): Promise<EncryptedBlob> {
  const bytes = utf8ToBytes(JSON.stringify(value));
  try {
    return await encryptAes256Gcm(keyBytes, bytes, aadString);
  } finally {
    bytes.fill(0);
  }
}

export async function decryptJsonWithAes256Gcm<T>(
  keyBytes: Uint8Array,
  blob: EncryptedBlob,
  aadString: string,
): Promise<T> {
  const bytes = await decryptAes256Gcm(keyBytes, blob, aadString);
  try {
    return JSON.parse(bytesToUtf8(bytes)) as T;
  } finally {
    bytes.fill(0);
  }
}
