import type { EncryptedBlob } from '../shared/types.js';
import { CNSA2_CONSTANTS } from './constants.js';
import {
  base64ToBytes,
  bytesToBase64,
  bytesToUtf8,
  randomBytes,
  utf8ToBytes,
  withArrayBuffer,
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
  if (typeof aadString !== 'string' || aadString.length === 0) {
    throw new Error('AES-256-GCM requiere AAD obligatorio no vacío');
  }
  const iv = randomBytes(CNSA2_CONSTANTS.GCM_IV_BYTES);
  const aadBytes = utf8ToBytes(aadString);
  const cryptoKey = await withArrayBuffer(keyBytes, (keyBuf) =>
    crypto.subtle.importKey(
      'raw',
      keyBuf,
      { name: 'AES-GCM', length: CNSA2_CONSTANTS.AES_KEY_BITS },
      false,
      ['encrypt'],
    ),
  );

  const encrypted = await withArrayBuffer(iv, (ivBuf) =>
    withArrayBuffer(aadBytes, (aadBuf) =>
      withArrayBuffer(plaintextBytes, (plainBuf) =>
        crypto.subtle.encrypt(
          {
            name: 'AES-GCM',
            iv: ivBuf,
            additionalData: aadBuf,
            tagLength: CNSA2_CONSTANTS.GCM_TAG_BITS,
          },
          cryptoKey,
          plainBuf,
        ),
      ),
    ),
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
  if (typeof aadString !== 'string' || aadString.length === 0) {
    throw new Error('AES-256-GCM requiere AAD obligatorio no vacío');
  }
  if (!blob || typeof blob !== 'object' || typeof blob.iv !== 'string' || typeof blob.ciphertext !== 'string') {
    throw new Error('Blob AES-256-GCM inválido');
  }
  const iv = base64ToBytes(blob.iv);
  if (iv.length !== CNSA2_CONSTANTS.GCM_IV_BYTES) {
    throw new Error('IV AES-256-GCM inválido: debe ser exactamente de 96 bits');
  }
  const ciphertext = base64ToBytes(blob.ciphertext);
  if (ciphertext.length < CNSA2_CONSTANTS.GCM_TAG_BYTES) {
    throw new Error('Ciphertext AES-256-GCM truncado');
  }

  const aadBytes = utf8ToBytes(aadString);
  const cryptoKey = await withArrayBuffer(keyBytes, (keyBuf) =>
    crypto.subtle.importKey(
      'raw',
      keyBuf,
      { name: 'AES-GCM', length: CNSA2_CONSTANTS.AES_KEY_BITS },
      false,
      ['decrypt'],
    ),
  );

  const decrypted = await withArrayBuffer(iv, (ivBuf) =>
    withArrayBuffer(aadBytes, (aadBuf) =>
      withArrayBuffer(ciphertext, (ctBuf) =>
        crypto.subtle.decrypt(
          {
            name: 'AES-GCM',
            iv: ivBuf,
            additionalData: aadBuf,
            tagLength: CNSA2_CONSTANTS.GCM_TAG_BITS,
          },
          cryptoKey,
          ctBuf,
        ),
      ),
    ),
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
