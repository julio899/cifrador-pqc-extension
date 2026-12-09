import { ml_kem1024 } from '@noble/post-quantum/ml-kem.js';
import { ml_dsa87 } from '@noble/post-quantum/ml-dsa.js';
import { hkdf } from '@noble/hashes/hkdf.js';
import { sha384, sha512 } from '@noble/hashes/sha2.js';
import { CNSA2_CONSTANTS } from './constants.js';
import { bytesToHex, concatBytes, utf8ToBytes } from './encoding.js';

export interface PqcKeyPairs {
  mlKemEk: Uint8Array;
  mlKemDk: Uint8Array;
  mlDsaPk: Uint8Array;
  mlDsaSk: Uint8Array;
  fingerprintSha384: string;
}

/**
 * Genera el juego completo de llaves poscuánticas NSA CNSA 2.0 (Nivel 5):
 * - ML-KEM-1024 (FIPS 203) para encapsulamiento de llaves.
 * - ML-DSA-87 (FIPS 204) para firmas digitales resistentes a computación cuántica.
 */
export function generateCnsa2KeyPairs(): PqcKeyPairs {
  const kemKeys = ml_kem1024.keygen();
  const dsaKeys = ml_dsa87.keygen();
  const fingerprintSha384 = computePublicKeyFingerprint(kemKeys.publicKey, dsaKeys.publicKey);

  return {
    mlKemEk: kemKeys.publicKey,
    mlKemDk: kemKeys.secretKey,
    mlDsaPk: dsaKeys.publicKey,
    mlDsaSk: dsaKeys.secretKey,
    fingerprintSha384,
  };
}

/**
 * Calcula la huella pública SHA-384 (CNSA 2.0) de las llaves públicas de la bóveda.
 */
export function computePublicKeyFingerprint(mlKemEk: Uint8Array, mlDsaPk: Uint8Array): string {
  if (mlKemEk.length !== CNSA2_CONSTANTS.ML_KEM_1024_PUBLIC_KEY_BYTES) {
    throw new Error('Longitud de llave pública ML-KEM-1024 inválida');
  }
  if (mlDsaPk.length !== CNSA2_CONSTANTS.ML_DSA_87_PUBLIC_KEY_BYTES) {
    throw new Error('Longitud de llave pública ML-DSA-87 inválida');
  }
  const digest = sha384(concatBytes(utf8ToBytes('AEGIS-PQC-PK-FP-V1'), mlKemEk, mlDsaPk));
  return bytesToHex(digest);
}

/**
 * Calcula la huella pública SHA-384 de la llave de firma ML-DSA-87 para verificación externa.
 */
export function computeSigningKeyFingerprint(mlDsaPk: Uint8Array): string {
  if (mlDsaPk.length !== CNSA2_CONSTANTS.ML_DSA_87_PUBLIC_KEY_BYTES) {
    throw new Error('Longitud de llave pública ML-DSA-87 inválida');
  }
  const digest = sha384(concatBytes(utf8ToBytes('AEGIS-PQC-DSA87-FP-V1'), mlDsaPk));
  return bytesToHex(digest);
}

/**
 * Encapsula una llave simétrica efímera mediante ML-KEM-1024 y la expande con HKDF-SHA-384.
 */
export function kemEncapsulateEntryKey(
  mlKemEk: Uint8Array,
  entrySalt: Uint8Array,
  hkdfInfo: string = CNSA2_CONSTANTS.HKDF_INFO_ENTRY_DEK,
): { kemCiphertext: Uint8Array; entryKey: Uint8Array } {
  if (mlKemEk.length !== CNSA2_CONSTANTS.ML_KEM_1024_PUBLIC_KEY_BYTES) {
    throw new Error('Longitud de llave pública ML-KEM-1024 inválida');
  }
  if (entrySalt.length !== CNSA2_CONSTANTS.SALT_BYTES) {
    throw new Error('Longitud de salt de entrada inválida');
  }
  if (!hkdfInfo) {
    throw new Error('HKDF info obligatorio');
  }
  const { cipherText, sharedSecret } = ml_kem1024.encapsulate(mlKemEk);
  try {
    const entryKey = hkdf(
      sha384,
      sharedSecret,
      entrySalt,
      utf8ToBytes(hkdfInfo),
      CNSA2_CONSTANTS.AES_KEY_BYTES,
    );
    return { kemCiphertext: cipherText, entryKey };
  } finally {
    sharedSecret.fill(0);
  }
}

/**
 * Desencapsula la llave simétrica de una entrada mediante ML-KEM-1024 + HKDF-SHA-384.
 */
export function kemDecapsulateEntryKey(
  kemCiphertext: Uint8Array,
  mlKemDk: Uint8Array,
  entrySalt: Uint8Array,
  hkdfInfo: string = CNSA2_CONSTANTS.HKDF_INFO_ENTRY_DEK,
): Uint8Array {
  if (kemCiphertext.length !== CNSA2_CONSTANTS.ML_KEM_1024_CIPHERTEXT_BYTES) {
    throw new Error('Longitud de ciphertext ML-KEM-1024 inválida');
  }
  if (mlKemDk.length !== CNSA2_CONSTANTS.ML_KEM_1024_SECRET_KEY_BYTES) {
    throw new Error('Longitud de llave privada ML-KEM-1024 inválida');
  }
  if (entrySalt.length !== CNSA2_CONSTANTS.SALT_BYTES) {
    throw new Error('Longitud de salt de entrada inválida');
  }
  if (!hkdfInfo) {
    throw new Error('HKDF info obligatorio');
  }
  const sharedSecret = ml_kem1024.decapsulate(kemCiphertext, mlKemDk);
  try {
    return hkdf(
      sha384,
      sharedSecret,
      entrySalt,
      utf8ToBytes(hkdfInfo),
      CNSA2_CONSTANTS.AES_KEY_BYTES,
    );
  } finally {
    sharedSecret.fill(0);
  }
}

/**
 * Firma el resumen SHA-512 de la bóveda con ML-DSA-87 (FIPS 204).
 */
export function signVaultDigest(mlDsaSk: Uint8Array, canonicalPayload: Uint8Array): Uint8Array {
  if (mlDsaSk.length !== CNSA2_CONSTANTS.ML_DSA_87_SECRET_KEY_BYTES) {
    throw new Error('Longitud de llave privada ML-DSA-87 inválida');
  }
  const digest = sha512(canonicalPayload);
  return ml_dsa87.sign(digest, mlDsaSk);
}

/**
 * Verifica la firma ML-DSA-87 sobre el resumen SHA-512 de la bóveda.
 */
export function verifyVaultDigest(
  mlDsaPk: Uint8Array,
  canonicalPayload: Uint8Array,
  signature: Uint8Array,
): boolean {
  if (
    mlDsaPk.length !== CNSA2_CONSTANTS.ML_DSA_87_PUBLIC_KEY_BYTES ||
    signature.length !== CNSA2_CONSTANTS.ML_DSA_87_SIGNATURE_BYTES
  ) {
    return false;
  }
  const digest = sha512(canonicalPayload);
  return ml_dsa87.verify(signature, digest, mlDsaPk);
}
