import { argon2idAsync } from '@noble/hashes/argon2.js';
import { hkdf } from '@noble/hashes/hkdf.js';
import { sha512 } from '@noble/hashes/sha2.js';
import { CNSA2_CONSTANTS } from './constants.js';
import { concatBytes, randomBytes, toArrayBuffer, utf8ToBytes, zeroize } from './encoding.js';

export interface KdfParams {
  m?: number;
  t?: number;
  p?: number;
  pbkdf2Iterations?: number;
}

/**
 * Genera un Salt criptográfico único de 256 bits mediante CSPRNG del navegador.
 */
export function generateMasterSalt(): Uint8Array {
  return randomBytes(CNSA2_CONSTANTS.SALT_BYTES);
}

/**
 * Deriva una llave de envoltura AES-256-GCM desde la Clave Maestra del usuario
 * y su Salt de 256 bits usando cascada híbrida:
 *   Argon2id (resistente a GPU/ASIC) + PBKDF2-HMAC-SHA-512 (WebCrypto FIPS) -> HKDF-SHA-512.
 *
 * La Clave Maestra jamás se almacena en disco; solo se mantiene el Salt.
 */
export async function deriveMasterWrappingKey(
  masterPassword: string,
  masterSalt: Uint8Array,
  params: KdfParams = {},
): Promise<Uint8Array> {
  if (!masterPassword || masterPassword.length < 1) {
    throw new Error('La clave maestra no puede estar vacía');
  }
  if (masterSalt.length !== CNSA2_CONSTANTS.SALT_BYTES) {
    throw new Error('Salt maestro inválido: debe ser exactamente de 256 bits');
  }

  const m = params.m ?? CNSA2_CONSTANTS.ARGON2_MEMORY_KIB;
  const t = params.t ?? CNSA2_CONSTANTS.ARGON2_ITERATIONS;
  const p = params.p ?? CNSA2_CONSTANTS.ARGON2_PARALLELISM;
  const pbkdf2Iterations = params.pbkdf2Iterations ?? CNSA2_CONSTANTS.PBKDF2_ITERATIONS;

  const passwordBytes = utf8ToBytes(masterPassword);
  // Separación criptográfica de salts por sub-KDF mediante HKDF-SHA-512
  const saltArgon = hkdf(
    sha512,
    masterSalt,
    undefined,
    utf8ToBytes(CNSA2_CONSTANTS.HKDF_INFO_SUB_SALT_ARGON),
    32,
  );
  const saltPbkdf2 = hkdf(
    sha512,
    masterSalt,
    undefined,
    utf8ToBytes(CNSA2_CONSTANTS.HKDF_INFO_SUB_SALT_PBKDF2),
    32,
  );

  let argonOut: Uint8Array | undefined;
  let pbkdf2Out: Uint8Array | undefined;
  let combinedIkm: Uint8Array | undefined;

  try {
    argonOut = await argon2idAsync(passwordBytes, saltArgon, {
      t,
      m,
      p,
      dkLen: 64,
    });

    const baseKey = await crypto.subtle.importKey(
      'raw',
      toArrayBuffer(passwordBytes),
      'PBKDF2',
      false,
      ['deriveBits'],
    );
    const pbkdf2Bits = await crypto.subtle.deriveBits(
      {
        name: 'PBKDF2',
        salt: toArrayBuffer(saltPbkdf2),
        iterations: pbkdf2Iterations,
        hash: 'SHA-512',
      },
      baseKey,
      512,
    );
    pbkdf2Out = new Uint8Array(pbkdf2Bits);

    combinedIkm = concatBytes(argonOut, pbkdf2Out);
    return hkdf(
      sha512,
      combinedIkm,
      masterSalt,
      utf8ToBytes(CNSA2_CONSTANTS.HKDF_INFO_MASTER_WRAP),
      CNSA2_CONSTANTS.AES_KEY_BYTES,
    );
  } finally {
    zeroize(passwordBytes, saltArgon, saltPbkdf2, argonOut, pbkdf2Out, combinedIkm);
  }
}
