import { hkdf } from '@noble/hashes/hkdf.js';
import { sha512 } from '@noble/hashes/sha2.js';
import type {
  CredentialPlaintext,
  EncryptedBlob,
  EncryptedNoteEntry,
  EncryptedVaultEntry,
  StoredVault,
  UnlockedSessionKeys,
  VaultHeader,
} from '../shared/types.js';
import { decryptJsonWithAes256Gcm, encryptJsonWithAes256Gcm } from './aead.js';
import { CNSA2_CONSTANTS } from './constants.js';
import {
  base64ToBytes,
  bytesToBase64,
  bytesToHex,
  canonicalJsonStringify,
  canonicalizeOrigin,
  randomBytes,
  utf8ToBytes,
  zeroize,
} from './encoding.js';
import { deriveMasterWrappingKey, generateMasterSalt, type KdfParams } from './kdf.js';
import {
  computePublicKeyFingerprint,
  generateCnsa2KeyPairs,
  kemDecapsulateEntryKey,
  kemEncapsulateEntryKey,
  signVaultDigest,
  verifyVaultDigest,
} from './pqc.js';

interface WrappedPrivateKeyBundle {
  mlKemDk: string; // Base64
  mlDsaSk: string; // Base64
}

interface CredentialSecretPayload {
  username: string;
  password: string;
  notes?: string;
}

export interface BackupFileEnvelope {
  format: 'AEGIS-PQC-CNSA2-BACKUP';
  version: 1 | 2;
  exportedAt: number;
  saltBase64: string;
  kdf: VaultHeader['kdf'];
  encryptedVault: EncryptedBlob;
  /** Firma ML-DSA-87 del propietario sobre el respaldo */
  mlDsaPk: string;
  signatureMlDsa87: string;
}

const KDF_ALGORITHM_ID = 'Argon2id+PBKDF2-SHA512+HKDF-SHA512';
const MAX_SAFE_TIMESTAMP_MS = 8.64e15;

function buildMasterWrapAad(saltBase64: string, fingerprintSha384: string): string {
  return `AEGIS-PQC|WRAP|v${CNSA2_CONSTANTS.SCHEMA_VERSION}|${saltBase64}|${fingerprintSha384}`;
}

function buildEntryAad(origin: string, entryId: string): string {
  return `AEGIS-PQC|ENTRY|v${CNSA2_CONSTANTS.SCHEMA_VERSION}|${origin}|${entryId}`;
}

function buildBackupAadV1(saltBase64: string, exportedAt: number): string {
  return `AEGIS-PQC|BACKUP|v1|${saltBase64}|${exportedAt}`;
}

function buildBackupAadV2(
  saltBase64: string,
  exportedAt: number,
  kdf: VaultHeader['kdf'],
  mlDsaPk: string,
): string {
  return `AEGIS-PQC|BACKUP|v2|${canonicalJsonStringify({
    saltBase64,
    exportedAt,
    kdf,
    mlDsaPk,
  })}`;
}

function serializeVaultForSignature(
  header: VaultHeader,
  entries: EncryptedVaultEntry[],
  notes?: EncryptedNoteEntry[],
): Uint8Array {
  // Serialización JSON canónica (llaves ordenadas) invariante frente a chrome.storage.local
  const payload =
    notes !== undefined
      ? {
          header,
          entries,
          notes,
        }
      : {
          header,
          entries,
        };
  return utf8ToBytes(canonicalJsonStringify(payload));
}

function serializeVaultForLegacySignature(header: VaultHeader, entries: EncryptedVaultEntry[]): Uint8Array {
  const legacyHeader: VaultHeader = {
    version: header.version,
    suite: header.suite,
    kdf: {
      algorithm: header.kdf.algorithm,
      saltBase64: header.kdf.saltBase64,
      argon2: {
        m: header.kdf.argon2.m,
        t: header.kdf.argon2.t,
        p: header.kdf.argon2.p,
      },
      pbkdf2Iterations: header.kdf.pbkdf2Iterations,
    },
    pqcPublicKeys: {
      mlKem1024Ek: header.pqcPublicKeys.mlKem1024Ek,
      mlDsa87Pk: header.pqcPublicKeys.mlDsa87Pk,
      fingerprintSha384: header.pqcPublicKeys.fingerprintSha384,
    },
    wrappedPrivateKeys: {
      iv: header.wrappedPrivateKeys.iv,
      ciphertext: header.wrappedPrivateKeys.ciphertext,
    },
    monotonicCounter: header.monotonicCounter,
    createdAt: header.createdAt,
    updatedAt: header.updatedAt,
  };

  const legacyEntries: EncryptedVaultEntry[] = entries.map((entry) => ({
    id: entry.id,
    portalName: entry.portalName,
    origin: entry.origin,
    loginUrl: entry.loginUrl,
    username: entry.username,
    autoFillPreferred: entry.autoFillPreferred,
    createdAt: entry.createdAt,
    updatedAt: entry.updatedAt,
    kemCiphertext: entry.kemCiphertext,
    entrySalt: entry.entrySalt,
    encryptedPayload: {
      iv: entry.encryptedPayload.iv,
      ciphertext: entry.encryptedPayload.ciphertext,
    },
  }));

  return utf8ToBytes(JSON.stringify({ header: legacyHeader, entries: legacyEntries }));
}

function validateKdfParams(kdf: VaultHeader['kdf'] | undefined): void {
  if (!kdf || typeof kdf !== 'object' || !kdf.argon2 || typeof kdf.argon2 !== 'object') {
    throw new Error('Parámetros KDF inválidos en la bóveda');
  }
  if (
    kdf.algorithm !== KDF_ALGORITHM_ID ||
    typeof kdf.saltBase64 !== 'string' ||
    !kdf.saltBase64
  ) {
    throw new Error('Parámetros KDF inválidos en la bóveda');
  }
  const { m, t, p } = kdf.argon2;
  const { pbkdf2Iterations } = kdf;
  if (
    !Number.isInteger(m) ||
    m < 256 ||
    m > 262_144 ||
    !Number.isInteger(t) ||
    t < 1 ||
    t > 16 ||
    !Number.isInteger(p) ||
    p < 1 ||
    p > 8 ||
    !Number.isInteger(pbkdf2Iterations) ||
    pbkdf2Iterations < 1_000 ||
    pbkdf2Iterations > 2_000_000
  ) {
    throw new Error('Parámetros KDF fuera de rango seguro');
  }
}

function isValidVaultHeaderStructure(header: VaultHeader | undefined): header is VaultHeader {
  return Boolean(
    header &&
      typeof header === 'object' &&
      !Array.isArray(header) &&
      header.version === CNSA2_CONSTANTS.SCHEMA_VERSION &&
      header.suite === CNSA2_CONSTANTS.SUITE_ID &&
      typeof header.monotonicCounter === 'number' &&
      Number.isSafeInteger(header.monotonicCounter) &&
      header.monotonicCounter >= 1 &&
      header.pqcPublicKeys &&
      typeof header.pqcPublicKeys.mlKem1024Ek === 'string' &&
      typeof header.pqcPublicKeys.mlDsa87Pk === 'string' &&
      typeof header.pqcPublicKeys.fingerprintSha384 === 'string' &&
      header.wrappedPrivateKeys &&
      typeof header.wrappedPrivateKeys.iv === 'string' &&
      typeof header.wrappedPrivateKeys.ciphertext === 'string',
  );
}

function signStoredVault(
  header: VaultHeader,
  entries: EncryptedVaultEntry[],
  mlDsaSk: Uint8Array,
  notes?: EncryptedNoteEntry[],
): StoredVault {
  const canonicalBytes = serializeVaultForSignature(header, entries, notes);
  const sig = signVaultDigest(mlDsaSk, canonicalBytes);
  return {
    header,
    entries,
    ...(notes !== undefined ? { notes } : {}),
    signatureMlDsa87: bytesToBase64(sig),
  };
}

/**
 * Comprueba si la firma ML-DSA-87 de la bóveda ya utiliza serialización JSON canónica.
 */
export function isVaultCanonicalSignatureValid(vault: StoredVault): boolean {
  try {
    if (
      !vault ||
      typeof vault !== 'object' ||
      !isValidVaultHeaderStructure(vault.header) ||
      !Array.isArray(vault.entries) ||
      (vault.notes !== undefined && !Array.isArray(vault.notes)) ||
      typeof vault.signatureMlDsa87 !== 'string'
    ) {
      return false;
    }
    const mlDsaPk = base64ToBytes(vault.header.pqcPublicKeys.mlDsa87Pk);
    const mlKemEk = base64ToBytes(vault.header.pqcPublicKeys.mlKem1024Ek);
    if (
      mlDsaPk.length !== CNSA2_CONSTANTS.ML_DSA_87_PUBLIC_KEY_BYTES ||
      mlKemEk.length !== CNSA2_CONSTANTS.ML_KEM_1024_PUBLIC_KEY_BYTES
    ) {
      return false;
    }
    const expectedFp = computePublicKeyFingerprint(mlKemEk, mlDsaPk);
    if (expectedFp !== vault.header.pqcPublicKeys.fingerprintSha384) {
      return false;
    }
    const sig = base64ToBytes(vault.signatureMlDsa87);
    if (sig.length !== CNSA2_CONSTANTS.ML_DSA_87_SIGNATURE_BYTES) {
      return false;
    }
    const canonicalBytes = serializeVaultForSignature(vault.header, vault.entries, vault.notes);
    return verifyVaultDigest(mlDsaPk, canonicalBytes, sig);
  } catch {
    return false;
  }
}

/**
 * Re-firma una bóveda previamente autenticada con serialización JSON canónica sin alterar su contenido.
 */
export function resignVaultCanonical(
  vault: StoredVault,
  sessionKeys: UnlockedSessionKeys,
): StoredVault {
  if (
    sessionKeys.mlDsaPk !== vault.header.pqcPublicKeys.mlDsa87Pk ||
    sessionKeys.fingerprintSha384 !== vault.header.pqcPublicKeys.fingerprintSha384
  ) {
    throw new Error('Las llaves de sesión no coinciden con la bóveda');
  }
  const mlDsaSk = base64ToBytes(sessionKeys.mlDsaSk);
  try {
    return signStoredVault(vault.header, vault.entries, mlDsaSk, vault.notes);
  } finally {
    zeroize(mlDsaSk);
  }
}

/**
 * Verifica integridad criptográfica de toda la bóveda usando su firma ML-DSA-87.
 */
export function verifyVaultIntegrity(vault: StoredVault): boolean {
  try {
    if (
      !vault ||
      typeof vault !== 'object' ||
      !isValidVaultHeaderStructure(vault.header) ||
      !Array.isArray(vault.entries) ||
      (vault.notes !== undefined && !Array.isArray(vault.notes)) ||
      typeof vault.signatureMlDsa87 !== 'string'
    ) {
      return false;
    }
    const mlDsaPk = base64ToBytes(vault.header.pqcPublicKeys.mlDsa87Pk);
    const mlKemEk = base64ToBytes(vault.header.pqcPublicKeys.mlKem1024Ek);
    if (
      mlDsaPk.length !== CNSA2_CONSTANTS.ML_DSA_87_PUBLIC_KEY_BYTES ||
      mlKemEk.length !== CNSA2_CONSTANTS.ML_KEM_1024_PUBLIC_KEY_BYTES
    ) {
      return false;
    }
    const expectedFp = computePublicKeyFingerprint(mlKemEk, mlDsaPk);
    if (expectedFp !== vault.header.pqcPublicKeys.fingerprintSha384) {
      return false;
    }
    const sig = base64ToBytes(vault.signatureMlDsa87);
    if (sig.length !== CNSA2_CONSTANTS.ML_DSA_87_SIGNATURE_BYTES) {
      return false;
    }
    if (
      verifyVaultDigest(
        mlDsaPk,
        serializeVaultForSignature(vault.header, vault.entries, vault.notes),
        sig,
      )
    ) {
      return true;
    }
    if (!vault.notes || vault.notes.length === 0) {
      if (
        verifyVaultDigest(
          mlDsaPk,
          utf8ToBytes(JSON.stringify({ header: vault.header, entries: vault.entries })),
          sig,
        )
      ) {
        return true;
      }
      return verifyVaultDigest(mlDsaPk, serializeVaultForLegacySignature(vault.header, vault.entries), sig);
    }
    return false;
  } catch {
    return false;
  }
}

/**
 * Inicializa una bóveda nueva con Salt CSPRNG de 256 bits, llaves ML-KEM-1024 y ML-DSA-87,
 * y envuelve las llaves privadas con la Clave Maestra (sin guardarla jamás en disco).
 */
export async function createNewVault(
  masterPassword: string,
  kdfParams: KdfParams = {},
): Promise<{ vault: StoredVault; sessionKeys: UnlockedSessionKeys }> {
  const salt = generateMasterSalt();
  const saltBase64 = bytesToBase64(salt);
  const pqc = generateCnsa2KeyPairs();
  const mlKemEkBase64 = bytesToBase64(pqc.mlKemEk);
  const mlDsaPkBase64 = bytesToBase64(pqc.mlDsaPk);
  const mlKemDkBase64 = bytesToBase64(pqc.mlKemDk);
  const mlDsaSkBase64 = bytesToBase64(pqc.mlDsaSk);

  let wrappingKey: Uint8Array | undefined;
  try {
    wrappingKey = await deriveMasterWrappingKey(masterPassword, salt, kdfParams);
    const aad = buildMasterWrapAad(saltBase64, pqc.fingerprintSha384);
    const wrappedPrivateKeys = await encryptJsonWithAes256Gcm<WrappedPrivateKeyBundle>(
      wrappingKey,
      { mlKemDk: mlKemDkBase64, mlDsaSk: mlDsaSkBase64 },
      aad,
    );

    const now = Date.now();
    const header: VaultHeader = {
      version: 1,
      suite: 'NSA-CNSA-2.0',
      kdf: {
        algorithm: 'Argon2id+PBKDF2-SHA512+HKDF-SHA512',
        saltBase64,
        argon2: {
          m: kdfParams.m ?? CNSA2_CONSTANTS.ARGON2_MEMORY_KIB,
          t: kdfParams.t ?? CNSA2_CONSTANTS.ARGON2_ITERATIONS,
          p: kdfParams.p ?? CNSA2_CONSTANTS.ARGON2_PARALLELISM,
        },
        pbkdf2Iterations: kdfParams.pbkdf2Iterations ?? CNSA2_CONSTANTS.PBKDF2_ITERATIONS,
      },
      pqcPublicKeys: {
        mlKem1024Ek: mlKemEkBase64,
        mlDsa87Pk: mlDsaPkBase64,
        fingerprintSha384: pqc.fingerprintSha384,
      },
      wrappedPrivateKeys,
      monotonicCounter: 1,
      createdAt: now,
      updatedAt: now,
    };

    const vault = signStoredVault(header, [], pqc.mlDsaSk);
    const sessionKeys: UnlockedSessionKeys = {
      mlKemEk: mlKemEkBase64,
      mlKemDk: mlKemDkBase64,
      mlDsaPk: mlDsaPkBase64,
      mlDsaSk: mlDsaSkBase64,
      fingerprintSha384: pqc.fingerprintSha384,
      saltPreviewHex: bytesToHex(salt.subarray(0, 8)),
      unlockedAt: now,
    };

    return { vault, sessionKeys };
  } finally {
    zeroize(wrappingKey, pqc.mlKemDk, pqc.mlDsaSk);
  }
}

/**
 * Desbloquea una bóveda existente verificando primero su firma ML-DSA-87 y luego
 * derivando la clave de envoltura desde Clave Maestra + Salt.
 */
export async function unlockVault(
  vault: StoredVault,
  masterPassword: string,
): Promise<UnlockedSessionKeys> {
  if (!verifyVaultIntegrity(vault)) {
    throw new Error('Integridad comprometida: la firma poscuántica ML-DSA-87 de la bóveda es inválida');
  }
  validateKdfParams(vault.header.kdf);

  const salt = base64ToBytes(vault.header.kdf.saltBase64);
  let wrappingKey: Uint8Array | undefined;
  let kemDkBytes: Uint8Array | undefined;
  let dsaSkBytes: Uint8Array | undefined;
  try {
    wrappingKey = await deriveMasterWrappingKey(masterPassword, salt, {
      m: vault.header.kdf.argon2.m,
      t: vault.header.kdf.argon2.t,
      p: vault.header.kdf.argon2.p,
      pbkdf2Iterations: vault.header.kdf.pbkdf2Iterations,
    });

    const aad = buildMasterWrapAad(
      vault.header.kdf.saltBase64,
      vault.header.pqcPublicKeys.fingerprintSha384,
    );
    let bundle: WrappedPrivateKeyBundle;
    try {
      bundle = await decryptJsonWithAes256Gcm<WrappedPrivateKeyBundle>(
        wrappingKey,
        vault.header.wrappedPrivateKeys,
        aad,
      );
    } catch {
      throw new Error('Clave maestra incorrecta');
    }

    if (
      !bundle ||
      typeof bundle !== 'object' ||
      typeof bundle.mlKemDk !== 'string' ||
      typeof bundle.mlDsaSk !== 'string'
    ) {
      throw new Error('Integridad comprometida: el paquete de llaves privadas es inválido');
    }
    kemDkBytes = base64ToBytes(bundle.mlKemDk);
    dsaSkBytes = base64ToBytes(bundle.mlDsaSk);
    if (
      kemDkBytes.length !== CNSA2_CONSTANTS.ML_KEM_1024_SECRET_KEY_BYTES ||
      dsaSkBytes.length !== CNSA2_CONSTANTS.ML_DSA_87_SECRET_KEY_BYTES
    ) {
      throw new Error('Integridad comprometida: longitud de llaves privadas PQC inválida');
    }

    return {
      mlKemEk: vault.header.pqcPublicKeys.mlKem1024Ek,
      mlKemDk: bundle.mlKemDk,
      mlDsaPk: vault.header.pqcPublicKeys.mlDsa87Pk,
      mlDsaSk: bundle.mlDsaSk,
      fingerprintSha384: vault.header.pqcPublicKeys.fingerprintSha384,
      saltPreviewHex: bytesToHex(salt.subarray(0, 8)),
      unlockedAt: Date.now(),
    };
  } finally {
    zeroize(wrappingKey, kemDkBytes, dsaSkBytes);
  }
}

/**
 * Cifra una credencial individual con sobre poscuántico ML-KEM-1024 + AES-256-GCM.
 */
export async function sealCredentialEntry(
  sessionKeys: UnlockedSessionKeys,
  input: Omit<CredentialPlaintext, 'createdAt' | 'updatedAt'> & {
    createdAt?: number;
    updatedAt?: number;
  },
): Promise<EncryptedVaultEntry> {
  if (!input.id || input.id.includes('|')) {
    throw new Error('Identificador de credencial inválido');
  }
  const canonicalOrigin = canonicalizeOrigin(input.origin || input.loginUrl);
  const mlKemEk = base64ToBytes(sessionKeys.mlKemEk);
  const entrySalt = randomBytes(CNSA2_CONSTANTS.SALT_BYTES);
  let entryKey: Uint8Array | undefined;

  try {
    const kem = kemEncapsulateEntryKey(mlKemEk, entrySalt);
    entryKey = kem.entryKey;
    const aad = buildEntryAad(canonicalOrigin, input.id);
    const encryptedPayload = await encryptJsonWithAes256Gcm<CredentialSecretPayload>(
      entryKey,
      {
        username: input.username,
        password: input.password,
        notes: input.notes,
      },
      aad,
    );

    const now = Date.now();
    return {
      id: input.id,
      portalName: input.portalName.trim() || new URL(canonicalOrigin).hostname,
      origin: canonicalOrigin,
      loginUrl: input.loginUrl || canonicalOrigin,
      username: input.username,
      autoFillPreferred: input.autoFillPreferred,
      createdAt: input.createdAt ?? now,
      updatedAt: input.updatedAt ?? now,
      kemCiphertext: bytesToBase64(kem.kemCiphertext),
      entrySalt: bytesToBase64(entrySalt),
      encryptedPayload,
    };
  } finally {
    zeroize(entryKey, entrySalt);
  }
}

/**
 * Desencapsula y descifra una credencial individual verificando su AAD ligado al dominio.
 */
export async function unsealCredentialEntry(
  sessionKeys: UnlockedSessionKeys,
  entry: EncryptedVaultEntry,
): Promise<CredentialPlaintext> {
  let mlKemDk: Uint8Array | undefined;
  let entryKey: Uint8Array | undefined;
  try {
    mlKemDk = base64ToBytes(sessionKeys.mlKemDk);
    const kemCiphertext = base64ToBytes(entry.kemCiphertext);
    const entrySalt = base64ToBytes(entry.entrySalt);
    entryKey = kemDecapsulateEntryKey(kemCiphertext, mlKemDk, entrySalt);
    const aad = buildEntryAad(entry.origin, entry.id);
    const secret = await decryptJsonWithAes256Gcm<CredentialSecretPayload>(
      entryKey,
      entry.encryptedPayload,
      aad,
    );
    if (secret.username !== entry.username) {
      throw new Error('Integridad de credencial comprometida: el usuario no coincide');
    }

    return {
      id: entry.id,
      portalName: entry.portalName,
      origin: entry.origin,
      loginUrl: entry.loginUrl,
      username: secret.username,
      password: secret.password,
      notes: secret.notes,
      autoFillPreferred: entry.autoFillPreferred,
      createdAt: entry.createdAt,
      updatedAt: entry.updatedAt,
    };
  } finally {
    zeroize(mlKemDk, entryKey);
  }
}

/**
 * Actualiza el listado de entradas de la bóveda incrementando el contador monotónico
 * y firmando el nuevo estado con ML-DSA-87.
 */
export function commitVaultEntries(
  vault: StoredVault,
  sessionKeys: UnlockedSessionKeys,
  nextEntries: EncryptedVaultEntry[],
): StoredVault {
  if (
    sessionKeys.mlDsaPk !== vault.header.pqcPublicKeys.mlDsa87Pk ||
    sessionKeys.fingerprintSha384 !== vault.header.pqcPublicKeys.fingerprintSha384
  ) {
    throw new Error('Las llaves de sesión no coinciden con la bóveda');
  }
  const mlDsaSk = base64ToBytes(sessionKeys.mlDsaSk);
  try {
    const nextHeader: VaultHeader = {
      ...vault.header,
      monotonicCounter: vault.header.monotonicCounter + 1,
      updatedAt: Date.now(),
    };
    return signStoredVault(nextHeader, nextEntries, mlDsaSk, vault.notes);
  } finally {
    zeroize(mlDsaSk);
  }
}

/**
 * Actualiza el listado de notas cifradas de la bóveda incrementando el contador monotónico
 * y firmando el nuevo estado completo con ML-DSA-87.
 */
export function commitVaultNotes(
  vault: StoredVault,
  sessionKeys: UnlockedSessionKeys,
  nextNotes: EncryptedNoteEntry[],
): StoredVault {
  if (
    sessionKeys.mlDsaPk !== vault.header.pqcPublicKeys.mlDsa87Pk ||
    sessionKeys.fingerprintSha384 !== vault.header.pqcPublicKeys.fingerprintSha384
  ) {
    throw new Error('Las llaves de sesión no coinciden con la bóveda');
  }
  const mlDsaSk = base64ToBytes(sessionKeys.mlDsaSk);
  try {
    const nextHeader: VaultHeader = {
      ...vault.header,
      monotonicCounter: vault.header.monotonicCounter + 1,
      updatedAt: Date.now(),
    };
    return signStoredVault(nextHeader, vault.entries, mlDsaSk, nextNotes);
  } finally {
    zeroize(mlDsaSk);
  }
}

/**
 * Rota la Clave Maestra y genera un nuevo Salt CSPRNG de 256 bits, re-envolviendo
 * las llaves privadas PQC y re-firmando la bóveda.
 */
export async function rotateMasterPassword(
  vault: StoredVault,
  sessionKeys: UnlockedSessionKeys,
  newMasterPassword: string,
  kdfParams: KdfParams = {},
): Promise<{ vault: StoredVault; sessionKeys: UnlockedSessionKeys }> {
  if (!verifyVaultIntegrity(vault)) {
    throw new Error('No se puede rotar la clave sobre una bóveda con firma inválida');
  }
  if (
    sessionKeys.mlDsaPk !== vault.header.pqcPublicKeys.mlDsa87Pk ||
    sessionKeys.fingerprintSha384 !== vault.header.pqcPublicKeys.fingerprintSha384
  ) {
    throw new Error('Las llaves de sesión no coinciden con la bóveda');
  }

  const newSalt = generateMasterSalt();
  const newSaltBase64 = bytesToBase64(newSalt);
  const nextKdf: VaultHeader['kdf'] = {
    algorithm: KDF_ALGORITHM_ID,
    saltBase64: newSaltBase64,
    argon2: {
      m: kdfParams.m ?? vault.header.kdf.argon2.m,
      t: kdfParams.t ?? vault.header.kdf.argon2.t,
      p: kdfParams.p ?? vault.header.kdf.argon2.p,
    },
    pbkdf2Iterations: kdfParams.pbkdf2Iterations ?? vault.header.kdf.pbkdf2Iterations,
  };
  validateKdfParams(nextKdf);

  const mlDsaSk = base64ToBytes(sessionKeys.mlDsaSk);
  let newWrappingKey: Uint8Array | undefined;

  try {
    newWrappingKey = await deriveMasterWrappingKey(newMasterPassword, newSalt, {
      m: nextKdf.argon2.m,
      t: nextKdf.argon2.t,
      p: nextKdf.argon2.p,
      pbkdf2Iterations: nextKdf.pbkdf2Iterations,
    });
    const aad = buildMasterWrapAad(newSaltBase64, sessionKeys.fingerprintSha384);
    const wrappedPrivateKeys = await encryptJsonWithAes256Gcm<WrappedPrivateKeyBundle>(
      newWrappingKey,
      { mlKemDk: sessionKeys.mlKemDk, mlDsaSk: sessionKeys.mlDsaSk },
      aad,
    );

    const nextHeader: VaultHeader = {
      ...vault.header,
      kdf: nextKdf,
      wrappedPrivateKeys,
      monotonicCounter: vault.header.monotonicCounter + 1,
      updatedAt: Date.now(),
    };

    const nextVault = signStoredVault(nextHeader, vault.entries, mlDsaSk, vault.notes);
    const nextSession: UnlockedSessionKeys = {
      ...sessionKeys,
      saltPreviewHex: bytesToHex(newSalt.subarray(0, 8)),
      unlockedAt: Date.now(),
    };

    return { vault: nextVault, sessionKeys: nextSession };
  } finally {
    zeroize(newWrappingKey, mlDsaSk);
  }
}

/**
 * Exporta la bóveda cifrada y firmada con ML-DSA-87 para respaldo offline.
 * Verifica integridad de la bóveda y autentica la Clave Maestra en un único pase KDF.
 */
export async function exportEncryptedBackup(
  vault: StoredVault,
  sessionKeys: UnlockedSessionKeys,
  masterPassword: string,
): Promise<BackupFileEnvelope> {
  if (!verifyVaultIntegrity(vault)) {
    throw new Error('Integridad comprometida: la firma poscuántica ML-DSA-87 de la bóveda es inválida');
  }
  validateKdfParams(vault.header.kdf);

  const salt = base64ToBytes(vault.header.kdf.saltBase64);
  const mlDsaSk = base64ToBytes(sessionKeys.mlDsaSk);
  let masterKey: Uint8Array | undefined;
  let backupKey: Uint8Array | undefined;

  try {
    masterKey = await deriveMasterWrappingKey(masterPassword, salt, {
      m: vault.header.kdf.argon2.m,
      t: vault.header.kdf.argon2.t,
      p: vault.header.kdf.argon2.p,
      pbkdf2Iterations: vault.header.kdf.pbkdf2Iterations,
    });

    const wrapAad = buildMasterWrapAad(
      vault.header.kdf.saltBase64,
      vault.header.pqcPublicKeys.fingerprintSha384,
    );
    try {
      await decryptJsonWithAes256Gcm<WrappedPrivateKeyBundle>(
        masterKey,
        vault.header.wrappedPrivateKeys,
        wrapAad,
      );
    } catch {
      throw new Error('Clave maestra incorrecta para autorizar exportación');
    }

    backupKey = hkdf(
      sha512,
      masterKey,
      salt,
      utf8ToBytes(CNSA2_CONSTANTS.HKDF_INFO_BACKUP_WRAP),
      CNSA2_CONSTANTS.AES_KEY_BYTES,
    );
    const exportedAt = Date.now();
    const aad = buildBackupAadV2(
      vault.header.kdf.saltBase64,
      exportedAt,
      vault.header.kdf,
      sessionKeys.mlDsaPk,
    );
    const encryptedVault = await encryptJsonWithAes256Gcm(backupKey, vault, aad);

    const sigInput = utf8ToBytes(
      canonicalJsonStringify({
        format: 'AEGIS-PQC-CNSA2-BACKUP',
        version: 2,
        exportedAt,
        saltBase64: vault.header.kdf.saltBase64,
        kdf: vault.header.kdf,
        mlDsaPk: sessionKeys.mlDsaPk,
        encryptedVault,
      }),
    );
    const sig = signVaultDigest(mlDsaSk, sigInput);

    return {
      format: 'AEGIS-PQC-CNSA2-BACKUP',
      version: 2,
      exportedAt,
      saltBase64: vault.header.kdf.saltBase64,
      kdf: vault.header.kdf,
      encryptedVault,
      mlDsaPk: sessionKeys.mlDsaPk,
      signatureMlDsa87: bytesToBase64(sig),
    };
  } finally {
    zeroize(masterKey, backupKey, mlDsaSk);
  }
}

/**
 * Verifica la firma ML-DSA-87 de un archivo .pqc-vault y descifra la bóveda.
 */
export async function importEncryptedBackup(
  backup: BackupFileEnvelope,
  masterPassword: string,
): Promise<StoredVault> {
  if (
    !backup ||
    typeof backup !== 'object' ||
    Array.isArray(backup) ||
    backup.format !== 'AEGIS-PQC-CNSA2-BACKUP' ||
    (backup.version !== 1 && backup.version !== 2) ||
    typeof backup.exportedAt !== 'number' ||
    !Number.isFinite(backup.exportedAt) ||
    backup.exportedAt < 0 ||
    Math.abs(backup.exportedAt) > MAX_SAFE_TIMESTAMP_MS ||
    typeof backup.saltBase64 !== 'string' ||
    !backup.saltBase64 ||
    typeof backup.mlDsaPk !== 'string' ||
    !backup.mlDsaPk ||
    typeof backup.signatureMlDsa87 !== 'string' ||
    !backup.signatureMlDsa87 ||
    !backup.encryptedVault ||
    typeof backup.encryptedVault.iv !== 'string' ||
    typeof backup.encryptedVault.ciphertext !== 'string'
  ) {
    throw new Error('Formato de respaldo poscuántico no reconocido');
  }
  validateKdfParams(backup.kdf);
  if (backup.kdf.saltBase64 !== backup.saltBase64) {
    throw new Error('Parámetros KDF inválidos en la bóveda');
  }

  let mlDsaPk: Uint8Array;
  let sig: Uint8Array;
  let salt: Uint8Array;
  try {
    mlDsaPk = base64ToBytes(backup.mlDsaPk);
    sig = base64ToBytes(backup.signatureMlDsa87);
    salt = base64ToBytes(backup.saltBase64);
  } catch {
    throw new Error('Archivo de respaldo .pqc-vault dañado o con codificación inválida');
  }

  if (
    mlDsaPk.length !== CNSA2_CONSTANTS.ML_DSA_87_PUBLIC_KEY_BYTES ||
    sig.length !== CNSA2_CONSTANTS.ML_DSA_87_SIGNATURE_BYTES ||
    salt.length !== CNSA2_CONSTANTS.SALT_BYTES
  ) {
    throw new Error('Archivo de respaldo .pqc-vault dañado o con codificación inválida');
  }

  let sigValid = false;
  try {
    if (backup.version === 2) {
      const v2SigInput = utf8ToBytes(
        canonicalJsonStringify({
          format: backup.format,
          version: 2,
          exportedAt: backup.exportedAt,
          saltBase64: backup.saltBase64,
          kdf: backup.kdf,
          mlDsaPk: backup.mlDsaPk,
          encryptedVault: backup.encryptedVault,
        }),
      );
      sigValid = verifyVaultDigest(mlDsaPk, v2SigInput, sig);
    } else {
      const signedObject = {
        format: backup.format,
        version: backup.version,
        exportedAt: backup.exportedAt,
        saltBase64: backup.saltBase64,
        encryptedVault: backup.encryptedVault,
      };
      const canonicalSigInput = utf8ToBytes(canonicalJsonStringify(signedObject));
      const legacySigInput = utf8ToBytes(
        JSON.stringify({
          ...signedObject,
          encryptedVault: {
            iv: backup.encryptedVault.iv,
            ciphertext: backup.encryptedVault.ciphertext,
          },
        }),
      );
      sigValid =
        verifyVaultDigest(mlDsaPk, canonicalSigInput, sig) ||
        verifyVaultDigest(mlDsaPk, legacySigInput, sig);
    }
  } catch {
    sigValid = false;
  }

  if (!sigValid) {
    throw new Error('Firma poscuántica ML-DSA-87 del archivo de respaldo inválida');
  }

  let masterKey: Uint8Array | undefined;
  let backupKey: Uint8Array | undefined;

  try {
    masterKey = await deriveMasterWrappingKey(masterPassword, salt, {
      m: backup.kdf.argon2.m,
      t: backup.kdf.argon2.t,
      p: backup.kdf.argon2.p,
      pbkdf2Iterations: backup.kdf.pbkdf2Iterations,
    });
    backupKey = hkdf(
      sha512,
      masterKey,
      salt,
      utf8ToBytes(CNSA2_CONSTANTS.HKDF_INFO_BACKUP_WRAP),
      CNSA2_CONSTANTS.AES_KEY_BYTES,
    );
    const aad =
      backup.version === 2
        ? buildBackupAadV2(backup.saltBase64, backup.exportedAt, backup.kdf, backup.mlDsaPk)
        : buildBackupAadV1(backup.saltBase64, backup.exportedAt);
    let vault: StoredVault;
    try {
      vault = await decryptJsonWithAes256Gcm<StoredVault>(
        backupKey,
        backup.encryptedVault,
        aad,
      );
    } catch {
      throw new Error('Clave maestra incorrecta para descifrar el respaldo');
    }
    if (
      !vault ||
      typeof vault !== 'object' ||
      Array.isArray(vault) ||
      !isValidVaultHeaderStructure(vault.header) ||
      !Array.isArray(vault.entries)
    ) {
      throw new Error('Estructura interna de bóveda inválida en el respaldo');
    }
    if (vault.notes !== undefined && !Array.isArray(vault.notes)) {
      throw new Error('Estructura interna de notas inválida en el respaldo');
    }
    if (vault.header.pqcPublicKeys?.mlDsa87Pk !== backup.mlDsaPk) {
      throw new Error('La llave pública ML-DSA-87 del respaldo no coincide con la bóveda interna');
    }
    validateKdfParams(vault.header.kdf);
    if (
      vault.header.kdf.saltBase64 !== backup.saltBase64 ||
      canonicalJsonStringify(vault.header.kdf) !== canonicalJsonStringify(backup.kdf)
    ) {
      throw new Error('Los parámetros KDF del respaldo no coinciden con la bóveda interna');
    }
    if (!verifyVaultIntegrity(vault)) {
      throw new Error('La bóveda interna del respaldo falló la verificación ML-DSA-87');
    }
    return vault;
  } finally {
    zeroize(masterKey, backupKey);
  }
}
