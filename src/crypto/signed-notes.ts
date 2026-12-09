import { sha384 } from '@noble/hashes/sha2.js';
import type {
  EncryptedNoteEntry,
  NoteCategory,
  RevealedNote,
  SignedMessageEnvelope,
  SignedMessagePayload,
  SignedMessageVerificationResult,
  UnlockedSessionKeys,
} from '../shared/types.js';
import { decryptJsonWithAes256Gcm, encryptJsonWithAes256Gcm } from './aead.js';
import { CNSA2_CONSTANTS } from './constants.js';
import {
  base64ToBytes,
  bytesToBase64,
  bytesToHex,
  bytesToUtf8,
  canonicalJsonStringify,
  randomBytes,
  utf8ToBytes,
  zeroize,
} from './encoding.js';
import {
  computeSigningKeyFingerprint,
  kemDecapsulateEntryKey,
  kemEncapsulateEntryKey,
  signVaultDigest,
  verifyVaultDigest,
} from './pqc.js';

const MAX_SAFE_TIMESTAMP_MS = 8.64e15;
const ALLOWED_ARMOR_HEADERS = new Set([
  'Suite',
  'Title',
  'Signed-At',
  'Signer-DSA87-SHA384',
  'Digest-SHA384',
]);

const ARMOR_BEGIN_MSG = '-----BEGIN AEGIS PQC SIGNED MESSAGE-----';
const ARMOR_BEGIN_SIG = '-----BEGIN AEGIS PQC SIGNATURE-----';
const ARMOR_END_MSG = '-----END AEGIS PQC SIGNED MESSAGE-----';

interface NoteSecretPayload {
  content: string;
  signedAt: number;
  contentSha384: string;
  signatureMlDsa87: string;
  signerDsaFingerprintSha384: string;
}

interface ArmoredSignatureBlock {
  v: 1;
  title: string;
  signedAt: number;
  fp: string;
  digest: string;
  pk: string;
  sig: string;
}

function normalizeNoteTitle(rawTitle: string): string {
  return rawTitle.replace(/[\r\n]+/g, ' ').trim();
}

function normalizeNoteContent(rawContent: string): string {
  return rawContent.replace(/\r\n/g, '\n');
}

function isValidTimestampMs(value: unknown): value is number {
  return (
    typeof value === 'number' &&
    Number.isFinite(value) &&
    value >= 0 &&
    Math.abs(value) <= MAX_SAFE_TIMESTAMP_MS
  );
}

function safeFormatIsoTimestamp(value: number): string | null {
  if (!isValidTimestampMs(value)) {
    return null;
  }
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) {
    return null;
  }
  return date.toISOString();
}

function hasDangerousKeys(value: unknown): boolean {
  if (Array.isArray(value)) {
    return value.some(hasDangerousKeys);
  }
  if (value !== null && typeof value === 'object') {
    for (const key of Object.keys(value)) {
      if (key === '__proto__' || key === 'constructor' || key === 'prototype') {
        return true;
      }
      if (hasDangerousKeys((value as Record<string, unknown>)[key])) {
        return true;
      }
    }
  }
  return false;
}

function buildNoteAad(noteId: string, title: string): string {
  return `AEGIS-PQC|NOTE|v${CNSA2_CONSTANTS.SCHEMA_VERSION}|${noteId}|${title}`;
}

function wrapBase64Columns(value: string, width = 64): string {
  const lines: string[] = [];
  for (let i = 0; i < value.length; i += width) {
    lines.push(value.slice(i, i + width));
  }
  return lines.join('\n');
}

function computeCanonicalPayloadDigest(payload: SignedMessagePayload): {
  canonicalBytes: Uint8Array;
  contentSha384: string;
} {
  const canonicalBytes = utf8ToBytes(canonicalJsonStringify(payload));
  const contentSha384 = bytesToHex(sha384(canonicalBytes));
  return { canonicalBytes, contentSha384 };
}

/**
 * Crea y firma un sobre de mensaje poscuántico ML-DSA-87 (FIPS 204) sobre SHA-512.
 */
export function createSignedMessageEnvelope(
  mlDsaPkBase64: string,
  mlDsaSkBytes: Uint8Array,
  input: { title: string; content: string; signedAt?: number },
): SignedMessageEnvelope {
  const title = normalizeNoteTitle(input.title);
  const content = normalizeNoteContent(input.content);
  if (!title) {
    throw new Error('El título de la nota no puede estar vacío');
  }
  if (!content.trim()) {
    throw new Error('El contenido de la nota no puede estar vacío');
  }

  const mlDsaPkBytes = base64ToBytes(mlDsaPkBase64);
  if (mlDsaPkBytes.length !== CNSA2_CONSTANTS.ML_DSA_87_PUBLIC_KEY_BYTES) {
    throw new Error('Longitud de llave pública ML-DSA-87 inválida (se esperan 2592 bytes)');
  }
  const signerDsaFingerprintSha384 = computeSigningKeyFingerprint(mlDsaPkBytes);
  const signedAt = input.signedAt ?? Date.now();
  if (!isValidTimestampMs(signedAt)) {
    throw new Error('Marca de tiempo inválida en el mensaje firmado');
  }

  const payload: SignedMessagePayload = {
    domain: 'AEGIS-PQC-SIGNED-NOTE-V1',
    title,
    content,
    signedAt,
    signerDsaFingerprintSha384,
  };

  const { canonicalBytes, contentSha384 } = computeCanonicalPayloadDigest(payload);
  const sigBytes = signVaultDigest(mlDsaSkBytes, canonicalBytes);

  return {
    format: 'AEGIS-PQC-CNSA2-SIGNED-MESSAGE',
    version: 1,
    suite: 'NSA-CNSA-2.0',
    algorithm: 'ML-DSA-87-SHA512',
    payload,
    contentSha384,
    mlDsa87Pk: mlDsaPkBase64,
    signatureMlDsa87: bytesToBase64(sigBytes),
  };
}

/**
 * Firma el mensaje con ML-DSA-87 y lo cifra con ML-KEM-1024 + AES-256-GCM.
 * El digest SHA-384 y la firma residen exclusivamente dentro del payload cifrado.
 */
export async function sealSignedNoteEntry(
  sessionKeys: UnlockedSessionKeys,
  input: {
    id: string;
    title: string;
    content: string;
    category: NoteCategory;
    pinned: boolean;
    createdAt?: number;
    updatedAt?: number;
  },
): Promise<EncryptedNoteEntry> {
  if (!input.id || input.id.includes('|')) {
    throw new Error('Identificador de nota inválido');
  }
  const title = normalizeNoteTitle(input.title);
  const content = normalizeNoteContent(input.content);
  if (!title) {
    throw new Error('El título de la nota es obligatorio');
  }
  if (!content.trim()) {
    throw new Error('El contenido de la nota es obligatorio');
  }

  const mlKemEk = base64ToBytes(sessionKeys.mlKemEk);
  const entrySalt = randomBytes(CNSA2_CONSTANTS.SALT_BYTES);
  const now = Date.now();

  let mlDsaSk: Uint8Array | undefined;
  let entryKey: Uint8Array | undefined;
  try {
    mlDsaSk = base64ToBytes(sessionKeys.mlDsaSk);
    const envelope = createSignedMessageEnvelope(sessionKeys.mlDsaPk, mlDsaSk, {
      title,
      content,
      signedAt: now,
    });

    const kem = kemEncapsulateEntryKey(
      mlKemEk,
      entrySalt,
      CNSA2_CONSTANTS.HKDF_INFO_NOTE_DEK,
    );
    entryKey = kem.entryKey;

    const secretPayload: NoteSecretPayload = {
      content: envelope.payload.content,
      signedAt: envelope.payload.signedAt,
      contentSha384: envelope.contentSha384,
      signatureMlDsa87: envelope.signatureMlDsa87,
      signerDsaFingerprintSha384: envelope.payload.signerDsaFingerprintSha384,
    };

    const aad = buildNoteAad(input.id, title);
    const encryptedPayload = await encryptJsonWithAes256Gcm<NoteSecretPayload>(
      entryKey,
      secretPayload,
      aad,
    );

    return {
      id: input.id,
      title,
      category: input.category,
      pinned: input.pinned,
      createdAt: input.createdAt ?? now,
      updatedAt: input.updatedAt ?? now,
      kemCiphertext: bytesToBase64(kem.kemCiphertext),
      entrySalt: bytesToBase64(entrySalt),
      encryptedPayload,
    };
  } finally {
    zeroize(mlDsaSk, entryKey, entrySalt);
  }
}

/**
 * Desencapsula una nota cifrada con ML-KEM-1024 + AES-256-GCM y verifica su firma ML-DSA-87.
 */
export async function unsealSignedNoteEntry(
  sessionKeys: UnlockedSessionKeys,
  entry: EncryptedNoteEntry,
): Promise<RevealedNote> {
  let mlKemDk: Uint8Array | undefined;
  let entryKey: Uint8Array | undefined;
  try {
    mlKemDk = base64ToBytes(sessionKeys.mlKemDk);
    const kemCiphertext = base64ToBytes(entry.kemCiphertext);
    const entrySalt = base64ToBytes(entry.entrySalt);
    entryKey = kemDecapsulateEntryKey(
      kemCiphertext,
      mlKemDk,
      entrySalt,
      CNSA2_CONSTANTS.HKDF_INFO_NOTE_DEK,
    );
    const aad = buildNoteAad(entry.id, entry.title);
    const secret = await decryptJsonWithAes256Gcm<NoteSecretPayload>(
      entryKey,
      entry.encryptedPayload,
      aad,
    );

    const payload: SignedMessagePayload = {
      domain: 'AEGIS-PQC-SIGNED-NOTE-V1',
      title: entry.title,
      content: secret.content,
      signedAt: secret.signedAt,
      signerDsaFingerprintSha384: secret.signerDsaFingerprintSha384,
    };

    const signedEnvelope: SignedMessageEnvelope = {
      format: 'AEGIS-PQC-CNSA2-SIGNED-MESSAGE',
      version: 1,
      suite: 'NSA-CNSA-2.0',
      algorithm: 'ML-DSA-87-SHA512',
      payload,
      contentSha384: secret.contentSha384,
      mlDsa87Pk: sessionKeys.mlDsaPk,
      signatureMlDsa87: secret.signatureMlDsa87,
    };

    const verification = verifySignedMessageEnvelope(signedEnvelope, sessionKeys.mlDsaPk);

    return {
      id: entry.id,
      title: entry.title,
      category: entry.category,
      pinned: entry.pinned,
      content: secret.content,
      createdAt: entry.createdAt,
      updatedAt: entry.updatedAt,
      signedAt: secret.signedAt,
      contentSha384: secret.contentSha384,
      signerDsaFingerprintSha384: secret.signerDsaFingerprintSha384,
      signatureValid: verification.valid,
      signedEnvelope,
    };
  } finally {
    zeroize(mlKemDk, entryKey);
  }
}

/**
 * Serializa un sobre firmado en formato texto blindado legible y verificable.
 */
export function formatArmoredSignedMessage(envelope: SignedMessageEnvelope): string {
  const title = normalizeNoteTitle(envelope.payload.title);
  const content = normalizeNoteContent(envelope.payload.content);
  const signedAtIso = safeFormatIsoTimestamp(envelope.payload.signedAt);
  if (!signedAtIso) {
    throw new Error('Marca de tiempo inválida en el mensaje firmado');
  }
  const block: ArmoredSignatureBlock = {
    v: 1,
    title,
    signedAt: envelope.payload.signedAt,
    fp: envelope.payload.signerDsaFingerprintSha384,
    digest: envelope.contentSha384,
    pk: envelope.mlDsa87Pk,
    sig: envelope.signatureMlDsa87,
  };
  const encodedBlock = wrapBase64Columns(
    bytesToBase64(utf8ToBytes(canonicalJsonStringify(block))),
  );

  return [
    ARMOR_BEGIN_MSG,
    'Suite: NSA-CNSA-2.0 (ML-DSA-87 / SHA-512)',
    `Title: ${title}`,
    `Signed-At: ${signedAtIso}`,
    `Signer-DSA87-SHA384: ${envelope.payload.signerDsaFingerprintSha384}`,
    `Digest-SHA384: ${envelope.contentSha384}`,
    '',
    content,
    ARMOR_BEGIN_SIG,
    encodedBlock,
    ARMOR_END_MSG,
  ].join('\n');
}

function verifySignedMessageEnvelope(
  envelope: SignedMessageEnvelope,
  ownVaultMlDsaPkBase64?: string,
): SignedMessageVerificationResult {
  try {
    if (
      !envelope ||
      typeof envelope !== 'object' ||
      Array.isArray(envelope) ||
      envelope.format !== 'AEGIS-PQC-CNSA2-SIGNED-MESSAGE' ||
      envelope.version !== 1 ||
      envelope.suite !== 'NSA-CNSA-2.0' ||
      envelope.algorithm !== 'ML-DSA-87-SHA512' ||
      !envelope.payload ||
      typeof envelope.payload !== 'object' ||
      Array.isArray(envelope.payload) ||
      envelope.payload.domain !== 'AEGIS-PQC-SIGNED-NOTE-V1' ||
      typeof envelope.payload.title !== 'string' ||
      typeof envelope.payload.content !== 'string' ||
      !isValidTimestampMs(envelope.payload.signedAt) ||
      typeof envelope.payload.signerDsaFingerprintSha384 !== 'string' ||
      typeof envelope.contentSha384 !== 'string' ||
      typeof envelope.mlDsa87Pk !== 'string' ||
      typeof envelope.signatureMlDsa87 !== 'string' ||
      hasDangerousKeys(envelope)
    ) {
      return {
        valid: false,
        trustedOwnVault: false,
        error: 'Estructura de mensaje firmado ML-DSA-87 inválida',
      };
    }

    const mlDsaPk = base64ToBytes(envelope.mlDsa87Pk);
    const sig = base64ToBytes(envelope.signatureMlDsa87);
    if (mlDsaPk.length !== CNSA2_CONSTANTS.ML_DSA_87_PUBLIC_KEY_BYTES) {
      return {
        valid: false,
        trustedOwnVault: false,
        error: 'Longitud de llave pública ML-DSA-87 inválida (se esperan 2592 bytes)',
      };
    }
    if (sig.length !== CNSA2_CONSTANTS.ML_DSA_87_SIGNATURE_BYTES) {
      return {
        valid: false,
        trustedOwnVault: false,
        error: 'Longitud de firma ML-DSA-87 inválida (se esperan 4627 bytes)',
      };
    }

    const expectedFp = computeSigningKeyFingerprint(mlDsaPk);
    if (expectedFp !== envelope.payload.signerDsaFingerprintSha384) {
      return {
        valid: false,
        trustedOwnVault: false,
        error: 'La huella SHA-384 del firmante no coincide con la llave pública ML-DSA-87',
      };
    }

    const { canonicalBytes, contentSha384 } = computeCanonicalPayloadDigest(envelope.payload);
    if (contentSha384 !== envelope.contentSha384) {
      return {
        valid: false,
        trustedOwnVault: false,
        error: 'El resumen SHA-384 no coincide con el contenido del mensaje',
      };
    }

    const valid = verifyVaultDigest(mlDsaPk, canonicalBytes, sig);
    if (!valid) {
      return {
        valid: false,
        trustedOwnVault: false,
        error: 'Firma poscuántica ML-DSA-87 inválida o mensaje manipulado',
      };
    }

    return {
      valid: true,
      trustedOwnVault: Boolean(ownVaultMlDsaPkBase64 && envelope.mlDsa87Pk === ownVaultMlDsaPkBase64),
      title: envelope.payload.title,
      content: envelope.payload.content,
      signedAt: envelope.payload.signedAt,
      contentSha384,
      signerDsaFingerprintSha384: expectedFp,
    };
  } catch {
    return {
      valid: false,
      trustedOwnVault: false,
      error: 'No se pudo verificar la firma poscuántica ML-DSA-87',
    };
  }
}

function parseArmoredHeaders(headerText: string): Record<string, string> {
  const headers = Object.create(null) as Record<string, string>;
  for (const line of headerText.split('\n')) {
    const colonIdx = line.indexOf(':');
    if (colonIdx <= 0) {
      throw new Error('Cabecera malformada en el bloque firmado');
    }
    const key = line.slice(0, colonIdx).trim();
    const val = line.slice(colonIdx + 1).trim();
    if (!ALLOWED_ARMOR_HEADERS.has(key)) {
      throw new Error('Cabecera no reconocida en el bloque firmado');
    }
    if (Object.prototype.hasOwnProperty.call(headers, key)) {
      throw new Error('Cabecera duplicada en el bloque firmado');
    }
    headers[key] = val;
  }
  return headers;
}

function parseAndVerifyArmoredMessage(
  normalized: string,
  ownVaultMlDsaPkBase64?: string,
): SignedMessageVerificationResult {
  const beginPrefix = `${ARMOR_BEGIN_MSG}\n`;
  const endSuffix = `\n${ARMOR_END_MSG}`;
  if (!normalized.startsWith(beginPrefix) || !normalized.endsWith(endSuffix)) {
    return {
      valid: false,
      trustedOwnVault: false,
      error: 'Delimitadores del bloque firmado AEGIS PQC ausentes o corruptos',
    };
  }

  const inner = normalized.slice(beginPrefix.length, normalized.length - endSuffix.length);
  const sigMarker = `\n${ARMOR_BEGIN_SIG}\n`;
  const sigMarkerIdx = inner.lastIndexOf(sigMarker);
  if (sigMarkerIdx === -1) {
    return {
      valid: false,
      trustedOwnVault: false,
      error: 'Falta el bloque de firma AEGIS PQC SIGNATURE',
    };
  }

  const messageSection = inner.slice(0, sigMarkerIdx);
  const signatureBase64Raw = inner.slice(sigMarkerIdx + sigMarker.length).replace(/\s+/g, '');
  if (!signatureBase64Raw) {
    return {
      valid: false,
      trustedOwnVault: false,
      error: 'El bloque de firma Base64 está vacío',
    };
  }

  const blankLineIdx = messageSection.indexOf('\n\n');
  if (blankLineIdx === -1) {
    return {
      valid: false,
      trustedOwnVault: false,
      error: 'Falta el separador de cabeceras en el mensaje firmado',
    };
  }

  const headerText = messageSection.slice(0, blankLineIdx);
  const visibleContent = messageSection.slice(blankLineIdx + 2);

  let headers: Record<string, string>;
  try {
    headers = parseArmoredHeaders(headerText);
  } catch (err) {
    return {
      valid: false,
      trustedOwnVault: false,
      error: err instanceof Error ? err.message : 'Cabeceras inválidas',
    };
  }

  if (headers['Suite'] !== 'NSA-CNSA-2.0 (ML-DSA-87 / SHA-512)') {
    return {
      valid: false,
      trustedOwnVault: false,
      error: 'Suite criptográfica no reconocida en el mensaje firmado',
    };
  }

  let sigMeta: ArmoredSignatureBlock;
  try {
    const decodedJson = bytesToUtf8(base64ToBytes(signatureBase64Raw));
    sigMeta = JSON.parse(decodedJson) as ArmoredSignatureBlock;
  } catch {
    return {
      valid: false,
      trustedOwnVault: false,
      error: 'Bloque de firma Base64/JSON corrupto',
    };
  }

  const expectedSignedAtIso = safeFormatIsoTimestamp(sigMeta?.signedAt);
  if (
    !sigMeta ||
    typeof sigMeta !== 'object' ||
    Array.isArray(sigMeta) ||
    hasDangerousKeys(sigMeta) ||
    sigMeta.v !== 1 ||
    typeof sigMeta.title !== 'string' ||
    !expectedSignedAtIso ||
    typeof sigMeta.fp !== 'string' ||
    typeof sigMeta.digest !== 'string' ||
    typeof sigMeta.pk !== 'string' ||
    typeof sigMeta.sig !== 'string'
  ) {
    return {
      valid: false,
      trustedOwnVault: false,
      error: 'Metadatos de firma incompletos o inválidos',
    };
  }

  if (
    headers['Title'] !== sigMeta.title ||
    headers['Signed-At'] !== expectedSignedAtIso ||
    headers['Signer-DSA87-SHA384'] !== sigMeta.fp ||
    headers['Digest-SHA384'] !== sigMeta.digest
  ) {
    return {
      valid: false,
      trustedOwnVault: false,
      error: 'Las cabeceras visibles del mensaje fueron alteradas respecto a la firma',
    };
  }

  const envelope: SignedMessageEnvelope = {
    format: 'AEGIS-PQC-CNSA2-SIGNED-MESSAGE',
    version: 1,
    suite: 'NSA-CNSA-2.0',
    algorithm: 'ML-DSA-87-SHA512',
    payload: {
      domain: 'AEGIS-PQC-SIGNED-NOTE-V1',
      title: headers['Title'],
      content: visibleContent,
      signedAt: sigMeta.signedAt,
      signerDsaFingerprintSha384: headers['Signer-DSA87-SHA384'],
    },
    contentSha384: headers['Digest-SHA384'],
    mlDsa87Pk: sigMeta.pk,
    signatureMlDsa87: sigMeta.sig,
  };

  return verifySignedMessageEnvelope(envelope, ownVaultMlDsaPkBase64);
}

/**
 * Parsea y verifica cualquier entrada firmada (bloque blindado o JSON .pqc-note.json).
 */
export function verifySignedMessageInput(
  rawInput: string,
  ownVaultMlDsaPkBase64?: string,
): SignedMessageVerificationResult {
  const normalized = normalizeNoteContent(rawInput).trim();
  if (!normalized) {
    return {
      valid: false,
      trustedOwnVault: false,
      error: 'Pega un mensaje firmado o un archivo .pqc-note.json para verificar',
    };
  }

  if (normalized.startsWith('{')) {
    try {
      const parsed = JSON.parse(normalized) as SignedMessageEnvelope;
      return verifySignedMessageEnvelope(parsed, ownVaultMlDsaPkBase64);
    } catch {
      return {
        valid: false,
        trustedOwnVault: false,
        error: 'El JSON proporcionado no es válido',
      };
    }
  }

  if (normalized.startsWith(ARMOR_BEGIN_MSG)) {
    return parseAndVerifyArmoredMessage(normalized, ownVaultMlDsaPkBase64);
  }

  return {
    valid: false,
    trustedOwnVault: false,
    error: 'Formato no reconocido: usa un bloque AEGIS PQC SIGNED MESSAGE o JSON .pqc-note.json',
  };
}
