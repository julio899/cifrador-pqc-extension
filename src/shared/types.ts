export type ThemeMode = 'dark' | 'light' | 'system';
export type ListDensity = 'comfortable' | 'compact';
export type AppLanguage = 'es' | 'en';

export interface ExtensionSettings {
  autoFillEnabled: boolean;
  strictHttpsAutoFill: boolean;
  promptSaveCredentials: boolean;
  autoLockMinutes: number; // 0 = solo bloqueo de sistema o manual
  clipboardClearSeconds: number; // 0 = desactivado
  revealTimeoutSeconds: number; // Por defecto 15s
  theme: ThemeMode;
  density: ListDensity;
  language?: AppLanguage;
  excludedOrigins: string[];
}

export const DEFAULT_SETTINGS: ExtensionSettings = {
  autoFillEnabled: false,
  strictHttpsAutoFill: true,
  promptSaveCredentials: true,
  autoLockMinutes: 5,
  clipboardClearSeconds: 30,
  revealTimeoutSeconds: 15,
  theme: 'dark',
  density: 'comfortable',
  excludedOrigins: [],
};

export interface CredentialPlaintext {
  id: string;
  portalName: string;
  origin: string;
  loginUrl: string;
  username: string;
  password: string;
  notes?: string;
  autoFillPreferred: boolean;
  createdAt: number;
  updatedAt: number;
}

export interface CredentialSummary {
  id: string;
  portalName: string;
  origin: string;
  loginUrl: string;
  username: string;
  autoFillPreferred: boolean;
  createdAt: number;
  updatedAt: number;
  /** Máscara fija visual, nunca expone longitud exacta de la clave */
  maskedPassword: string;
}

export interface EncryptedBlob {
  iv: string; // Base64 (12 bytes)
  ciphertext: string; // Base64 (incluye authTag 16 bytes)
}

export interface EncryptedVaultEntry {
  id: string;
  portalName: string;
  origin: string;
  loginUrl: string;
  username: string;
  autoFillPreferred: boolean;
  createdAt: number;
  updatedAt: number;
  /** Cifrado KEM de ML-KEM-1024 (1568 bytes base64) */
  kemCiphertext: string;
  /** Salt único de entrada para HKDF-SHA-384 (32 bytes base64) */
  entrySalt: string;
  /** Payload AES-256-GCM (username, password, notes) ligado por AAD al origin+id */
  encryptedPayload: EncryptedBlob;
}

export type NoteCategory = 'general' | 'seed' | 'apikey' | 'signed-message' | 'personal';

export interface EncryptedNoteEntry {
  id: string;
  title: string;
  category: NoteCategory;
  pinned: boolean;
  createdAt: number;
  updatedAt: number;
  /** Cifrado KEM de ML-KEM-1024 (1568 bytes base64) */
  kemCiphertext: string;
  /** Salt único de entrada para HKDF-SHA-384 (32 bytes base64) */
  entrySalt: string;
  /** Payload AES-256-GCM (content, firma ML-DSA-87 y digest SHA-384) ligado por AAD a id+title */
  encryptedPayload: EncryptedBlob;
}

export interface NoteSummary {
  id: string;
  title: string;
  category: NoteCategory;
  pinned: boolean;
  createdAt: number;
  updatedAt: number;
  /** Máscara fija visual, nunca expone contenido ni longitud real */
  maskedContent: string;
}

export interface SignedMessagePayload {
  domain: 'AEGIS-PQC-SIGNED-NOTE-V1';
  title: string;
  content: string;
  signedAt: number;
  signerDsaFingerprintSha384: string;
}

export interface SignedMessageEnvelope {
  format: 'AEGIS-PQC-CNSA2-SIGNED-MESSAGE';
  version: 1;
  suite: 'NSA-CNSA-2.0';
  algorithm: 'ML-DSA-87-SHA512';
  payload: SignedMessagePayload;
  contentSha384: string;
  mlDsa87Pk: string;
  signatureMlDsa87: string;
}

export interface RevealedNote {
  id: string;
  title: string;
  category: NoteCategory;
  pinned: boolean;
  content: string;
  createdAt: number;
  updatedAt: number;
  signedAt: number;
  contentSha384: string;
  signerDsaFingerprintSha384: string;
  signatureValid: boolean;
  signedEnvelope: SignedMessageEnvelope;
}

export interface SignedMessageVerificationResult {
  valid: boolean;
  trustedOwnVault: boolean;
  title?: string;
  content?: string;
  signedAt?: number;
  contentSha384?: string;
  signerDsaFingerprintSha384?: string;
  error?: string;
}

export interface VaultHeader {
  version: 1;
  suite: 'NSA-CNSA-2.0';
  kdf: {
    algorithm: 'Argon2id+PBKDF2-SHA512+HKDF-SHA512';
    saltBase64: string; // 256-bit CSPRNG master salt
    argon2: {
      m: number;
      t: number;
      p: number;
    };
    pbkdf2Iterations: number;
  };
  pqcPublicKeys: {
    mlKem1024Ek: string; // Base64
    mlDsa87Pk: string; // Base64
    fingerprintSha384: string; // Hex SHA-384 de las llaves públicas
  };
  /** Llaves privadas ML-KEM-1024 (dk) y ML-DSA-87 (sk) envueltas con AES-256-GCM */
  wrappedPrivateKeys: EncryptedBlob;
  monotonicCounter: number;
  createdAt: number;
  updatedAt: number;
}

export interface StoredVault {
  header: VaultHeader;
  entries: EncryptedVaultEntry[];
  notes?: EncryptedNoteEntry[];
  /** Firma ML-DSA-87 sobre SHA-512(canonical(header sin firma) + entries + notes?) */
  signatureMlDsa87: string;
}

export interface UnlockedSessionKeys {
  mlKemEk: string; // Base64
  mlKemDk: string; // Base64
  mlDsaPk: string; // Base64
  mlDsaSk: string; // Base64
  fingerprintSha384: string;
  saltPreviewHex: string;
  unlockedAt: number;
  lastActivityAt?: number;
}

export interface VaultStatusResponse {
  initialized: boolean;
  unlocked: boolean;
  lockedUntil?: number;
  failedAttempts: number;
  entryCount: number;
  noteCount: number;
  settings: ExtensionSettings;
  cryptoAudit?: {
    suite: 'NSA-CNSA-2.0';
    kem: 'ML-KEM-1024 (FIPS 203)';
    signature: 'ML-DSA-87 (FIPS 204)';
    aead: 'AES-256-GCM (FIPS 197)';
    hash: 'SHA-384 / SHA-512 (FIPS 180-4)';
    kdf: 'Argon2id + PBKDF2-SHA-512 + HKDF-SHA-512';
    saltPreviewHex: string;
    fingerprintSha384: string;
    monotonicCounter: number;
  };
}
