import { describe, expect, it } from 'vitest';
import {
  estimatePasswordEntropyBits,
  generateSecurePassword,
} from '../src/crypto/password-generator.js';
import {
  commitVaultEntries,
  createNewVault,
  exportEncryptedBackup,
  importEncryptedBackup,
  isVaultCanonicalSignatureValid,
  resignVaultCanonical,
  rotateMasterPassword,
  sealCredentialEntry,
  unlockVault,
  unsealCredentialEntry,
  verifyVaultIntegrity,
} from '../src/crypto/vault-envelope.js';
import { generateMasterSalt } from '../src/crypto/kdf.js';
import { bytesToBase64, bytesToHex, canonicalJsonStringify, utf8ToBytes } from '../src/crypto/encoding.js';
import { signVaultDigest } from '../src/crypto/pqc.js';
import { base64ToBytes } from '../src/crypto/encoding.js';

// Parámetros reducidos en test unitario para ejecutar en milisegundos manteniendo la cascada completa
const TEST_KDF = { m: 1024, t: 1, p: 1, pbkdf2Iterations: 1000 };

describe('NSA CNSA 2.0 Crypto Engine', () => {
  it('generates unique 256-bit CSPRNG salts', () => {
    const s1 = generateMasterSalt();
    const s2 = generateMasterSalt();
    expect(s1.length).toBe(32);
    expect(s2.length).toBe(32);
    expect(bytesToHex(s1)).not.toBe(bytesToHex(s2));
  });

  it('creates vault, seals credential with ML-KEM-1024 + AES-256-GCM, signs with ML-DSA-87 and unseals', async () => {
    const master = 'Clave-Maestra-Poscuantica-2026!';
    const { vault, sessionKeys } = await createNewVault(master, TEST_KDF);

    expect(vault.header.suite).toBe('NSA-CNSA-2.0');
    expect(verifyVaultIntegrity(vault)).toBe(true);

    const entry = await sealCredentialEntry(sessionKeys, {
      id: 'cred-1',
      portalName: 'GitHub',
      origin: 'https://github.com',
      loginUrl: 'https://github.com/login',
      username: 'julio@example.com',
      password: 'SuperSecretPQC#Password99',
      notes: 'Cuenta principal',
      autoFillPreferred: true,
    });

    const signedVault = commitVaultEntries(vault, sessionKeys, [entry]);
    expect(signedVault.header.monotonicCounter).toBe(2);
    expect(verifyVaultIntegrity(signedVault)).toBe(true);

    const unlocked = await unlockVault(signedVault, master);
    const plain = await unsealCredentialEntry(unlocked, signedVault.entries[0]!);
    expect(plain.username).toBe('julio@example.com');
    expect(plain.password).toBe('SuperSecretPQC#Password99');
    expect(plain.notes).toBe('Cuenta principal');
  });

  it('rejects wrong master password', async () => {
    const { vault } = await createNewVault('Correcta-Master-Key-123', TEST_KDF);
    await expect(unlockVault(vault, 'Incorrecta-Master-Key-123')).rejects.toThrow();
  });

  it('detects tampering via ML-DSA-87 signature verification', async () => {
    const { vault, sessionKeys } = await createNewVault('Correcta-Master-Key-123', TEST_KDF);
    const entry = await sealCredentialEntry(sessionKeys, {
      id: 'cred-tamper',
      portalName: 'Portal',
      origin: 'https://portal.test',
      loginUrl: 'https://portal.test/login',
      username: 'alice',
      password: 'SecretValue#123',
      autoFillPreferred: true,
    });
    const signedVault = commitVaultEntries(vault, sessionKeys, [entry]);

    // Manipulación del contador anti-rollback
    const tampered = structuredClone(signedVault);
    tampered.header.monotonicCounter = 1;
    expect(verifyVaultIntegrity(tampered)).toBe(false);
    await expect(unlockVault(tampered, 'Correcta-Master-Key-123')).rejects.toThrow(/ML-DSA-87/);
  });

  it('rejects AES-256-GCM decryption if entry origin AAD is swapped', async () => {
    const { sessionKeys } = await createNewVault('Correcta-Master-Key-123', TEST_KDF);
    const entry = await sealCredentialEntry(sessionKeys, {
      id: 'cred-aad',
      portalName: 'Banco',
      origin: 'https://banco.legitimo.com',
      loginUrl: 'https://banco.legitimo.com',
      username: 'user',
      password: 'BankSecret#2026',
      autoFillPreferred: true,
    });

    const swappedOriginEntry = { ...entry, origin: 'https://phishing.evil.com' };
    await expect(unsealCredentialEntry(sessionKeys, swappedOriginEntry)).rejects.toThrow();
  });

  it('rotates master password and generates new 256-bit salt without losing entries', async () => {
    const oldPwd = 'Old-Master-Password-2026';
    const newPwd = 'New-Master-Password-2027!';
    const { vault, sessionKeys } = await createNewVault(oldPwd, TEST_KDF);

    const entry = await sealCredentialEntry(sessionKeys, {
      id: 'cred-rotate',
      portalName: 'Cloud',
      origin: 'https://cloud.example.com',
      loginUrl: 'https://cloud.example.com',
      username: 'admin',
      password: 'CloudPassword!88',
      autoFillPreferred: true,
    });
    const populated = commitVaultEntries(vault, sessionKeys, [entry]);

    const rotated = await rotateMasterPassword(populated, sessionKeys, newPwd, TEST_KDF);
    expect(rotated.vault.header.kdf.saltBase64).not.toBe(populated.header.kdf.saltBase64);
    expect(verifyVaultIntegrity(rotated.vault)).toBe(true);

    await expect(unlockVault(rotated.vault, oldPwd)).rejects.toThrow();
    const unlockedNew = await unlockVault(rotated.vault, newPwd);
    const plain = await unsealCredentialEntry(unlockedNew, rotated.vault.entries[0]!);
    expect(plain.password).toBe('CloudPassword!88');
  });

  it('exports and imports ML-DSA-87 signed .pqc-vault backup', async () => {
    const master = 'Backup-Master-Key-999!';
    const { vault, sessionKeys } = await createNewVault(master, TEST_KDF);
    const entry = await sealCredentialEntry(sessionKeys, {
      id: 'cred-bkp',
      portalName: 'Correo',
      origin: 'https://mail.example.com',
      loginUrl: 'https://mail.example.com',
      username: 'julio',
      password: 'MailSecret#Password',
      autoFillPreferred: true,
    });
    const populated = commitVaultEntries(vault, sessionKeys, [entry]);

    const backup = await exportEncryptedBackup(populated, sessionKeys, master);
    const restored = await importEncryptedBackup(backup, master);
    expect(restored.entries.length).toBe(1);
    const unlocked = await unlockVault(restored, master);
    const plain = await unsealCredentialEntry(unlocked, restored.entries[0]!);
    expect(plain.password).toBe('MailSecret#Password');
  });

  it('generates high-entropy passwords using unbiased CSPRNG', () => {
    const pwd = generateSecurePassword({
      length: 24,
      uppercase: true,
      lowercase: true,
      numbers: true,
      symbols: true,
    });
    expect(pwd.length).toBe(24);
    expect(estimatePasswordEntropyBits(pwd)).toBeGreaterThanOrEqual(120);
  });

  it('produces identical canonical JSON and valid ML-DSA-87 verification after key reordering (chrome.storage simulation)', async () => {
    const master = 'Canonical-Master-2026!';
    const { vault, sessionKeys } = await createNewVault(master, TEST_KDF);
    const entry = await sealCredentialEntry(sessionKeys, {
      id: 'cred-canon',
      portalName: 'Portal Canónico',
      origin: 'https://canon.example.com',
      loginUrl: 'https://canon.example.com/login',
      username: 'usuario',
      password: 'SecretCanonical#Password9',
      autoFillPreferred: true,
    });
    const signed = commitVaultEntries(vault, sessionKeys, [entry]);

    const reverseSortKeys = (val: unknown): unknown => {
      if (Array.isArray(val)) return val.map(reverseSortKeys);
      if (val && typeof val === 'object') {
        const rec = val as Record<string, unknown>;
        const out: Record<string, unknown> = {};
        for (const k of Object.keys(rec).sort().reverse()) {
          out[k] = reverseSortKeys(rec[k]);
        }
        return out;
      }
      return val;
    };

    const reordered = reverseSortKeys(signed) as typeof signed;
    expect(canonicalJsonStringify(reordered)).toBe(canonicalJsonStringify(signed));
    expect(isVaultCanonicalSignatureValid(reordered)).toBe(true);
    expect(verifyVaultIntegrity(reordered)).toBe(true);

    const unlocked = await unlockVault(reordered, master);
    const plain = await unsealCredentialEntry(unlocked, reordered.entries[0]!);
    expect(plain.password).toBe('SecretCanonical#Password9');
  });

  it('supports unlocking legacy insertion-order signed vaults after chrome.storage sorting and upgrades signature', async () => {
    const master = 'Legacy-Vault-Key-2026!';
    const { vault, sessionKeys } = await createNewVault(master, TEST_KDF);
    const entry = await sealCredentialEntry(sessionKeys, {
      id: 'cred-legacy',
      portalName: 'Legacy',
      origin: 'https://legacy.example.com',
      loginUrl: 'https://legacy.example.com',
      username: 'legacy@example.com',
      password: 'LegacySecret#Password1',
      autoFillPreferred: false,
    });
    const canonicalVault = commitVaultEntries(vault, sessionKeys, [entry]);

    // Simular firma antigua con JSON.stringify en orden de inserción original
    const legacySigBytes = signVaultDigest(
      base64ToBytes(sessionKeys.mlDsaSk),
      utf8ToBytes(JSON.stringify({ header: canonicalVault.header, entries: canonicalVault.entries })),
    );
    const legacyVault = {
      ...canonicalVault,
      signatureMlDsa87: bytesToBase64(legacySigBytes),
    };

    // Reordenar todas las llaves alfabéticamente como lo hace Chromium LevelDB
    const alphaSort = (val: unknown): unknown => {
      if (Array.isArray(val)) return val.map(alphaSort);
      if (val && typeof val === 'object') {
        const rec = val as Record<string, unknown>;
        const out: Record<string, unknown> = {};
        for (const k of Object.keys(rec).sort()) {
          out[k] = alphaSort(rec[k]);
        }
        return out;
      }
      return val;
    };

    const storedLegacy = alphaSort(legacyVault) as typeof legacyVault;
    expect(isVaultCanonicalSignatureValid(storedLegacy)).toBe(false);
    expect(verifyVaultIntegrity(storedLegacy)).toBe(true);

    const unlocked = await unlockVault(storedLegacy, master);
    const upgraded = resignVaultCanonical(storedLegacy, unlocked);
    expect(isVaultCanonicalSignatureValid(upgraded)).toBe(true);
    expect(verifyVaultIntegrity(upgraded)).toBe(true);
  });

  it('rejects backup export with wrong password and rejects tampered or mismatched backups on import', async () => {
    const master = 'Backup-Auth-Master-2026!';
    const { vault, sessionKeys } = await createNewVault(master, TEST_KDF);

    await expect(exportEncryptedBackup(vault, sessionKeys, 'Clave-Equivocada-999')).rejects.toThrow(
      /Clave maestra incorrecta/,
    );

    const backup = await exportEncryptedBackup(vault, sessionKeys, master);

    await expect(importEncryptedBackup(backup, 'Clave-Equivocada-999')).rejects.toThrow(
      /Clave maestra incorrecta/,
    );

    const tamperedSig = structuredClone(backup);
    tamperedSig.exportedAt += 1;
    await expect(importEncryptedBackup(tamperedSig, master)).rejects.toThrow(/ML-DSA-87/);

    const excessiveKdf = structuredClone(backup);
    excessiveKdf.kdf.argon2.m = 10_000_000;
    await expect(importEncryptedBackup(excessiveKdf, master)).rejects.toThrow(/fuera de rango/);

    // Bóveda diferente firmada con otra llave para probar discordancia mlDsaPk
    const other = await createNewVault(master, TEST_KDF);
    const forgedEnvelope = await exportEncryptedBackup(other.vault, other.sessionKeys, master);
    forgedEnvelope.mlDsaPk = backup.mlDsaPk;
    await expect(importEncryptedBackup(forgedEnvelope, master)).rejects.toThrow(/ML-DSA-87/);
  });
});
