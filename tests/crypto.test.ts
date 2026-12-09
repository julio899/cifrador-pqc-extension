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
import {
  base64ToBytes,
  bytesToBase64,
  bytesToHex,
  bytesToUtf8,
  canonicalizeOrigin,
  canonicalJsonStringify,
  utf8ToBytes,
} from '../src/crypto/encoding.js';
import { encryptAes256Gcm, decryptAes256Gcm } from '../src/crypto/aead.js';
import { deriveMasterWrappingKey, generateMasterSalt } from '../src/crypto/kdf.js';
import { signVaultDigest } from '../src/crypto/pqc.js';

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
    expect(backup.version).toBe(2);

    await expect(importEncryptedBackup(backup, 'Clave-Equivocada-999')).rejects.toThrow(
      /Clave maestra incorrecta/,
    );

    const tamperedSig = structuredClone(backup);
    tamperedSig.exportedAt += 1;
    await expect(importEncryptedBackup(tamperedSig, master)).rejects.toThrow(/ML-DSA-87/);

    const excessiveKdf = structuredClone(backup);
    excessiveKdf.kdf.argon2.m = 10_000_000;
    await expect(importEncryptedBackup(excessiveKdf, master)).rejects.toThrow(/fuera de rango/);

    // En v2, alterar kdf dentro de rango también invalida la firma ML-DSA-87 antes de ejecutar el KDF
    const tamperedKdfInRange = structuredClone(backup);
    tamperedKdfInRange.kdf.argon2.m = 2048;
    await expect(importEncryptedBackup(tamperedKdfInRange, master)).rejects.toThrow(/ML-DSA-87/);

    // Bóveda diferente firmada con otra llave para probar discordancia mlDsaPk
    const other = await createNewVault(master, TEST_KDF);
    const forgedEnvelope = await exportEncryptedBackup(other.vault, other.sessionKeys, master);
    forgedEnvelope.mlDsaPk = backup.mlDsaPk;
    await expect(importEncryptedBackup(forgedEnvelope, master)).rejects.toThrow(/ML-DSA-87/);
  });

  it('supports legacy v1 backup import while rejecting tampered v1 kdf parameters', async () => {
    const master = 'Legacy-Backup-V1-2026!';
    const { vault, sessionKeys } = await createNewVault(master, TEST_KDF);
    const v2Backup = await exportEncryptedBackup(vault, sessionKeys, master);

    // Reconstruir respaldo v1 heredado (sin kdf/mlDsaPk en AAD ni en sigInput)
    const { hkdf } = await import('@noble/hashes/hkdf.js');
    const { sha512 } = await import('@noble/hashes/sha2.js');
    const salt = base64ToBytes(v2Backup.saltBase64);
    const masterKey = await deriveMasterWrappingKey(master, salt, TEST_KDF);
    const backupKey = hkdf(
      sha512,
      masterKey,
      salt,
      utf8ToBytes('AEGIS-PQC/CNSA2/BACKUP-EXPORT/v1'),
      32,
    );
    const { encryptJsonWithAes256Gcm } = await import('../src/crypto/aead.js');
    const v1EncryptedVault = await encryptJsonWithAes256Gcm(
      backupKey,
      vault,
      `AEGIS-PQC|BACKUP|v1|${v2Backup.saltBase64}|${v2Backup.exportedAt}`,
    );
    const v1Sig = signVaultDigest(
      base64ToBytes(sessionKeys.mlDsaSk),
      utf8ToBytes(
        canonicalJsonStringify({
          format: 'AEGIS-PQC-CNSA2-BACKUP',
          version: 1,
          exportedAt: v2Backup.exportedAt,
          saltBase64: v2Backup.saltBase64,
          encryptedVault: v1EncryptedVault,
        }),
      ),
    );
    const v1Backup = {
      format: 'AEGIS-PQC-CNSA2-BACKUP' as const,
      version: 1 as const,
      exportedAt: v2Backup.exportedAt,
      saltBase64: v2Backup.saltBase64,
      kdf: v2Backup.kdf,
      encryptedVault: v1EncryptedVault,
      mlDsaPk: v2Backup.mlDsaPk,
      signatureMlDsa87: bytesToBase64(v1Sig),
    };

    const imported = await importEncryptedBackup(v1Backup, master);
    expect(imported.header.pqcPublicKeys.fingerprintSha384).toBe(
      vault.header.pqcPublicKeys.fingerprintSha384,
    );

    const mismatchedSaltKdf = structuredClone(v1Backup);
    mismatchedSaltKdf.kdf.saltBase64 = bytesToBase64(generateMasterSalt());
    await expect(importEncryptedBackup(mismatchedSaltKdf, master)).rejects.toThrow(/KDF/);
  });

  it('enforces strict Base64, large buffer encoding, fatal UTF-8, __proto__ canonicalization, and AES-GCM IV/tag bounds', async () => {
    // Large buffer (> 64 KiB) sin stack overflow
    const large = new Uint8Array(100_000);
    for (let i = 0; i < large.length; i++) large[i] = i & 0xff;
    const b64 = bytesToBase64(large);
    expect(base64ToBytes(b64)).toEqual(large);

    // Rechazo de Base64 maleable o con padding no canónico
    expect(() => base64ToBytes('YQ')).toThrow();
    expect(() => base64ToBytes('YQ==\n')).toThrow();
    expect(() => base64ToBytes('YR==')).toThrow(); // bits de relleno no nulos
    expect(() => base64ToBytes('YWJ=')).toThrow(); // bits de relleno no nulos

    // UTF-8 estricto (fatal: true)
    expect(() => bytesToUtf8(new Uint8Array([0xff, 0xfe]))).toThrow();

    // __proto__ en canonicalJsonStringify sin contaminar Object.prototype
    const parsedProto = JSON.parse('{"__proto__":{"polluted":true},"a":1}') as Record<string, unknown>;
    const canonical = canonicalJsonStringify(parsedProto);
    expect(canonical).toBe('{"__proto__":{"polluted":true},"a":1}');
    expect(({} as { polluted?: boolean }).polluted).toBeUndefined();

    // AES-GCM rechaza IV != 12 bytes, ciphertext < 16 bytes y AAD vacío
    const key = new Uint8Array(32).fill(7);
    await expect(encryptAes256Gcm(key, utf8ToBytes('hola'), '')).rejects.toThrow(/AAD/);
    const validBlob = await encryptAes256Gcm(key, utf8ToBytes('hola'), 'aad-1');
    await expect(
      decryptAes256Gcm(key, { iv: bytesToBase64(new Uint8Array(16)), ciphertext: validBlob.ciphertext }, 'aad-1'),
    ).rejects.toThrow(/96 bits/);
    await expect(
      decryptAes256Gcm(key, { iv: validBlob.iv, ciphertext: bytesToBase64(new Uint8Array(8)) }, 'aad-1'),
    ).rejects.toThrow(/truncado/);
  });

  it('validates canonicalizeOrigin against scheme spoofing and embedded credentials, and validates KDF/header invariants', async () => {
    expect(canonicalizeOrigin('github.com')).toBe('https://github.com');
    expect(canonicalizeOrigin('localhost:3000')).toBe('https://localhost:3000');
    expect(canonicalizeOrigin('http://127.0.0.1:8080/login')).toBe('http://127.0.0.1:8080');
    expect(() => canonicalizeOrigin('javascript:1234@evil.com')).toThrow();
    expect(() => canonicalizeOrigin('data:text/html,@evil.com')).toThrow();
    expect(() => canonicalizeOrigin('https://user:pass@evil.com')).toThrow();
    expect(() => canonicalizeOrigin('null')).toThrow();

    await expect(
      deriveMasterWrappingKey('Password-Valid-123', generateMasterSalt(), { m: 16 }),
    ).rejects.toThrow(/fuera de rango/);

    const { vault, sessionKeys } = await createNewVault('Header-Check-Master-2026!', TEST_KDF);
    const badVersion = structuredClone(vault) as unknown as { header: { version: number } };
    badVersion.header.version = 99;
    expect(verifyVaultIntegrity(badVersion as typeof vault)).toBe(false);

    await expect(
      sealCredentialEntry(sessionKeys, {
        id: 'bad|id',
        portalName: 'Test',
        origin: 'https://test.example.com',
        loginUrl: 'https://test.example.com',
        username: 'u',
        password: 'p',
        autoFillPreferred: false,
      }),
    ).rejects.toThrow();

    const sealed = await sealCredentialEntry(sessionKeys, {
      id: 'cred-user-check',
      portalName: 'Test',
      origin: 'https://test.example.com',
      loginUrl: 'https://test.example.com',
      username: 'alice',
      password: 'Secret#Password1',
      autoFillPreferred: false,
    });
    const mismatchedUser = { ...sealed, username: 'bob' };
    await expect(unsealCredentialEntry(sessionKeys, mismatchedUser)).rejects.toThrow(/usuario/);
  });
});
