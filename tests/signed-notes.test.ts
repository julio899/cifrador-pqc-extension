import { afterEach, describe, expect, it, vi } from 'vitest';
import { createNewVault } from '../src/crypto/vault-envelope.js';
import {
  formatArmoredSignedMessage,
  sealSignedNoteEntry,
  unsealSignedNoteEntry,
  verifySignedMessageInput,
} from '../src/crypto/signed-notes.js';
import {
  downloadArmoredSignedNote,
  downloadJsonSignedNote,
} from '../src/ui/note-io.js';

const TEST_KDF = { m: 1024, t: 1, p: 1, pbkdf2Iterations: 1000 };

describe('Notas Cifradas ML-KEM-1024 y Firma Digital ML-DSA-87', () => {
  afterEach(() => {
    vi.useRealTimers();
    vi.restoreAllMocks();
    vi.unstubAllGlobals();
  });

  it('cifra y firma una nota, la descifra verificando ML-DSA-87 y protege el título mediante AAD', async () => {
    const { sessionKeys } = await createNewVault('Notes-Master-Key-2026!', TEST_KDF);
    const sealed = await sealSignedNoteEntry(sessionKeys, {
      id: 'note-1',
      title: 'Llave de recuperación',
      content: 'alpha bravo charlie delta\nlinea dos secreta',
      category: 'seed',
      pinned: true,
    });

    // Ni contenido ni hashes/firmas del mensaje quedan expuestos en claro
    const serialized = JSON.stringify(sealed);
    expect(serialized).not.toContain('alpha bravo charlie delta');

    const revealed = await unsealSignedNoteEntry(sessionKeys, sealed);
    expect(revealed.title).toBe('Llave de recuperación');
    expect(revealed.content).toBe('alpha bravo charlie delta\nlinea dos secreta');
    expect(revealed.signatureValid).toBe(true);
    expect(revealed.signedEnvelope.algorithm).toBe('ML-DSA-87-SHA512');

    // Alterar el título rompe el AAD de AES-256-GCM
    const swappedTitle = { ...sealed, title: 'Título manipulado' };
    await expect(unsealSignedNoteEntry(sessionKeys, swappedTitle)).rejects.toThrow();
  });

  it('verifica mensajes firmados en formato blindado y JSON distinguiendo bóveda propia y externa', async () => {
    const own = await createNewVault('Own-Vault-Master-2026!', TEST_KDF);
    const other = await createNewVault('Other-Vault-Master-2026!', TEST_KDF);

    const sealed = await sealSignedNoteEntry(own.sessionKeys, {
      id: 'note-msg',
      title: 'Autorización Despliegue',
      content: 'Apruebo release v2.4.0\nChecksum: 99ab00ef',
      category: 'signed-message',
      pinned: false,
    });
    const revealed = await unsealSignedNoteEntry(own.sessionKeys, sealed);
    const armored = formatArmoredSignedMessage(revealed.signedEnvelope);
    const jsonEnvelope = JSON.stringify(revealed.signedEnvelope, null, 2);

    const ownCheckArmored = verifySignedMessageInput(armored, own.sessionKeys.mlDsaPk);
    expect(ownCheckArmored.valid).toBe(true);
    expect(ownCheckArmored.trustedOwnVault).toBe(true);
    expect(ownCheckArmored.title).toBe('Autorización Despliegue');
    expect(ownCheckArmored.content).toBe('Apruebo release v2.4.0\nChecksum: 99ab00ef');

    const externalCheckJson = verifySignedMessageInput(jsonEnvelope, other.sessionKeys.mlDsaPk);
    expect(externalCheckJson.valid).toBe(true);
    expect(externalCheckJson.trustedOwnVault).toBe(false);
  });

  it('rechaza cualquier alteración de 1 carácter en cuerpo, título o firma ML-DSA-87', async () => {
    const { sessionKeys } = await createNewVault('Tamper-Notes-Master-2026!', TEST_KDF);
    const sealed = await sealSignedNoteEntry(sessionKeys, {
      id: 'note-tamper',
      title: 'Contrato #101',
      content: 'Monto acordado: 5000 USD',
      category: 'signed-message',
      pinned: false,
    });
    const revealed = await unsealSignedNoteEntry(sessionKeys, sealed);
    const armored = formatArmoredSignedMessage(revealed.signedEnvelope);

    const alteredBody = armored.replace('5000 USD', '5001 USD');
    const bodyRes = verifySignedMessageInput(alteredBody, sessionKeys.mlDsaPk);
    expect(bodyRes.valid).toBe(false);

    const alteredTitle = armored.replace('Title: Contrato #101', 'Title: Contrato #102');
    const titleRes = verifySignedMessageInput(alteredTitle, sessionKeys.mlDsaPk);
    expect(titleRes.valid).toBe(false);

    const alteredJsonSig = structuredClone(revealed.signedEnvelope);
    alteredJsonSig.signatureMlDsa87 =
      (alteredJsonSig.signatureMlDsa87.startsWith('A') ? 'B' : 'A') +
      alteredJsonSig.signatureMlDsa87.slice(1);
    const sigRes = verifySignedMessageInput(JSON.stringify(alteredJsonSig), sessionKeys.mlDsaPk);
    expect(sigRes.valid).toBe(false);
  });

  it('descarga comprobantes firmados .txt y .pqc-note.json con revocación diferida de URL', async () => {
    vi.useFakeTimers();

    const { sessionKeys } = await createNewVault('Download-Note-Master-2026!', TEST_KDF);
    const sealed = await sealSignedNoteEntry(sessionKeys, {
      id: 'note-dl',
      title: 'Nota Exportable Ágil',
      content: 'Contenido verificable ML-DSA-87',
      category: 'signed-message',
      pinned: false,
    });
    const revealed = await unsealSignedNoteEntry(sessionKeys, sealed);

    const blobs: Blob[] = [];
    const createObjectURL = vi.fn((blob: Blob) => {
      blobs.push(blob);
      return `blob:aegis-note/${blobs.length}`;
    });
    const revokeObjectURL = vi.fn();
    const anchorMock = {
      href: '',
      download: '',
      style: { display: '' },
      click: vi.fn(),
      remove: vi.fn(),
    };

    vi.stubGlobal('URL', { createObjectURL, revokeObjectURL });
    vi.stubGlobal('document', {
      createElement: vi.fn(() => anchorMock),
      body: { appendChild: vi.fn() },
    });
    vi.stubGlobal('window', {
      setTimeout: vi.fn((fn: () => void, ms?: number) => globalThis.setTimeout(fn, ms)),
    });

    const txtFile = downloadArmoredSignedNote(revealed.signedEnvelope, 30_000);
    expect(txtFile).toMatch(/^aegis-signed-note-nota-exportable-agil-\d{4}-\d{2}-\d{2}\.txt$/);
    const txtCheck = verifySignedMessageInput(await blobs[0]!.text(), sessionKeys.mlDsaPk);
    expect(txtCheck.valid).toBe(true);

    const jsonFile = downloadJsonSignedNote(revealed.signedEnvelope, 30_000);
    expect(jsonFile).toMatch(
      /^aegis-signed-note-nota-exportable-agil-\d{4}-\d{2}-\d{2}\.pqc-note\.json$/,
    );
    const jsonCheck = verifySignedMessageInput(await blobs[1]!.text(), sessionKeys.mlDsaPk);
    expect(jsonCheck.valid).toBe(true);

    expect(revokeObjectURL).not.toHaveBeenCalled();
    vi.advanceTimersByTime(30_000);
    expect(revokeObjectURL).toHaveBeenCalledTimes(2);
  });

  it('rechaza sin lanzar excepciones timestamps fuera de rango, cabeceras duplicadas/desconocidas, __proto__ y delimitadores AAD ambiguos', async () => {
    const { sessionKeys } = await createNewVault('Hardening-Notes-Master-2026!', TEST_KDF);
    const sealed = await sealSignedNoteEntry(sessionKeys, {
      id: 'note-hardening',
      title: 'Nota Segura',
      content: 'Contenido íntegro',
      category: 'signed-message',
      pinned: false,
    });
    const revealed = await unsealSignedNoteEntry(sessionKeys, sealed);
    const armored = formatArmoredSignedMessage(revealed.signedEnvelope);

    // 1. Timestamp fuera de rango ECMAScript Date (1e20) no debe lanzar RangeError
    const badEnv = structuredClone(revealed.signedEnvelope);
    badEnv.payload.signedAt = 1e20;
    expect(() => formatArmoredSignedMessage(badEnv)).toThrow(/Marca de tiempo/);
    const badJsonRes = verifySignedMessageInput(JSON.stringify(badEnv), sessionKeys.mlDsaPk);
    expect(badJsonRes.valid).toBe(false);

    // Armored con signedAt=1e20 en bloque JSON interno
    const sigMarker = '-----BEGIN AEGIS PQC SIGNATURE-----\n';
    const endMarker = '\n-----END AEGIS PQC SIGNED MESSAGE-----';
    const startIdx = armored.indexOf(sigMarker) + sigMarker.length;
    const endIdx = armored.lastIndexOf(endMarker);
    const rawMeta = JSON.parse(
      new TextDecoder().decode(
        Uint8Array.from(atob(armored.slice(startIdx, endIdx).replace(/\s+/g, '')), (c) =>
          c.charCodeAt(0),
        ),
      ),
    ) as Record<string, unknown>;
    rawMeta.signedAt = 1e20;
    const tamperedB64 = btoa(JSON.stringify(rawMeta));
    const armoredBadTs = armored.slice(0, startIdx) + tamperedB64 + armored.slice(endIdx);
    expect(verifySignedMessageInput(armoredBadTs, sessionKeys.mlDsaPk).valid).toBe(false);

    // 2. Cabeceras duplicadas o desconocidas en bloque blindado
    const dupHeaderArmored = armored.replace('Title: Nota Segura', 'Title: Título Falso\nTitle: Nota Segura');
    const dupRes = verifySignedMessageInput(dupHeaderArmored, sessionKeys.mlDsaPk);
    expect(dupRes.valid).toBe(false);

    const extraHeaderArmored = armored.replace('Title: Nota Segura', 'X-Spoof: Evil\nTitle: Nota Segura');
    expect(verifySignedMessageInput(extraHeaderArmored, sessionKeys.mlDsaPk).valid).toBe(false);

    // 3. __proto__ en JSON de entrada
    const protoJson = JSON.stringify(revealed.signedEnvelope).replace(
      '{"format":',
      '{"__proto__":{"polluted":true},"format":',
    );
    expect(verifySignedMessageInput(protoJson, sessionKeys.mlDsaPk).valid).toBe(false);

    // 4. Delimitador '|' prohibido en id y rechazo limpio de kemCiphertext corrupto
    await expect(
      sealSignedNoteEntry(sessionKeys, {
        id: 'note|ambiguous',
        title: 'Nota',
        content: 'Texto',
        category: 'general',
        pinned: false,
      }),
    ).rejects.toThrow();

    await expect(
      unsealSignedNoteEntry(sessionKeys, { ...sealed, kemCiphertext: 'not-valid-base64!' }),
    ).rejects.toThrow();
  });
});
