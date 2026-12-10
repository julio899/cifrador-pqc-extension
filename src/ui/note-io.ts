import { formatArmoredSignedMessage } from '../crypto/signed-notes.js';
import type { SignedMessageEnvelope } from '../shared/types.js';

export function slugifyNoteTitle(title: string): string {
  const slug = String(title ?? '')
    .normalize('NFD')
    .replace(/[\u0300-\u036f]/g, '')
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-+|-+$/g, '')
    .slice(0, 36)
    .replace(/-+$/g, '');
  return slug || 'nota';
}

function safeIsoDatePrefix(timestamp: number): string {
  if (typeof timestamp === 'number' && Number.isFinite(timestamp)) {
    const date = new Date(timestamp);
    if (Number.isFinite(date.getTime())) {
      return date.toISOString().slice(0, 10);
    }
  }
  return new Date().toISOString().slice(0, 10);
}

function triggerBlobDownload(
  content: string,
  mimeType: string,
  filename: string,
  revokeDelayMs = 30_000,
): string {
  const blob = new Blob([content], { type: mimeType });
  const url = URL.createObjectURL(blob);
  const anchor = document.createElement('a');
  anchor.href = url;
  anchor.download = filename;
  anchor.style.display = 'none';
  document.body.appendChild(anchor);
  anchor.click();
  anchor.remove();
  window.setTimeout(() => {
    URL.revokeObjectURL(url);
  }, revokeDelayMs);
  return filename;
}

export function downloadArmoredSignedNote(
  envelope: SignedMessageEnvelope,
  revokeDelayMs = 30_000,
): string {
  const dateStr = safeIsoDatePrefix(envelope.payload.signedAt);
  const filename = `aegis-signed-note-${slugifyNoteTitle(envelope.payload.title)}-${dateStr}.txt`;
  return triggerBlobDownload(
    formatArmoredSignedMessage(envelope),
    'text/plain;charset=utf-8',
    filename,
    revokeDelayMs,
  );
}

export function downloadJsonSignedNote(
  envelope: SignedMessageEnvelope,
  revokeDelayMs = 30_000,
): string {
  const dateStr = safeIsoDatePrefix(envelope.payload.signedAt);
  const filename = `aegis-signed-note-${slugifyNoteTitle(envelope.payload.title)}-${dateStr}.pqc-note.json`;
  return triggerBlobDownload(
    JSON.stringify(envelope, null, 2),
    'application/json',
    filename,
    revokeDelayMs,
  );
}
