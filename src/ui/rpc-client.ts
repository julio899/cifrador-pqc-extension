import { translate } from '../shared/i18n.js';
import type { RpcRequest, RpcResponse } from '../shared/protocol.js';
import type { AppLanguage } from '../shared/types.js';

export class RpcError extends Error {
  readonly lockedUntil?: number;

  constructor(message: string, lockedUntil?: number) {
    super(message);
    this.name = 'RpcError';
    this.lockedUntil = lockedUntil;
  }
}

let inPageClipboardClearTimer: ReturnType<typeof globalThis.setTimeout> | null = null;

function clearInPageClipboardTimer(): void {
  if (inPageClipboardClearTimer !== null) {
    globalThis.clearTimeout(inPageClipboardClearTimer);
    inPageClipboardClearTimer = null;
  }
}

function clearClipboardBestEffort(): void {
  if (typeof navigator !== 'undefined' && typeof navigator.clipboard?.writeText === 'function') {
    navigator.clipboard.writeText('').catch(() => {});
  }
}

export async function callRpc<T extends RpcResponse>(request: RpcRequest): Promise<T> {
  if (typeof chrome === 'undefined' || typeof chrome.runtime?.sendMessage !== 'function') {
    throw new RpcError('Sin respuesta del Service Worker');
  }

  let response: RpcResponse | undefined;
  try {
    response = (await chrome.runtime.sendMessage(request)) as RpcResponse | undefined;
  } catch (err) {
    const lastErrMsg = chrome.runtime.lastError?.message;
    const rawMsg = lastErrMsg || (err instanceof Error ? err.message : '');
    if (
      !rawMsg ||
      rawMsg.includes('Extension context invalidated') ||
      rawMsg.includes('Receiving end does not exist') ||
      rawMsg.includes('message port closed')
    ) {
      throw new RpcError('Sin respuesta del Service Worker');
    }
    throw new RpcError(rawMsg);
  }

  const lastErr = chrome.runtime.lastError;
  if (lastErr?.message) {
    throw new RpcError(lastErr.message);
  }

  if (!response) {
    throw new RpcError('Sin respuesta del Service Worker');
  }
  if (!response.ok) {
    throw new RpcError(response.error || 'Error desconocido', response.lockedUntil);
  }
  return response as T;
}

export async function getActiveTabUrl(): Promise<string | undefined> {
  try {
    if (typeof chrome === 'undefined' || typeof chrome.tabs?.query !== 'function') {
      return undefined;
    }
    const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
    return tab?.url;
  } catch {
    return undefined;
  }
}

export function registerClipboardClearListener(): () => void {
  if (typeof chrome === 'undefined' || !chrome.runtime?.onMessage) {
    return () => {
      clearInPageClipboardTimer();
    };
  }
  const listener = (msg: { type?: string }) => {
    if (msg?.type === 'INTERNAL_CLEAR_CLIPBOARD') {
      clearInPageClipboardTimer();
      clearClipboardBestEffort();
    }
  };
  chrome.runtime.onMessage.addListener(listener);
  return () => {
    clearInPageClipboardTimer();
    chrome.runtime?.onMessage?.removeListener(listener);
  };
}

/**
 * Copia un secreto al portapapeles y programa su limpieza automática según la configuración.
 */
export async function copySecretWithAutoClear(
  secret: string,
  clipboardClearSeconds: number,
  lang: AppLanguage = 'es',
): Promise<string> {
  if (typeof navigator === 'undefined' || typeof navigator.clipboard?.writeText !== 'function') {
    throw new Error('No se pudo copiar al portapapeles');
  }
  await navigator.clipboard.writeText(secret);

  clearInPageClipboardTimer();
  let scheduleError = false;
  try {
    await callRpc({ type: 'CLIPBOARD_SCHEDULE_CLEAR' });
  } catch {
    scheduleError = true;
  }

  if (clipboardClearSeconds > 0) {
    inPageClipboardClearTimer = globalThis.setTimeout(() => {
      inPageClipboardClearTimer = null;
      clearClipboardBestEffort();
    }, clipboardClearSeconds * 1000);
    return scheduleError
      ? translate(lang, 'clipboard.copiedInPageTimer', { seconds: clipboardClearSeconds })
      : translate(lang, 'clipboard.copiedWithTimer', { seconds: clipboardClearSeconds });
  }

  return translate(lang, 'clipboard.copiedPlain');
}
