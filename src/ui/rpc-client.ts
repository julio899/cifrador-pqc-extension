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

export async function callRpc<T extends RpcResponse>(request: RpcRequest): Promise<T> {
  const response = (await chrome.runtime.sendMessage(request)) as RpcResponse;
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
    const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
    return tab?.url;
  } catch {
    return undefined;
  }
}

export function registerClipboardClearListener(): () => void {
  const listener = (msg: { type?: string }) => {
    if (msg?.type === 'INTERNAL_CLEAR_CLIPBOARD') {
      navigator.clipboard.writeText('').catch(() => {});
    }
  };
  chrome.runtime.onMessage.addListener(listener);
  return () => chrome.runtime.onMessage.removeListener(listener);
}

/**
 * Copia un secreto al portapapeles y programa su limpieza automática según la configuración.
 */
export async function copySecretWithAutoClear(
  secret: string,
  clipboardClearSeconds: number,
  lang: AppLanguage = 'es',
): Promise<string> {
  await navigator.clipboard.writeText(secret);
  await callRpc({ type: 'CLIPBOARD_SCHEDULE_CLEAR' });
  return clipboardClearSeconds > 0
    ? translate(lang, 'clipboard.copiedWithTimer', { seconds: clipboardClearSeconds })
    : translate(lang, 'clipboard.copiedPlain');
}
