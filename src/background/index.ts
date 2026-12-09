import type { RpcRequest, RpcResponse } from '../shared/protocol.js';
import { createRpcHandler } from './rpc-handler.js';
import {
  ALARM_NAMES,
  clearSessionKeys,
  enforceTrustedSessionStorage,
  runSerialized,
} from './session-manager.js';

const handleRpc = createRpcHandler();

enforceTrustedSessionStorage().catch(() => {});

chrome.runtime.onInstalled.addListener(() => {
  enforceTrustedSessionStorage().catch(() => {});
});

chrome.runtime.onStartup.addListener(() => {
  enforceTrustedSessionStorage().catch(() => {});
});

chrome.alarms.onAlarm.addListener(async (alarm) => {
  try {
    if (alarm.name === ALARM_NAMES.AUTO_LOCK) {
      await runSerialized(() => clearSessionKeys());
    } else if (alarm.name === ALARM_NAMES.CLIPBOARD_CLEAR) {
      await clearClipboardViaOffscreenOrTabs();
    }
  } catch {
    // Evitar rechazos sin capturar en listeners del Service Worker
  }
});

chrome.idle.onStateChanged.addListener(async (newState) => {
  try {
    if (newState === 'locked') {
      await runSerialized(() => clearSessionKeys());
    }
  } catch {
    // Evitar rechazos sin capturar en listeners del Service Worker
  }
});

async function clearClipboardViaOffscreenOrTabs(): Promise<void> {
  // En MV3, enviamos señal a las páginas de extensión abiertas (si las hay) para limpiar portapapeles
  try {
    await chrome.runtime.sendMessage({ type: 'INTERNAL_CLEAR_CLIPBOARD' });
  } catch {
    // No hay popup/options abierto; ignorar silenciosamente
  }
}

chrome.runtime.onMessage.addListener((message: RpcRequest, sender, sendResponse) => {
  handleRpc(message, sender)
    .then((res) => sendResponse(res))
    .catch((err: unknown) => {
      const errorMsg = err instanceof Error ? err.message : 'Error interno inesperado';
      sendResponse({ ok: false, error: errorMsg } satisfies RpcResponse);
    });
  return true;
});
