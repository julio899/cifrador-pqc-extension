import { canonicalizeOrigin } from '../crypto/encoding.js';

export interface OriginVerificationResult {
  allowed: boolean;
  origin: string | null;
  reason?: string;
  isHttps: boolean;
  isLocalhost: boolean;
}

/**
 * Verifica el origen real del remitente utilizando exclusivamente metadatos
 * confiables entregados por Chrome (`sender.tab.url`, `sender.origin`, `sender.frameId`).
 */
export function verifyContentSenderOrigin(
  sender: chrome.runtime.MessageSender,
  strictHttpsAutoFill: boolean,
  excludedOrigins: string[],
): OriginVerificationResult {
  const rawTabUrl = sender.tab?.url;
  if (!rawTabUrl) {
    return {
      allowed: false,
      origin: null,
      reason: 'Sin URL de pestaña verificable',
      isHttps: false,
      isLocalhost: false,
    };
  }

  let tabOrigin: string;
  let parsedTab: URL;
  try {
    parsedTab = new URL(rawTabUrl);
    tabOrigin = canonicalizeOrigin(rawTabUrl);
  } catch {
    return {
      allowed: false,
      origin: null,
      reason: 'Protocolo o URL de pestaña no soportado',
      isHttps: false,
      isLocalhost: false,
    };
  }

  // Bloqueo de iframes cross-origin
  if (typeof sender.frameId === 'number' && sender.frameId !== 0) {
    if (!sender.origin || canonicalizeOriginSafe(sender.origin) !== tabOrigin) {
      return {
        allowed: false,
        origin: tabOrigin,
        reason: 'Bloqueado en iframe de origen cruzado',
        isHttps: parsedTab.protocol === 'https:',
        isLocalhost: isLoopbackHost(parsedTab.hostname),
      };
    }
  }

  if (sender.origin) {
    const senderOrigin = canonicalizeOriginSafe(sender.origin);
    if (senderOrigin && senderOrigin !== tabOrigin) {
      return {
        allowed: false,
        origin: tabOrigin,
        reason: 'Discrepancia entre sender.origin y tab.url',
        isHttps: parsedTab.protocol === 'https:',
        isLocalhost: isLoopbackHost(parsedTab.hostname),
      };
    }
  }

  const isHttps = parsedTab.protocol === 'https:';
  const isLocalhost = isLoopbackHost(parsedTab.hostname);

  if (excludedOrigins.includes(tabOrigin)) {
    return {
      allowed: false,
      origin: tabOrigin,
      reason: 'Origen excluido por el usuario',
      isHttps,
      isLocalhost,
    };
  }

  if (strictHttpsAutoFill && !isHttps && !isLocalhost) {
    return {
      allowed: true, // Se permite listado/selección manual, pero no Modo Auto sin HTTPS
      origin: tabOrigin,
      reason: 'HTTPS requerido para Modo Auto',
      isHttps,
      isLocalhost,
    };
  }

  return {
    allowed: true,
    origin: tabOrigin,
    isHttps,
    isLocalhost,
  };
}

export function isAutoFillPermittedForOrigin(
  verification: OriginVerificationResult,
  autoFillEnabled: boolean,
  strictHttpsAutoFill: boolean,
): boolean {
  if (!autoFillEnabled || !verification.allowed || !verification.origin) {
    return false;
  }
  if (strictHttpsAutoFill && !verification.isHttps && !verification.isLocalhost) {
    return false;
  }
  return true;
}

function isLoopbackHost(hostname: string): boolean {
  const h = hostname.toLowerCase();
  return h === 'localhost' || h === '127.0.0.1' || h === '[::1]';
}

function canonicalizeOriginSafe(value: string): string | null {
  try {
    return canonicalizeOrigin(value);
  } catch {
    return null;
  }
}
