export interface OriginVerificationResult {
  allowed: boolean;
  origin: string | null;
  reason?: string;
  isHttps: boolean;
  isLocalhost: boolean;
}

interface ParsedHttpOrigin {
  origin: string;
  isHttps: boolean;
  isLocalhost: boolean;
}

/**
 * Analiza estrictamente una URL completa con esquema `http:` o `https:` sin
 * anteponer esquemas implícitos ni aceptar credenciales embebidas ni orígenes opacos.
 */
export function parseStrictHttpOrigin(rawValue: string): ParsedHttpOrigin | null {
  const trimmed = rawValue.trim();
  if (!trimmed) {
    return null;
  }
  try {
    const parsed = new URL(trimmed);
    if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') {
      return null;
    }
    if (parsed.username || parsed.password) {
      return null;
    }
    const origin = parsed.origin.toLowerCase();
    if (!origin || origin === 'null') {
      return null;
    }
    return {
      origin,
      isHttps: parsed.protocol === 'https:',
      isLocalhost: isLoopbackHost(parsed.hostname),
    };
  } catch {
    return null;
  }
}

/**
 * Verifica el origen real del remitente utilizando exclusivamente metadatos
 * confiables entregados por Chrome (`sender.tab.url`, `sender.url`, `sender.origin`, `sender.frameId`).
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

  const parsedTab = parseStrictHttpOrigin(rawTabUrl);
  if (!parsedTab) {
    return {
      allowed: false,
      origin: null,
      reason: 'Protocolo o URL de pestaña no soportado',
      isHttps: false,
      isLocalhost: false,
    };
  }

  // Bloqueo estricto de subframes (`frameId !== 0` o ausente) acorde con `all_frames: false`
  if (sender.frameId !== 0) {
    return {
      allowed: false,
      origin: parsedTab.origin,
      reason: 'Bloqueado en iframe de origen cruzado',
      isHttps: parsedTab.isHttps,
      isLocalhost: parsedTab.isLocalhost,
    };
  }

  if (sender.origin !== undefined) {
    const parsedSenderOrigin = parseStrictHttpOrigin(sender.origin);
    if (!parsedSenderOrigin || parsedSenderOrigin.origin !== parsedTab.origin) {
      return {
        allowed: false,
        origin: parsedTab.origin,
        reason: 'Discrepancia entre sender.origin y tab.url',
        isHttps: parsedTab.isHttps,
        isLocalhost: parsedTab.isLocalhost,
      };
    }
  }

  if (sender.url !== undefined) {
    const parsedSenderUrl = parseStrictHttpOrigin(sender.url);
    if (!parsedSenderUrl || parsedSenderUrl.origin !== parsedTab.origin) {
      return {
        allowed: false,
        origin: parsedTab.origin,
        reason: 'Discrepancia entre sender.origin y tab.url',
        isHttps: parsedTab.isHttps,
        isLocalhost: parsedTab.isLocalhost,
      };
    }
  }

  const isExcluded = excludedOrigins.some((entry) => {
    const normalized = parseStrictHttpOrigin(entry);
    return normalized ? normalized.origin === parsedTab.origin : entry === parsedTab.origin;
  });
  if (isExcluded) {
    return {
      allowed: false,
      origin: parsedTab.origin,
      reason: 'Origen excluido por el usuario',
      isHttps: parsedTab.isHttps,
      isLocalhost: parsedTab.isLocalhost,
    };
  }

  if (strictHttpsAutoFill && !parsedTab.isHttps && !parsedTab.isLocalhost) {
    return {
      allowed: true, // Se permite listado/selección manual, pero no Modo Auto sin HTTPS
      origin: parsedTab.origin,
      reason: 'HTTPS requerido para Modo Auto',
      isHttps: parsedTab.isHttps,
      isLocalhost: parsedTab.isLocalhost,
    };
  }

  return {
    allowed: true,
    origin: parsedTab.origin,
    isHttps: parsedTab.isHttps,
    isLocalhost: parsedTab.isLocalhost,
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
