const CLIP_ZERO_REGEX = /inset\(\s*(?:50%|100%)\b/i;

function isZeroClip(style: CSSStyleDeclaration): boolean {
  if (style.clip === 'rect(0px, 0px, 0px, 0px)' || style.clip === 'rect(0, 0, 0, 0)') {
    return true;
  }
  if (style.clipPath && style.clipPath !== 'none') {
    if (CLIP_ZERO_REGEX.test(style.clipPath) || /^circle\(\s*0(?:px|%|em|rem)?\b/i.test(style.clipPath)) {
      return true;
    }
  }
  return false;
}

function isHiddenByAncestors(input: HTMLInputElement, inputRect: DOMRect): boolean {
  let current: HTMLElement | null = input.parentElement;
  while (current) {
    const style = window.getComputedStyle(current);
    if (
      style.display === 'none' ||
      style.visibility === 'hidden' ||
      style.visibility === 'collapse' ||
      Number.parseFloat(style.opacity || '1') <= 0.05 ||
      isZeroClip(style)
    ) {
      return true;
    }

    if (current !== document.documentElement && current !== document.body) {
      const clipsX = style.overflowX === 'hidden' || style.overflowX === 'clip';
      const clipsY = style.overflowY === 'hidden' || style.overflowY === 'clip';
      if (clipsX || clipsY) {
        const elRect = current.getBoundingClientRect();
        if (clipsX && (elRect.width < 10 || inputRect.right <= elRect.left || inputRect.left >= elRect.right)) {
          return true;
        }
        if (clipsY && (elRect.height < 10 || inputRect.bottom <= elRect.top || inputRect.top >= elRect.bottom)) {
          return true;
        }
      }
    }
    current = current.parentElement;
  }
  return false;
}

/**
 * Valida que un input no sea un "honeypot" invisible inyectado para robar credenciales.
 */
export function isVisibleForAutofill(input: HTMLInputElement): boolean {
  if (!(input instanceof HTMLInputElement) || !input.isConnected) {
    return false;
  }
  if (input.disabled || input.readOnly || input.type === 'hidden') {
    return false;
  }
  if (input.getAttribute('aria-hidden') === 'true' || input.closest('[aria-hidden="true"], [inert]')) {
    return false;
  }
  if (
    typeof input.checkVisibility === 'function' &&
    !input.checkVisibility({ checkOpacity: true, checkVisibilityCSS: true })
  ) {
    return false;
  }
  const style = window.getComputedStyle(input);
  if (
    style.display === 'none' ||
    style.visibility === 'hidden' ||
    style.visibility === 'collapse' ||
    Number.parseFloat(style.opacity || '1') <= 0.05 ||
    isZeroClip(style)
  ) {
    return false;
  }
  const rect = input.getBoundingClientRect();
  if (rect.width < 40 || rect.height < 16) {
    return false;
  }

  // Coordenadas respecto al documento para bloquear honeypots fuera de pantalla (p.ej. left: -9999px)
  // sin rechazar formularios legítimos ubicados debajo del pliegue inicial.
  const docLeft = rect.left + window.scrollX;
  const docTop = rect.top + window.scrollY;
  const docRight = rect.right + window.scrollX;
  const docBottom = rect.bottom + window.scrollY;
  if (docRight <= 0 || docBottom <= 0 || docLeft < -10 || docTop < -10) {
    return false;
  }

  if (isHiddenByAncestors(input, rect)) {
    return false;
  }

  return true;
}

/**
 * Verifica que el formulario asociado no apunte a un action cross-origin o a esquemas peligrosos
 * (p. ej. javascript: / data:) que exfiltren credenciales al enviarse.
 */
export function isSafeFormForAutofill(input: HTMLInputElement): boolean {
  const form = input.form;
  if (!form) {
    return true;
  }
  const rawAction = HTMLFormElement.prototype.getAttribute.call(form, 'action');
  if (rawAction === null || rawAction.trim() === '') {
    return true;
  }
  const trimmed = rawAction.trim();
  if (/^(?:javascript|data|vbscript|blob):/i.test(trimmed)) {
    return false;
  }
  try {
    const resolved = new URL(trimmed, window.location.href);
    if (resolved.protocol !== 'https:' && resolved.protocol !== 'http:') {
      return false;
    }
    return resolved.origin === window.location.origin;
  } catch {
    return false;
  }
}

function collectVisibleUsernameCandidates(scope: ParentNode, passwordInput: HTMLInputElement): HTMLInputElement[] {
  return Array.from(
    scope.querySelectorAll<HTMLInputElement>(
      'input[type="email"], input[type="text"], input[type="tel"], input:not([type])',
    ),
  ).filter((el) => el !== passwordInput && isVisibleForAutofill(el));
}

/**
 * Encuentra el campo de usuario/correo asociado al input de contraseña.
 */
export function findAssociatedUsernameInput(passwordInput: HTMLInputElement): HTMLInputElement | null {
  let candidates: HTMLInputElement[] = [];

  if (passwordInput.form) {
    candidates = collectVisibleUsernameCandidates(passwordInput.form, passwordInput);
  } else {
    const semanticScope = passwordInput.closest('section, main, [role="dialog"], [role="form"]');
    if (semanticScope) {
      candidates = collectVisibleUsernameCandidates(semanticScope, passwordInput);
    }
    if (candidates.length === 0) {
      let ancestor: HTMLElement | null = passwordInput.parentElement;
      for (let depth = 0; depth < 6 && ancestor; depth++) {
        const found = collectVisibleUsernameCandidates(ancestor, passwordInput);
        if (found.length > 0) {
          candidates = found;
          break;
        }
        ancestor = ancestor.parentElement;
      }
    }
    if (candidates.length === 0) {
      candidates = collectVisibleUsernameCandidates(document, passwordInput);
    }
  }

  if (candidates.length === 0) return null;

  const passwordRect = passwordInput.getBoundingClientRect();
  const scored = candidates.map((el) => {
    let score = 0;
    const ariaLabel = el.getAttribute('aria-label') ?? '';
    const attrs = `${el.name} ${el.id} ${el.autocomplete} ${el.placeholder} ${ariaLabel}`.toLowerCase();
    if (el.type === 'email' || attrs.includes('email') || attrs.includes('user') || attrs.includes('login')) {
      score += 5;
    }
    if (
      attrs.includes('search') ||
      attrs.includes('otp') ||
      attrs.includes('code') ||
      el.getAttribute('role') === 'searchbox'
    ) {
      score -= 10;
    }
    const rect = el.getBoundingClientRect();
    if (rect.top <= passwordRect.top) {
      score += 2;
    }
    if (Math.abs(rect.top - passwordRect.top) > 450) {
      score -= 3;
    }
    return { el, score };
  });

  scored.sort((a, b) => b.score - a.score);
  const best = scored[0];
  return best && best.score >= 0 ? best.el : null;
}

export function findPasswordInputs(root: ParentNode = document): HTMLInputElement[] {
  return Array.from(root.querySelectorAll<HTMLInputElement>('input[type="password"]'));
}
