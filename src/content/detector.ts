/**
 * Valida que un input no sea un "honeypot" invisible inyectado para robar credenciales.
 */
export function isVisibleForAutofill(input: HTMLInputElement): boolean {
  if (input.disabled || input.readOnly) {
    return false;
  }
  if (input.getAttribute('aria-hidden') === 'true') {
    return false;
  }
  const style = window.getComputedStyle(input);
  if (
    style.display === 'none' ||
    style.visibility === 'hidden' ||
    Number.parseFloat(style.opacity || '1') <= 0.05
  ) {
    return false;
  }
  const rect = input.getBoundingClientRect();
  if (rect.width < 40 || rect.height < 16) {
    return false;
  }
  return true;
}

/**
 * Encuentra el campo de usuario/correo asociado al input de contraseña.
 */
export function findAssociatedUsernameInput(passwordInput: HTMLInputElement): HTMLInputElement | null {
  const scope: ParentNode = passwordInput.form ?? passwordInput.closest('section, main, div') ?? document;
  const candidates = Array.from(
    scope.querySelectorAll<HTMLInputElement>(
      'input[type="email"], input[type="text"], input[type="tel"], input:not([type])',
    ),
  ).filter((el) => el !== passwordInput && isVisibleForAutofill(el));

  if (candidates.length === 0) return null;

  const passwordRect = passwordInput.getBoundingClientRect();
  const scored = candidates.map((el) => {
    let score = 0;
    const attrs = `${el.name} ${el.id} ${el.autocomplete} ${el.placeholder}`.toLowerCase();
    if (el.type === 'email' || attrs.includes('email') || attrs.includes('user') || attrs.includes('login')) {
      score += 5;
    }
    if (attrs.includes('search') || attrs.includes('otp') || attrs.includes('code')) {
      score -= 10;
    }
    const rect = el.getBoundingClientRect();
    if (rect.top <= passwordRect.top) {
      score += 2;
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
