import { isSafeFormForAutofill, isVisibleForAutofill } from './detector.js';

/**
 * Escribe valores en inputs HTML visibles y seguros de forma compatible con React, Vue, Angular y DOM nativo.
 */
export function fillInputElement(input: HTMLInputElement, value: string): boolean {
  if (
    !(input instanceof HTMLInputElement) ||
    !input.isConnected ||
    input.disabled ||
    input.readOnly ||
    input.type === 'hidden'
  ) {
    return false;
  }
  if (!isVisibleForAutofill(input) || !isSafeFormForAutofill(input)) {
    return false;
  }

  const nativeSetter = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value')?.set;
  try {
    input.focus({ preventScroll: true });
  } catch {
    // Ignorar errores de foco en contextos restringidos
  }
  if (nativeSetter) {
    nativeSetter.call(input, value);
  } else {
    input.value = value;
  }
  input.dispatchEvent(new Event('input', { bubbles: true, cancelable: true }));
  input.dispatchEvent(new Event('change', { bubbles: true, cancelable: true }));
  return true;
}
