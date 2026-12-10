import { isSupportedLanguage, translate, translateSystemMessage } from '../shared/i18n.js';
import type { PortalMatchAccount, RpcRequest, RpcResponse } from '../shared/protocol.js';
import type { AppLanguage } from '../shared/types.js';
import {
  findAssociatedUsernameInput,
  findPasswordInputs,
  isSafeFormForAutofill,
  isVisibleForAutofill,
} from './detector.js';
import { fillInputElement } from './filler.js';
import { AegisShadowOverlay } from './overlay.js';

interface PortalStateSnapshot {
  unlocked: boolean;
  autoFillAllowed: boolean;
  promptSaveCredentials: boolean;
  origin: string;
  language: AppLanguage;
  accounts: PortalMatchAccount[];
}

const instrumentedInputs = new WeakSet<HTMLInputElement>();
const inFlightInputs = new WeakSet<HTMLInputElement>();
const autoFilledInputs = new WeakSet<HTMLInputElement>();
const hookedForms = new WeakSet<HTMLFormElement>();
const badgeCleanups = new Map<HTMLInputElement, () => void>();

let overlay: AegisShadowOverlay | null = null;
let destroyed = false;
let isScanning = false;
let rescanQueued = false;
let scanTimer: number | null = null;

function isExtensionContextValid(): boolean {
  return !destroyed && typeof chrome !== 'undefined' && Boolean(chrome.runtime?.id);
}

function teardown(): void {
  if (destroyed) return;
  destroyed = true;
  if (scanTimer !== null) {
    window.clearTimeout(scanTimer);
    scanTimer = null;
  }
  observer.disconnect();
  for (const cleanup of badgeCleanups.values()) {
    cleanup();
  }
  badgeCleanups.clear();
  overlay?.destroy();
  overlay = null;
}

function getOverlay(): AegisShadowOverlay {
  if (!overlay) {
    overlay = new AegisShadowOverlay();
  }
  return overlay;
}

async function sendRpc(message: RpcRequest): Promise<RpcResponse | null> {
  if (!isExtensionContextValid()) {
    teardown();
    return null;
  }
  try {
    return (await chrome.runtime.sendMessage(message)) as RpcResponse;
  } catch (err) {
    if (
      !isExtensionContextValid() ||
      (err instanceof Error && err.message.includes('Extension context invalidated'))
    ) {
      teardown();
    }
    return null;
  }
}

function pruneDisconnectedBadges(): void {
  for (const [input, cleanup] of badgeCleanups.entries()) {
    if (!input.isConnected) {
      cleanup();
      badgeCleanups.delete(input);
      instrumentedInputs.delete(input);
    }
  }
}

async function performFill(
  passwordInput: HTMLInputElement,
  accountId?: string,
  isManual = false,
): Promise<void> {
  if (
    !isExtensionContextValid() ||
    !isVisibleForAutofill(passwordInput) ||
    !isSafeFormForAutofill(passwordInput)
  ) {
    return;
  }
  const res = await sendRpc({ type: 'CONTENT_REQUEST_FILL', id: accountId });
  if (!res || !res.ok || !('filled' in res)) {
    if (isManual && res && !res.ok && res.error && isExtensionContextValid()) {
      const ui = getOverlay();
      ui.showToast(translateSystemMessage(res.error, ui.getLanguage()), true);
    }
    return;
  }

  // Revalidar visibilidad y seguridad del formulario tras la llamada RPC asíncrona
  if (
    !isExtensionContextValid() ||
    !isVisibleForAutofill(passwordInput) ||
    !isSafeFormForAutofill(passwordInput)
  ) {
    return;
  }

  const usernameInput = findAssociatedUsernameInput(passwordInput);
  if (usernameInput) {
    fillInputElement(usernameInput, res.filled.username);
  }
  if (!fillInputElement(passwordInput, res.filled.password)) {
    return;
  }

  const ui = getOverlay();
  ui.showToast(
    translate(ui.getLanguage(), 'overlay.filledToast', { portal: res.filled.portalName }),
  );
}

function hookFormSubmit(form: HTMLFormElement, fallbackPasswordInput: HTMLInputElement): void {
  if (hookedForms.has(form)) return;
  hookedForms.add(form);

  form.addEventListener('submit', async () => {
    if (!isExtensionContextValid()) return;
    const activePwd =
      findPasswordInputs(form).find((el) => el.value.length > 0 && isVisibleForAutofill(el)) ??
      fallbackPasswordInput;
    const password = activePwd.value;
    if (!password) return;

    const usernameInput = findAssociatedUsernameInput(activePwd);
    const username = usernameInput?.value?.trim() || '';

    try {
      const latest = await sendRpc({ type: 'CONTENT_QUERY_PORTAL' });
      if (!isExtensionContextValid() || !latest || !latest.ok || !('portalState' in latest)) {
        return;
      }
      const ps = latest.portalState;
      const ui = getOverlay();
      ui.setLanguage(ps.language);
      if (!ps.unlocked || !ps.promptSaveCredentials) return;

      const alreadyStored = ps.accounts.some((acc) => acc.username === username);
      if (!alreadyStored) {
        ui.showSaveOfferBanner(username, ps.origin, async () => {
          const saveRes = await sendRpc({
            type: 'CONTENT_OFFER_SAVE',
            username,
            password,
            portalName: document.title || undefined,
          });
          if (!saveRes) {
            throw new Error(translate(ui.getLanguage(), 'overlay.errSaveFallback'));
          }
          if (!saveRes.ok) {
            throw new Error(saveRes.error || translate(ui.getLanguage(), 'overlay.errSaveFallback'));
          }
        });
      }
    } catch {
      // No propagar rechazos no controlados hacia la página anfitriona
    }
  });
}

async function instrumentPasswordField(
  passwordInput: HTMLInputElement,
  state: PortalStateSnapshot,
): Promise<void> {
  if (!isExtensionContextValid() || !passwordInput.isConnected) return;
  if (instrumentedInputs.has(passwordInput) || inFlightInputs.has(passwordInput)) return;

  inFlightInputs.add(passwordInput);
  try {
    const ui = getOverlay();
    ui.setLanguage(state.language);
    const cleanup = ui.attachBadgeToInput(passwordInput, async () => {
      if (!isExtensionContextValid() || !passwordInput.isConnected || !isVisibleForAutofill(passwordInput)) {
        return;
      }
      try {
        const latest = await sendRpc({ type: 'CONTENT_QUERY_PORTAL' });
        if (
          !isExtensionContextValid() ||
          !latest ||
          !latest.ok ||
          !('portalState' in latest) ||
          !passwordInput.isConnected ||
          !isVisibleForAutofill(passwordInput)
        ) {
          return;
        }
        ui.setLanguage(latest.portalState.language);
        ui.showAccountSelector(
          passwordInput,
          latest.portalState.unlocked,
          latest.portalState.accounts,
          async (accountId) => {
            await performFill(passwordInput, accountId, true);
          },
        );
      } catch {
        // Ignorar errores si la extensión se recargó durante la interacción
      }
    });

    badgeCleanups.set(passwordInput, cleanup);
    instrumentedInputs.add(passwordInput);

    // Ejecución automática segura cuando Modo Auto está activo y el campo es legítimo
    if (
      state.autoFillAllowed &&
      !autoFilledInputs.has(passwordInput) &&
      passwordInput.autocomplete !== 'new-password' &&
      isVisibleForAutofill(passwordInput) &&
      isSafeFormForAutofill(passwordInput) &&
      !passwordInput.value
    ) {
      autoFilledInputs.add(passwordInput);
      await performFill(passwordInput);
    }

    const form = passwordInput.form;
    if (form) {
      hookFormSubmit(form, passwordInput);
    }
  } finally {
    inFlightInputs.delete(passwordInput);
  }
}

async function scanDocument(): Promise<void> {
  if (!isExtensionContextValid()) {
    teardown();
    return;
  }
  if (isScanning) {
    rescanQueued = true;
    return;
  }

  isScanning = true;
  try {
    pruneDisconnectedBadges();
    const pendingInputs = findPasswordInputs(document).filter(
      (input) => !instrumentedInputs.has(input) && !inFlightInputs.has(input),
    );
    if (pendingInputs.length === 0) {
      return;
    }

    const queryRes = await sendRpc({ type: 'CONTENT_QUERY_PORTAL' });
    if (!isExtensionContextValid() || !queryRes || !queryRes.ok || !('portalState' in queryRes)) {
      return;
    }

    const state = queryRes.portalState;
    for (const input of pendingInputs) {
      if (!isExtensionContextValid()) break;
      await instrumentPasswordField(input, state);
    }
  } finally {
    isScanning = false;
    if (rescanQueued && isExtensionContextValid()) {
      rescanQueued = false;
      scheduleScan();
    }
  }
}

function scheduleScan(): void {
  if (!isExtensionContextValid()) {
    teardown();
    return;
  }
  if (scanTimer !== null) return;
  scanTimer = window.setTimeout(() => {
    scanTimer = null;
    scanDocument().catch(() => {});
  }, 150);
}

function isOwnHostNode(node: Node | null): boolean {
  return (
    node instanceof Element &&
    (node.hasAttribute('data-aegis-pqc-host') || Boolean(node.closest('[data-aegis-pqc-host]')))
  );
}

function mutationMayAffectInputs(mutations: MutationRecord[]): boolean {
  for (const mutation of mutations) {
    if (isOwnHostNode(mutation.target)) {
      continue;
    }
    for (const node of mutation.addedNodes) {
      if (node instanceof Element && !isOwnHostNode(node)) {
        return true;
      }
    }
    for (const node of mutation.removedNodes) {
      if (node instanceof Element && !isOwnHostNode(node)) {
        return true;
      }
    }
  }
  return false;
}

chrome.runtime.onMessage.addListener(
  (
    msg: {
      type?: string;
      username?: string;
      password?: string;
      portalName?: string;
      language?: AppLanguage;
    },
    sender,
  ) => {
    if (!isExtensionContextValid()) return;
    if (sender.id && sender.id !== chrome.runtime.id) return;

    if (msg?.type === 'AEGIS_INJECT_FROM_POPUP' && typeof msg.password === 'string') {
      const ui = getOverlay();
      if (isSupportedLanguage(msg.language)) {
        ui.setLanguage(msg.language);
      }
      const visiblePwd = findPasswordInputs(document).find(
        (el) => isVisibleForAutofill(el) && isSafeFormForAutofill(el),
      );
      if (visiblePwd) {
        const userEl = findAssociatedUsernameInput(visiblePwd);
        if (userEl && msg.username) {
          fillInputElement(userEl, msg.username);
        }
        if (!fillInputElement(visiblePwd, msg.password)) {
          return;
        }
        const lang = ui.getLanguage();
        ui.showToast(
          translate(lang, 'overlay.filledSimpleToast', {
            portal: msg.portalName ?? translate(lang, 'overlay.portalFallback'),
          }),
        );
      }
    }
  },
);

chrome.storage?.onChanged?.addListener((changes, areaName) => {
  if (!isExtensionContextValid()) return;
  if (areaName === 'local' && 'aegis_settings_v1' in changes && overlay) {
    const nextSettings = changes.aegis_settings_v1?.newValue as { language?: unknown } | undefined;
    if (isSupportedLanguage(nextSettings?.language)) {
      overlay.setLanguage(nextSettings.language);
    }
  }
});

const observer = new MutationObserver((mutations) => {
  if (!isExtensionContextValid()) {
    teardown();
    return;
  }
  if (mutationMayAffectInputs(mutations)) {
    scheduleScan();
  }
});

if (document.documentElement) {
  observer.observe(document.documentElement, {
    childList: true,
    subtree: true,
  });
}

scanDocument().catch(() => {});
