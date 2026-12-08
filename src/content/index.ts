import { isSupportedLanguage, translate } from '../shared/i18n.js';
import type { RpcRequest, RpcResponse } from '../shared/protocol.js';
import type { AppLanguage } from '../shared/types.js';
import {
  findAssociatedUsernameInput,
  findPasswordInputs,
  isVisibleForAutofill,
} from './detector.js';
import { fillInputElement } from './filler.js';
import { AegisShadowOverlay } from './overlay.js';

const instrumentedInputs = new WeakSet<HTMLInputElement>();
const autoFilledInputs = new WeakSet<HTMLInputElement>();
let overlay: AegisShadowOverlay | null = null;

function getOverlay(): AegisShadowOverlay {
  if (!overlay) {
    overlay = new AegisShadowOverlay();
  }
  return overlay;
}

async function sendRpc(message: RpcRequest): Promise<RpcResponse> {
  return chrome.runtime.sendMessage(message) as Promise<RpcResponse>;
}

async function performFill(passwordInput: HTMLInputElement, accountId?: string): Promise<void> {
  if (!isVisibleForAutofill(passwordInput)) {
    return;
  }
  const res = await sendRpc({ type: 'CONTENT_REQUEST_FILL', id: accountId });
  if (!res.ok || !('filled' in res)) {
    return;
  }
  const usernameInput = findAssociatedUsernameInput(passwordInput);
  if (usernameInput) {
    fillInputElement(usernameInput, res.filled.username);
  }
  const ui = getOverlay();
  fillInputElement(passwordInput, res.filled.password);
  ui.showToast(
    translate(ui.getLanguage(), 'overlay.filledToast', { portal: res.filled.portalName }),
  );
}

async function instrumentPasswordField(passwordInput: HTMLInputElement): Promise<void> {
  if (instrumentedInputs.has(passwordInput)) return;
  instrumentedInputs.add(passwordInput);

  const queryRes = await sendRpc({ type: 'CONTENT_QUERY_PORTAL' });
  if (!queryRes.ok || !('portalState' in queryRes)) return;
  const state = queryRes.portalState;

  const ui = getOverlay();
  ui.setLanguage(state.language);
  ui.attachBadgeToInput(passwordInput, async () => {
    const latest = await sendRpc({ type: 'CONTENT_QUERY_PORTAL' });
    if (!latest.ok || !('portalState' in latest)) return;
    ui.setLanguage(latest.portalState.language);
    ui.showAccountSelector(
      passwordInput,
      latest.portalState.unlocked,
      latest.portalState.accounts,
      async (accountId) => {
        await performFill(passwordInput, accountId);
      },
    );
  });

  // Ejecución automática segura cuando Modo Auto está activo y el campo es legítimo
  if (
    state.autoFillAllowed &&
    !autoFilledInputs.has(passwordInput) &&
    isVisibleForAutofill(passwordInput) &&
    !passwordInput.value
  ) {
    autoFilledInputs.add(passwordInput);
    await performFill(passwordInput);
  }

  // Oferta de guardado al enviar formulario nuevo
  const form = passwordInput.form;
  if (form && !form.dataset.aegisHooked) {
    form.dataset.aegisHooked = '1';
    form.addEventListener('submit', async () => {
      const password = passwordInput.value;
      if (!password) return;
      const usernameInput = findAssociatedUsernameInput(passwordInput);
      const username = usernameInput?.value?.trim() || '';
      const latest = await sendRpc({ type: 'CONTENT_QUERY_PORTAL' });
      if (!latest.ok || !('portalState' in latest)) return;
      const ps = latest.portalState;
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
          if (!saveRes.ok) {
            throw new Error(saveRes.error || translate(ui.getLanguage(), 'overlay.errSaveFallback'));
          }
        });
      }
    });
  }
}

async function scanDocument(): Promise<void> {
  const inputs = findPasswordInputs(document);
  for (const input of inputs) {
    await instrumentPasswordField(input);
  }
}

chrome.runtime.onMessage.addListener(
  (msg: {
    type?: string;
    username?: string;
    password?: string;
    portalName?: string;
    language?: AppLanguage;
  }) => {
    if (msg?.type === 'AEGIS_INJECT_FROM_POPUP' && typeof msg.password === 'string') {
      const ui = getOverlay();
      if (isSupportedLanguage(msg.language)) {
        ui.setLanguage(msg.language);
      }
      const visiblePwd = findPasswordInputs(document).find((el) => isVisibleForAutofill(el));
      if (visiblePwd) {
        const userEl = findAssociatedUsernameInput(visiblePwd);
        if (userEl && msg.username) {
          fillInputElement(userEl, msg.username);
        }
        fillInputElement(visiblePwd, msg.password);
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
  if (areaName === 'local' && 'aegis_settings_v1' in changes && overlay) {
    const nextSettings = changes.aegis_settings_v1?.newValue as { language?: unknown } | undefined;
    if (isSupportedLanguage(nextSettings?.language)) {
      overlay.setLanguage(nextSettings.language);
    }
  }
});

scanDocument().catch(() => {});

const observer = new MutationObserver(() => {
  scanDocument().catch(() => {});
});
observer.observe(document.documentElement, {
  childList: true,
  subtree: true,
});
