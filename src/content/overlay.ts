import {
  detectDefaultLanguage,
  translate,
  translateSystemMessage,
} from '../shared/i18n.js';
import type { PortalMatchAccount } from '../shared/protocol.js';
import type { AppLanguage } from '../shared/types.js';
import aegisSvgRaw from '../../public/Aegis.svg';
import { isVisibleForAutofill } from './detector.js';

const AEGIS_BADGE_SVG = aegisSvgRaw
  .replace(/<\?xml[\s\S]*?\?>/i, '')
  .replace(/<!--[\s\S]*?-->/g, '')
  .replace(/<sodipodi:namedview[\s\S]*?\/>/i, '')
  .trim();

let parsedBadgeSvgTemplate: SVGSVGElement | null | undefined;

function createBadgeSvgElement(): SVGSVGElement {
  if (parsedBadgeSvgTemplate === undefined) {
    try {
      const parser = new DOMParser();
      const doc = parser.parseFromString(AEGIS_BADGE_SVG, 'image/svg+xml');
      const root = doc.documentElement;
      if (
        root &&
        root.tagName.toLowerCase() === 'svg' &&
        !doc.querySelector('parsererror')
      ) {
        root.querySelectorAll('script').forEach((node) => node.remove());
        root.querySelectorAll('*').forEach((el) => {
          for (const attr of Array.from(el.attributes)) {
            if (attr.name.toLowerCase().startsWith('on')) {
              el.removeAttribute(attr.name);
            }
          }
        });
        parsedBadgeSvgTemplate = root as unknown as SVGSVGElement;
      } else {
        parsedBadgeSvgTemplate = null;
      }
    } catch {
      parsedBadgeSvgTemplate = null;
    }
  }

  if (parsedBadgeSvgTemplate) {
    return document.importNode(parsedBadgeSvgTemplate, true);
  }

  const svgNs = 'http://www.w3.org/2000/svg';
  const fallback = document.createElementNS(svgNs, 'svg');
  fallback.setAttribute('viewBox', '0 0 24 24');
  fallback.setAttribute('aria-hidden', 'true');
  const path = document.createElementNS(svgNs, 'path');
  path.setAttribute('fill', 'currentColor');
  path.setAttribute('d', 'M12 2L4 5v6c0 5.2 3.4 9.9 8 11 4.6-1.1 8-5.8 8-11V5l-8-3z');
  fallback.appendChild(path);
  return fallback;
}

const SHADOW_CSS = `
  :host {
    all: initial !important;
    position: fixed !important;
    top: 0 !important;
    left: 0 !important;
    width: 0 !important;
    height: 0 !important;
    overflow: visible !important;
    z-index: 2147483647 !important;
    pointer-events: none !important;
    font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif !important;
  }
  *, *::before, *::after {
    box-sizing: border-box;
  }
  .aegis-badge-btn {
    position: fixed;
    z-index: 2147483645;
    pointer-events: auto;
    width: 24px;
    height: 24px;
    border-radius: 6px;
    border: 1px solid rgba(56, 189, 248, 0.45);
    background: #151e30;
    color: #38BDF8;
    display: flex;
    align-items: center;
    justify-content: center;
    overflow: hidden;
    cursor: pointer;
    box-shadow: 0 2px 8px rgba(0, 0, 0, 0.35);
    padding: 0;
    transition: transform 0.12s ease, border-color 0.12s ease;
  }
  .aegis-badge-btn svg {
    width: 100%;
    height: 100%;
    display: block;
    pointer-events: none;
  }
  .aegis-badge-btn:hover,
  .aegis-badge-btn:focus-visible {
    transform: scale(1.06);
    border-color: #38BDF8;
    outline: 2px solid rgba(56, 189, 248, 0.5);
    outline-offset: 1px;
  }
  .aegis-popover {
    position: fixed;
    z-index: 2147483646;
    pointer-events: auto;
    width: 290px;
    max-width: calc(100vw - 16px);
    background: #0F1520;
    border: 1px solid #232F42;
    border-radius: 10px;
    box-shadow: 0 14px 36px rgba(0, 0, 0, 0.55);
    color: #EEF2F8;
    overflow: hidden;
  }
  .aegis-pop-header {
    display: flex;
    align-items: center;
    justify-content: space-between;
    padding: 9px 12px;
    background: #141B26;
    border-bottom: 1px solid #232F42;
    font-size: 11px;
    font-weight: 600;
    letter-spacing: 0.03em;
    color: #8998AE;
  }
  .aegis-pop-cnsa {
    color: #10B981;
    font-size: 10px;
    font-weight: 700;
  }
  .aegis-account-list {
    max-height: 220px;
    overflow-y: auto;
    padding: 4px;
  }
  .aegis-account-item {
    width: 100%;
    text-align: left;
    background: transparent;
    border: 0;
    border-radius: 7px;
    padding: 8px 10px;
    color: #EEF2F8;
    cursor: pointer;
    display: flex;
    flex-direction: column;
    gap: 2px;
  }
  .aegis-account-item:hover,
  .aegis-account-item:focus-visible {
    background: #1C2636;
    outline: 1px solid rgba(56, 189, 248, 0.55);
    outline-offset: -1px;
  }
  .aegis-acc-portal {
    font-size: 12px;
    font-weight: 600;
    color: #EEF2F8;
  }
  .aegis-acc-user {
    font-size: 11px;
    color: #8998AE;
  }
  .aegis-empty {
    padding: 12px;
    font-size: 12px;
    color: #8998AE;
    line-height: 1.4;
  }
  .aegis-toast {
    position: fixed;
    right: 18px;
    bottom: 18px;
    z-index: 2147483647;
    pointer-events: auto;
    max-width: calc(100vw - 36px);
    background: #0F1520;
    border: 1px solid #10B981;
    border-radius: 10px;
    padding: 10px 14px;
    color: #EEF2F8;
    font-size: 12px;
    box-shadow: 0 10px 28px rgba(0, 0, 0, 0.5);
    display: flex;
    align-items: center;
    gap: 8px;
  }
  .aegis-save-banner {
    position: fixed;
    top: 16px;
    right: 16px;
    z-index: 2147483647;
    pointer-events: auto;
    width: 310px;
    max-width: calc(100vw - 32px);
    background: #0F1520;
    border: 1px solid #38BDF8;
    border-radius: 12px;
    padding: 12px 14px;
    color: #EEF2F8;
    box-shadow: 0 14px 36px rgba(0, 0, 0, 0.55);
  }
  .aegis-save-title {
    font-size: 13px;
    font-weight: 600;
    margin-bottom: 4px;
  }
  .aegis-save-sub {
    font-size: 11px;
    color: #8998AE;
    margin-bottom: 10px;
    word-break: break-all;
  }
  .aegis-save-actions {
    display: flex;
    gap: 8px;
    justify-content: flex-end;
  }
  .aegis-btn-primary {
    background: #0284C7;
    color: #FFFFFF;
    border: 0;
    border-radius: 6px;
    padding: 6px 11px;
    font-size: 12px;
    font-weight: 600;
    cursor: pointer;
  }
  .aegis-btn-primary:disabled {
    opacity: 0.6;
    cursor: wait;
  }
  .aegis-btn-primary:focus-visible,
  .aegis-btn-ghost:focus-visible {
    outline: 2px solid #38BDF8;
    outline-offset: 1px;
  }
  .aegis-btn-ghost {
    background: transparent;
    color: #8998AE;
    border: 1px solid #232F42;
    border-radius: 6px;
    padding: 6px 10px;
    font-size: 12px;
    cursor: pointer;
  }
`;

export class AegisShadowOverlay {
  private host: HTMLDivElement;
  private shadow: ShadowRoot;
  private popoverEl: HTMLDivElement | null = null;
  private popoverCleanup: (() => void) | null = null;
  private saveBannerEl: HTMLDivElement | null = null;
  private saveBannerCleanup: (() => void) | null = null;
  private toastTimer: number | null = null;
  private lang: AppLanguage = detectDefaultLanguage();

  constructor() {
    this.host = document.createElement('div');
    this.host.setAttribute('data-aegis-pqc-host', '1');
    this.shadow = this.host.attachShadow({ mode: 'closed' });
    const style = document.createElement('style');
    style.textContent = SHADOW_CSS;
    this.shadow.appendChild(style);
    (document.documentElement ?? document.body).appendChild(this.host);
  }

  setLanguage(lang: AppLanguage): void {
    this.lang = lang;
    const badgeTitle = translate(lang, 'overlay.badgeTitle');
    this.shadow.querySelectorAll<HTMLButtonElement>('.aegis-badge-btn').forEach((btn) => {
      btn.title = badgeTitle;
      btn.setAttribute('aria-label', badgeTitle);
    });
  }

  getLanguage(): AppLanguage {
    return this.lang;
  }

  attachBadgeToInput(
    input: HTMLInputElement,
    onClick: () => void,
  ): () => void {
    const btn = document.createElement('button');
    btn.type = 'button';
    btn.className = 'aegis-badge-btn';
    const badgeTitle = translate(this.lang, 'overlay.badgeTitle');
    btn.title = badgeTitle;
    btn.setAttribute('aria-label', badgeTitle);
    btn.appendChild(createBadgeSvgElement());

    const reposition = () => {
      if (!input.isConnected || !isVisibleForAutofill(input)) {
        btn.style.display = 'none';
        return;
      }
      const rect = input.getBoundingClientRect();
      if (
        rect.width < 40 ||
        rect.height < 16 ||
        rect.bottom <= 0 ||
        rect.top >= window.innerHeight ||
        rect.right <= 0 ||
        rect.left >= window.innerWidth
      ) {
        btn.style.display = 'none';
        return;
      }
      btn.style.display = 'flex';
      const top = Math.max(4, Math.min(window.innerHeight - 28, Math.round(rect.top + (rect.height - 24) / 2)));
      const left = Math.max(4, Math.min(window.innerWidth - 28, Math.round(rect.right - 30)));
      btn.style.top = `${top}px`;
      btn.style.left = `${left}px`;
    };

    btn.addEventListener('mousedown', (e) => {
      if (!e.isTrusted) return;
      e.preventDefault();
      e.stopPropagation();
    });
    btn.addEventListener('click', (e) => {
      if (!e.isTrusted) return;
      e.preventDefault();
      e.stopPropagation();
      onClick();
    });

    this.shadow.appendChild(btn);
    reposition();

    const onScrollOrResize = () => reposition();
    window.addEventListener('scroll', onScrollOrResize, true);
    window.addEventListener('resize', onScrollOrResize);
    const resizeObserver = new ResizeObserver(() => reposition());
    resizeObserver.observe(input);

    return () => {
      window.removeEventListener('scroll', onScrollOrResize, true);
      window.removeEventListener('resize', onScrollOrResize);
      resizeObserver.disconnect();
      btn.remove();
    };
  }

  showAccountSelector(
    anchorInput: HTMLInputElement,
    unlocked: boolean,
    accounts: PortalMatchAccount[],
    onSelect: (accountId: string) => void,
  ): void {
    this.closePopover();
    if (!anchorInput.isConnected || !isVisibleForAutofill(anchorInput)) {
      return;
    }

    const rect = anchorInput.getBoundingClientRect();
    const pop = document.createElement('div');
    pop.className = 'aegis-popover';
    pop.setAttribute('role', 'dialog');

    const header = document.createElement('div');
    header.className = 'aegis-pop-header';
    const brandSpan = document.createElement('span');
    brandSpan.textContent = 'AEGIS PQC';
    const cnsaSpan = document.createElement('span');
    cnsaSpan.className = 'aegis-pop-cnsa';
    cnsaSpan.textContent = 'CNSA 2.0';
    header.append(brandSpan, cnsaSpan);
    pop.appendChild(header);

    const itemButtons: HTMLButtonElement[] = [];

    if (!unlocked) {
      const empty = document.createElement('div');
      empty.className = 'aegis-empty';
      empty.textContent = translate(this.lang, 'overlay.vaultLockedMsg');
      pop.appendChild(empty);
    } else if (accounts.length === 0) {
      const empty = document.createElement('div');
      empty.className = 'aegis-empty';
      empty.textContent = translate(this.lang, 'overlay.emptyPortalAccounts');
      pop.appendChild(empty);
    } else {
      const list = document.createElement('div');
      list.className = 'aegis-account-list';
      list.setAttribute('role', 'listbox');
      for (const acc of accounts) {
        const item = document.createElement('button');
        item.type = 'button';
        item.className = 'aegis-account-item';

        const portalSpan = document.createElement('span');
        portalSpan.className = 'aegis-acc-portal';
        portalSpan.textContent = acc.portalName;

        const userSpan = document.createElement('span');
        userSpan.className = 'aegis-acc-user';
        userSpan.textContent = acc.username;

        item.append(portalSpan, userSpan);
        item.addEventListener('mousedown', (e) => {
          if (!e.isTrusted) return;
          e.preventDefault();
          e.stopPropagation();
        });
        item.addEventListener('click', (e) => {
          if (!e.isTrusted) return;
          e.preventDefault();
          e.stopPropagation();
          this.closePopover();
          onSelect(acc.id);
        });
        itemButtons.push(item);
        list.appendChild(item);
      }
      pop.appendChild(list);
    }

    this.shadow.appendChild(pop);
    this.popoverEl = pop;

    const popHeight = Math.min(pop.offsetHeight || 220, window.innerHeight - 16);
    const spaceBelow = window.innerHeight - rect.bottom - 6;
    const rawTop =
      spaceBelow >= popHeight || spaceBelow >= rect.top
        ? Math.round(rect.bottom + 6)
        : Math.round(rect.top - popHeight - 6);
    const maxTop = Math.max(8, window.innerHeight - popHeight - 8);
    const maxLeft = Math.max(8, window.innerWidth - 298);
    pop.style.top = `${Math.max(8, Math.min(maxTop, rawTop))}px`;
    pop.style.left = `${Math.max(8, Math.min(maxLeft, Math.round(rect.left)))}px`;

    const handleOutside = (e: MouseEvent) => {
      if (!this.host.contains(e.target as Node)) {
        this.closePopover();
      }
    };

    const handleKeyDown = (e: KeyboardEvent) => {
      if (!e.isTrusted) return;
      if (e.key === 'Escape') {
        e.preventDefault();
        e.stopPropagation();
        this.closePopover();
        try {
          anchorInput.focus({ preventScroll: true });
        } catch {
          // Ignorar errores de foco
        }
        return;
      }

      if (itemButtons.length === 0) return;
      const active = this.shadow.activeElement as HTMLButtonElement | null;
      const idx = active ? itemButtons.indexOf(active) : -1;

      if (e.key === 'ArrowDown') {
        e.preventDefault();
        e.stopPropagation();
        const nextIdx = idx < 0 ? 0 : (idx + 1) % itemButtons.length;
        itemButtons[nextIdx]?.focus();
      } else if (e.key === 'ArrowUp') {
        e.preventDefault();
        e.stopPropagation();
        const prevIdx = idx <= 0 ? itemButtons.length - 1 : idx - 1;
        itemButtons[prevIdx]?.focus();
      } else if (e.key === 'Home') {
        e.preventDefault();
        e.stopPropagation();
        itemButtons[0]?.focus();
      } else if (e.key === 'End') {
        e.preventDefault();
        e.stopPropagation();
        itemButtons[itemButtons.length - 1]?.focus();
      }
    };

    const timer = window.setTimeout(() => {
      document.addEventListener('mousedown', handleOutside, true);
      document.addEventListener('keydown', handleKeyDown, true);
    }, 0);

    this.popoverCleanup = () => {
      window.clearTimeout(timer);
      document.removeEventListener('mousedown', handleOutside, true);
      document.removeEventListener('keydown', handleKeyDown, true);
    };
  }

  closePopover(): void {
    if (this.popoverCleanup) {
      this.popoverCleanup();
      this.popoverCleanup = null;
    }
    if (this.popoverEl) {
      this.popoverEl.remove();
      this.popoverEl = null;
    }
  }

  showToast(message: string, isError = false): void {
    if (this.toastTimer !== null) {
      window.clearTimeout(this.toastTimer);
      this.toastTimer = null;
    }
    const existing = this.shadow.querySelector('.aegis-toast');
    existing?.remove();

    const toast = document.createElement('div');
    toast.className = 'aegis-toast';
    if (isError) {
      toast.style.borderColor = '#F43F5E';
    }
    toast.textContent = message;
    this.shadow.appendChild(toast);

    this.toastTimer = window.setTimeout(() => {
      toast.remove();
      this.toastTimer = null;
    }, 3000);
  }

  closeSaveOfferBanner(): void {
    if (this.saveBannerCleanup) {
      this.saveBannerCleanup();
      this.saveBannerCleanup = null;
    }
    if (this.saveBannerEl) {
      this.saveBannerEl.remove();
      this.saveBannerEl = null;
    }
  }

  showSaveOfferBanner(
    username: string,
    origin: string,
    onSave: () => Promise<void>,
  ): void {
    this.closeSaveOfferBanner();

    const banner = document.createElement('div');
    banner.className = 'aegis-save-banner';
    banner.setAttribute('role', 'dialog');

    const title = document.createElement('div');
    title.className = 'aegis-save-title';
    title.textContent = translate(this.lang, 'overlay.saveOfferTitle');

    const sub = document.createElement('div');
    sub.className = 'aegis-save-sub';
    sub.textContent = `${username || translate(this.lang, 'overlay.defaultUser')} · ${origin}`;

    const actions = document.createElement('div');
    actions.className = 'aegis-save-actions';

    const dismissBtn = document.createElement('button');
    dismissBtn.type = 'button';
    dismissBtn.className = 'aegis-btn-ghost';
    dismissBtn.textContent = translate(this.lang, 'overlay.dismissBtn');
    dismissBtn.addEventListener('click', (e) => {
      if (!e.isTrusted) return;
      e.preventDefault();
      e.stopPropagation();
      this.closeSaveOfferBanner();
    });

    const saveBtn = document.createElement('button');
    saveBtn.type = 'button';
    saveBtn.className = 'aegis-btn-primary';
    saveBtn.textContent = translate(this.lang, 'overlay.encryptAndSaveBtn');
    let saving = false;
    saveBtn.addEventListener('click', async (e) => {
      if (!e.isTrusted || saving) return;
      e.preventDefault();
      e.stopPropagation();
      saving = true;
      saveBtn.disabled = true;
      dismissBtn.disabled = true;
      try {
        await onSave();
        this.closeSaveOfferBanner();
        this.showToast(translate(this.lang, 'overlay.savedToast'));
      } catch (err) {
        this.closeSaveOfferBanner();
        const msg =
          err instanceof Error
            ? translateSystemMessage(err.message, this.lang)
            : translate(this.lang, 'overlay.errSaveFallback');
        this.showToast(msg, true);
      }
    });

    actions.append(dismissBtn, saveBtn);
    banner.append(title, sub, actions);
    this.shadow.appendChild(banner);
    this.saveBannerEl = banner;

    const handleEscape = (e: KeyboardEvent) => {
      if (e.isTrusted && e.key === 'Escape') {
        this.closeSaveOfferBanner();
      }
    };
    document.addEventListener('keydown', handleEscape, true);
    const timer = window.setTimeout(() => this.closeSaveOfferBanner(), 12000);

    this.saveBannerCleanup = () => {
      window.clearTimeout(timer);
      document.removeEventListener('keydown', handleEscape, true);
    };
  }

  destroy(): void {
    if (this.toastTimer !== null) {
      window.clearTimeout(this.toastTimer);
      this.toastTimer = null;
    }
    this.closePopover();
    this.closeSaveOfferBanner();
    this.host.remove();
  }
}
