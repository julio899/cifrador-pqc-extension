import {
  detectDefaultLanguage,
  translate,
  translateSystemMessage,
} from '../shared/i18n.js';
import type { PortalMatchAccount } from '../shared/protocol.js';
import type { AppLanguage } from '../shared/types.js';
import aegisSvgRaw from '../../public/Aegis.svg';

const AEGIS_BADGE_SVG = aegisSvgRaw
  .replace(/<\?xml[\s\S]*?\?>/i, '')
  .replace(/<!--[\s\S]*?-->/g, '')
  .replace(/<sodipodi:namedview[\s\S]*?\/>/i, '')
  .trim();

const SHADOW_CSS = `
  :host {
    all: initial;
    font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
  }
  .aegis-badge-btn {
    position: fixed;
    z-index: 2147483645;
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
  }
  .aegis-badge-btn:hover {
    transform: scale(1.06);
    border-color: #38BDF8;
  }
  .aegis-popover {
    position: fixed;
    z-index: 2147483646;
    width: 290px;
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
  .aegis-account-item:hover {
    background: #1C2636;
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
    width: 310px;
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
  private toastTimer: number | null = null;
  private lang: AppLanguage = detectDefaultLanguage();

  constructor() {
    this.host = document.createElement('div');
    this.host.setAttribute('data-aegis-pqc-host', '1');
    this.shadow = this.host.attachShadow({ mode: 'closed' });
    const style = document.createElement('style');
    style.textContent = SHADOW_CSS;
    this.shadow.appendChild(style);
    document.documentElement.appendChild(this.host);
  }

  setLanguage(lang: AppLanguage): void {
    this.lang = lang;
    const badgeTitle = translate(lang, 'overlay.badgeTitle');
    this.shadow.querySelectorAll<HTMLButtonElement>('.aegis-badge-btn').forEach((btn) => {
      btn.title = badgeTitle;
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
    btn.title = translate(this.lang, 'overlay.badgeTitle');
    btn.innerHTML = AEGIS_BADGE_SVG;

    const reposition = () => {
      const rect = input.getBoundingClientRect();
      if (rect.width < 40 || rect.height < 16) {
        btn.style.display = 'none';
        return;
      }
      btn.style.display = 'flex';
      btn.style.top = `${Math.round(rect.top + (rect.height - 24) / 2)}px`;
      btn.style.left = `${Math.round(rect.right - 30)}px`;
    };

    btn.addEventListener('mousedown', (e) => {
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
    const rect = anchorInput.getBoundingClientRect();
    const pop = document.createElement('div');
    pop.className = 'aegis-popover';
    pop.style.top = `${Math.min(window.innerHeight - 240, Math.round(rect.bottom + 6))}px`;
    pop.style.left = `${Math.max(8, Math.min(window.innerWidth - 300, Math.round(rect.left)))}px`;

    const header = document.createElement('div');
    header.className = 'aegis-pop-header';
    header.innerHTML = `<span>AEGIS PQC</span><span class="aegis-pop-cnsa">CNSA 2.0</span>`;
    pop.appendChild(header);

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
          e.preventDefault();
          e.stopPropagation();
          this.closePopover();
          onSelect(acc.id);
        });
        list.appendChild(item);
      }
      pop.appendChild(list);
    }

    this.shadow.appendChild(pop);
    this.popoverEl = pop;

    const handleOutside = (e: MouseEvent) => {
      if (!this.host.contains(e.target as Node)) {
        this.closePopover();
        document.removeEventListener('mousedown', handleOutside, true);
      }
    };
    setTimeout(() => document.addEventListener('mousedown', handleOutside, true), 0);
  }

  closePopover(): void {
    if (this.popoverEl) {
      this.popoverEl.remove();
      this.popoverEl = null;
    }
  }

  showToast(message: string, isError = false): void {
    if (this.toastTimer) {
      window.clearTimeout(this.toastTimer);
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
    }, 3000);
  }

  showSaveOfferBanner(
    username: string,
    origin: string,
    onSave: () => Promise<void>,
  ): void {
    const existing = this.shadow.querySelector('.aegis-save-banner');
    existing?.remove();

    const banner = document.createElement('div');
    banner.className = 'aegis-save-banner';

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
    dismissBtn.onclick = () => banner.remove();

    const saveBtn = document.createElement('button');
    saveBtn.type = 'button';
    saveBtn.className = 'aegis-btn-primary';
    saveBtn.textContent = translate(this.lang, 'overlay.encryptAndSaveBtn');
    saveBtn.onclick = async () => {
      try {
        await onSave();
        banner.remove();
        this.showToast(translate(this.lang, 'overlay.savedToast'));
      } catch (err) {
        banner.remove();
        const msg =
          err instanceof Error
            ? translateSystemMessage(err.message, this.lang)
            : translate(this.lang, 'overlay.errSaveFallback');
        this.showToast(msg, true);
      }
    };

    actions.append(dismissBtn, saveBtn);
    banner.append(title, sub, actions);
    this.shadow.appendChild(banner);
    window.setTimeout(() => banner.remove(), 12000);
  }
}
