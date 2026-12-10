import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  Check,
  Copy,
  Eye,
  EyeOff,
  Globe,
  Pencil,
  Plus,
  Search,
  Sparkles,
  Trash2,
} from 'lucide-react';
import type { CredentialSummary, ExtensionSettings } from '../../shared/types.js';
import { useI18n } from '../i18n-context.js';
import { callRpc, copySecretWithAutoClear } from '../rpc-client.js';
import { CredentialModal, type CredentialDraft } from './CredentialModal.js';

interface Props {
  credentials: CredentialSummary[];
  activeOrigin?: string;
  activeTabUrl?: string;
  settings: ExtensionSettings;
  externalDraftPassword?: string | null;
  onConsumeExternalDraft?: () => void;
  onRefresh: () => Promise<void>;
  onToast: (msg: string) => void;
}

export function VaultListView({
  credentials,
  activeOrigin,
  activeTabUrl,
  settings,
  externalDraftPassword,
  onConsumeExternalDraft,
  onRefresh,
  onToast,
}: Props) {
  const { lang, t, formatError } = useI18n();
  const [query, setQuery] = useState('');
  const [revealedMap, setRevealedMap] = useState<Record<string, string>>({});
  const [copiedId, setCopiedId] = useState<string | null>(null);
  const [editingDraft, setEditingDraft] = useState<CredentialDraft | null>(null);
  const [confirmDeleteId, setConfirmDeleteId] = useState<string | null>(null);
  const revealTimers = useRef<Record<string, number>>({});
  const copiedTimerRef = useRef<number | null>(null);
  const revealBusyRef = useRef<Set<string>>(new Set());
  const actionBusyRef = useRef(false);

  const clearRevealedEntry = useCallback((id?: string) => {
    if (!id) return;
    if (revealTimers.current[id]) {
      window.clearTimeout(revealTimers.current[id]);
      delete revealTimers.current[id];
    }
    setRevealedMap((prev) => {
      if (!(id in prev)) return prev;
      const next = { ...prev };
      delete next[id];
      return next;
    });
  }, []);

  const buildNewDraft = useCallback(
    (initialPassword = ''): CredentialDraft => {
      let defaultPortal = '';
      let defaultOrigin = '';
      let defaultLoginUrl = '';
      if (activeTabUrl) {
        try {
          const u = new URL(activeTabUrl);
          if (u.protocol === 'https:' || u.protocol === 'http:') {
            defaultPortal = u.hostname.replace(/^www\./, '');
            defaultOrigin = u.origin;
            defaultLoginUrl = u.toString();
          }
        } catch {
          defaultPortal = '';
        }
      }
      return {
        portalName: defaultPortal,
        origin: defaultOrigin,
        loginUrl: defaultLoginUrl,
        username: '',
        password: initialPassword,
        autoFillPreferred: true,
      };
    },
    [activeTabUrl],
  );

  useEffect(() => {
    if (externalDraftPassword) {
      setEditingDraft(buildNewDraft(externalDraftPassword));
      onConsumeExternalDraft?.();
    }
  }, [externalDraftPassword, buildNewDraft, onConsumeExternalDraft]);

  useEffect(() => {
    const timers = revealTimers.current;
    return () => {
      Object.values(timers).forEach((timer) => window.clearTimeout(timer));
      if (copiedTimerRef.current !== null) {
        window.clearTimeout(copiedTimerRef.current);
        copiedTimerRef.current = null;
      }
    };
  }, []);

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    if (!q) return credentials;
    return credentials.filter(
      (c) =>
        c.portalName.toLowerCase().includes(q) ||
        c.origin.toLowerCase().includes(q) ||
        c.username.toLowerCase().includes(q),
    );
  }, [credentials, query]);

  async function toggleReveal(id: string) {
    if (revealedMap[id]) {
      clearRevealedEntry(id);
      return;
    }
    if (revealBusyRef.current.has(id)) return;
    revealBusyRef.current.add(id);

    try {
      const res = await callRpc<{
        ok: true;
        revealed: { id: string; username: string; password: string };
      }>({
        type: 'CREDENTIAL_REVEAL',
        id,
      });

      setRevealedMap((prev) => ({ ...prev, [id]: res.revealed.password }));

      if (revealTimers.current[id]) {
        window.clearTimeout(revealTimers.current[id]);
      }
      const timeoutMs = Math.max(5, settings.revealTimeoutSeconds) * 1000;
      revealTimers.current[id] = window.setTimeout(() => {
        delete revealTimers.current[id];
        setRevealedMap((prev) => {
          const next = { ...prev };
          delete next[id];
          return next;
        });
      }, timeoutMs);
    } catch (err) {
      onToast(formatError(err, 'vault.errDecryptFallback'));
    } finally {
      revealBusyRef.current.delete(id);
    }
  }

  async function copyPassword(id: string) {
    if (actionBusyRef.current) return;
    actionBusyRef.current = true;
    try {
      let secret = revealedMap[id];
      if (!secret) {
        const res = await callRpc<{
          ok: true;
          revealed: { id: string; username: string; password: string };
        }>({
          type: 'CREDENTIAL_REVEAL',
          id,
        });
        secret = res.revealed.password;
      }
      const toastMsg = await copySecretWithAutoClear(secret, settings.clipboardClearSeconds, lang);
      setCopiedId(id);
      onToast(toastMsg);
      if (copiedTimerRef.current !== null) {
        window.clearTimeout(copiedTimerRef.current);
      }
      copiedTimerRef.current = window.setTimeout(() => {
        copiedTimerRef.current = null;
        setCopiedId((curr) => (curr === id ? null : curr));
      }, 2000);
    } catch (err) {
      onToast(formatError(err, 'vault.errCopyFallback'));
    } finally {
      actionBusyRef.current = false;
    }
  }

  async function openEdit(item: CredentialSummary) {
    if (actionBusyRef.current) return;
    actionBusyRef.current = true;
    try {
      const res = await callRpc<{
        ok: true;
        revealed: { id: string; username: string; password: string; notes?: string };
      }>({
        type: 'CREDENTIAL_REVEAL',
        id: item.id,
      });
      setEditingDraft({
        id: item.id,
        portalName: item.portalName,
        origin: item.origin,
        loginUrl: item.loginUrl,
        username: res.revealed.username,
        password: res.revealed.password,
        notes: res.revealed.notes,
        autoFillPreferred: item.autoFillPreferred,
      });
    } catch (err) {
      onToast(formatError(err, 'vault.errOpenFallback'));
    } finally {
      actionBusyRef.current = false;
    }
  }

  async function handleDelete(id: string) {
    if (actionBusyRef.current) return;
    actionBusyRef.current = true;
    try {
      await callRpc({ type: 'CREDENTIAL_DELETE', id });
      clearRevealedEntry(id);
      setConfirmDeleteId(null);
      await onRefresh();
      onToast(t('vault.toastDeleted'));
    } catch (err) {
      onToast(formatError(err, 'vault.errDeleteFallback'));
    } finally {
      actionBusyRef.current = false;
    }
  }

  async function handleFillTab(id: string) {
    if (actionBusyRef.current) return;
    actionBusyRef.current = true;
    try {
      await callRpc({ type: 'POPUP_FILL_ACTIVE_TAB', id });
      onToast(t('vault.toastInjected'));
    } catch (err) {
      onToast(formatError(err, 'vault.errNoActiveForm'));
    } finally {
      actionBusyRef.current = false;
    }
  }

  function openNewForActiveTab() {
    setEditingDraft(buildNewDraft());
  }

  const isCompact = settings.density === 'compact';

  return (
    <div className="flex flex-col h-full">
      <div className="p-3 border-b border-[var(--border-subtle)] flex items-center gap-2">
        <div className="relative flex-1">
          <Search className="w-3.5 h-3.5 absolute left-2.5 top-1/2 -translate-y-1/2 text-[var(--text-secondary)]" />
          <input
            type="text"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder={t('vault.searchPlaceholder')}
            className="w-full pl-8 pr-3 py-1.5 rounded-lg text-xs bg-[var(--bg-surface)] border border-[var(--border-subtle)] focus:outline-none focus:border-[var(--accent-primary)]"
          />
        </div>
        <button
          type="button"
          onClick={openNewForActiveTab}
          className="px-2.5 py-1.5 rounded-lg text-xs font-semibold bg-[var(--accent-solid)] text-white flex items-center gap-1 hover:opacity-95 shrink-0 cursor-pointer"
        >
          <Plus className="w-3.5 h-3.5" />
          {t('vault.newBtn')}
        </button>
      </div>

      <div className="flex-1 overflow-y-auto p-3 space-y-2">
        {filtered.length === 0 ? (
          <div className="rounded-xl p-6 text-center border border-dashed border-[var(--border-subtle)] bg-[var(--bg-surface)] mt-4">
            <Globe className="w-7 h-7 mx-auto mb-2 text-[var(--accent-primary)] opacity-80" />
            <p className="text-xs font-medium text-[var(--text-primary)]">
              {credentials.length === 0
                ? t('vault.emptyVaultTitle')
                : t('vault.emptySearchTitle')}
            </p>
            <p className="text-[11px] text-[var(--text-secondary)] mt-1">
              {t('vault.emptySubtitle')}
            </p>
          </div>
        ) : (
          filtered.map((item) => {
            const isRevealed = Boolean(revealedMap[item.id]);
            const isCopied = copiedId === item.id;
            const matchesActiveTab = Boolean(activeOrigin && item.origin === activeOrigin);

            return (
              <div
                key={item.id}
                className={`rounded-xl border transition bg-[var(--bg-surface)] ${
                  matchesActiveTab
                    ? 'border-[var(--accent-primary)]/60'
                    : 'border-[var(--border-subtle)]'
                } ${isCompact ? 'p-2.5' : 'p-3'}`}
              >
                <div className="flex items-start justify-between gap-2">
                  <div className="min-w-0 flex-1">
                    <div className="flex items-center gap-1.5">
                      <span className="font-display text-xs font-bold truncate text-[var(--text-primary)]">
                        {item.portalName}
                      </span>
                      {matchesActiveTab && (
                        <span className="px-1.5 py-0.5 rounded text-[9px] font-semibold bg-sky-500/15 text-[var(--accent-primary)]">
                          {t('vault.activePortalBadge')}
                        </span>
                      )}
                    </div>
                    <div className="text-[11px] text-[var(--text-secondary)] truncate">
                      {item.username} · <span className="opacity-75">{item.origin}</span>
                    </div>
                  </div>

                  <div className="flex items-center gap-1 shrink-0">
                    {matchesActiveTab && (
                      <button
                        type="button"
                        onClick={() => handleFillTab(item.id)}
                        title={t('vault.autofillActiveTabTitle')}
                        className="p-1.5 rounded-lg text-[var(--accent-primary)] hover:bg-[var(--bg-elevated)] cursor-pointer"
                      >
                        <Sparkles className="w-3.5 h-3.5" />
                      </button>
                    )}
                    <button
                      type="button"
                      onClick={() => openEdit(item)}
                      title={t('vault.editPortalTitle')}
                      className="p-1.5 rounded-lg text-[var(--text-secondary)] hover:text-[var(--text-primary)] hover:bg-[var(--bg-elevated)] cursor-pointer"
                    >
                      <Pencil className="w-3.5 h-3.5" />
                    </button>
                    {confirmDeleteId === item.id ? (
                      <button
                        type="button"
                        onClick={() => handleDelete(item.id)}
                        className="px-2 py-1 rounded-md text-[10px] font-semibold bg-rose-600 text-white cursor-pointer"
                      >
                        {t('vault.confirmBtn')}
                      </button>
                    ) : (
                      <button
                        type="button"
                        onClick={() => setConfirmDeleteId(item.id)}
                        title={t('vault.deletePortalTitle')}
                        className="p-1.5 rounded-lg text-[var(--text-secondary)] hover:text-rose-400 hover:bg-[var(--bg-elevated)] cursor-pointer"
                      >
                        <Trash2 className="w-3.5 h-3.5" />
                      </button>
                    )}
                  </div>
                </div>

                {/* Fila de clave con asteriscos ***, botón de ojo al lado y botón de copiar al lado */}
                <div className="mt-2 flex items-center justify-between gap-2 px-2.5 py-1.5 rounded-lg bg-[var(--bg-base)] border border-[var(--border-subtle)]">
                  <span
                    className={`font-mono-secure text-xs truncate select-all ${
                      isRevealed ? 'text-[var(--accent-primary)]' : 'text-[var(--text-secondary)] tracking-widest'
                    }`}
                  >
                    {isRevealed ? revealedMap[item.id] : item.maskedPassword}
                  </span>

                  <div className="flex items-center gap-1 shrink-0">
                    <button
                      type="button"
                      onClick={() => toggleReveal(item.id)}
                      aria-label={isRevealed ? t('vault.hidePasswordLabel') : t('vault.showPasswordLabel')}
                      title={isRevealed ? t('vault.hidePasswordLabel') : t('vault.showPasswordLabel')}
                      className="p-1.5 rounded-md text-[var(--text-secondary)] hover:text-[var(--text-primary)] hover:bg-[var(--bg-elevated)] cursor-pointer"
                    >
                      {isRevealed ? <EyeOff className="w-3.5 h-3.5" /> : <Eye className="w-3.5 h-3.5" />}
                    </button>

                    <button
                      type="button"
                      onClick={() => copyPassword(item.id)}
                      aria-label={t('vault.copyPasswordLabel')}
                      title={t('vault.copyPasswordLabel')}
                      className={`p-1.5 rounded-md transition cursor-pointer ${
                        isCopied
                          ? 'text-[var(--status-verified)] bg-emerald-500/10'
                          : 'text-[var(--text-secondary)] hover:text-[var(--text-primary)] hover:bg-[var(--bg-elevated)]'
                      }`}
                    >
                      {isCopied ? <Check className="w-3.5 h-3.5" /> : <Copy className="w-3.5 h-3.5" />}
                    </button>
                  </div>
                </div>
              </div>
            );
          })
        )}
      </div>

      {editingDraft && (
        <CredentialModal
          initial={editingDraft}
          clipboardClearSeconds={settings.clipboardClearSeconds}
          onClose={() => setEditingDraft(null)}
          onSaved={async () => {
            const editedId = editingDraft.id;
            setEditingDraft(null);
            clearRevealedEntry(editedId);
            await onRefresh();
            onToast(t('vault.toastSaved'));
          }}
          onToast={onToast}
        />
      )}
    </div>
  );
}
