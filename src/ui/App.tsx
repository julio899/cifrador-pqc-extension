import { useCallback, useEffect, useRef, useState } from 'react';
import {
  Dices,
  FileSignature,
  KeyRound,
  Lock,
  Maximize2,
  Settings,
} from 'lucide-react';
import type { CredentialSummary, NoteSummary, VaultStatusResponse } from '../shared/types.js';
import { AegisAppIcon } from './components/AegisAppIcon.js';
import { LanguageSelector } from './components/LanguageSelector.js';
import { NotesView } from './components/NotesView.js';
import { OnboardingView } from './components/OnboardingView.js';
import { PasswordGeneratorView } from './components/PasswordGeneratorView.js';
import { SettingsView } from './components/SettingsView.js';
import { UnlockView } from './components/UnlockView.js';
import { VaultListView } from './components/VaultListView.js';
import { I18nProvider, useI18n } from './i18n-context.js';
import { isExtensionOptionsPage, isRestoreViewRequested } from './backup-io.js';
import {
  callRpc,
  getActiveTabUrl,
  registerClipboardClearListener,
} from './rpc-client.js';

type ActiveTab = 'vault' | 'generator' | 'notes' | 'settings';

export function App() {
  const restoreView = isRestoreViewRequested();
  const [status, setStatus] = useState<VaultStatusResponse | null>(null);
  const [credentials, setCredentials] = useState<CredentialSummary[]>([]);
  const [notes, setNotes] = useState<NoteSummary[]>([]);
  const [activeOrigin, setActiveOrigin] = useState<string | undefined>();
  const [activeTabUrl, setActiveTabUrl] = useState<string | undefined>();
  const [tab, setTab] = useState<ActiveTab>(restoreView ? 'settings' : 'vault');
  const [pendingGeneratedPassword, setPendingGeneratedPassword] = useState<string | null>(null);
  const [toast, setToast] = useState<string | null>(null);
  const toastTimerRef = useRef<number | null>(null);
  const refreshSeqRef = useRef(0);
  const lockBusyRef = useRef(false);

  const showToast = useCallback((msg: string) => {
    if (toastTimerRef.current !== null) {
      window.clearTimeout(toastTimerRef.current);
    }
    setToast(msg);
    toastTimerRef.current = window.setTimeout(() => {
      toastTimerRef.current = null;
      setToast((curr) => (curr === msg ? null : curr));
    }, 2800);
  }, []);

  const refreshAll = useCallback(async () => {
    const seq = ++refreshSeqRef.current;
    const statusRes = await callRpc<{ ok: true; status: VaultStatusResponse }>({
      type: 'VAULT_STATUS',
    });
    if (seq !== refreshSeqRef.current) return;

    setStatus(statusRes.status);

    if (statusRes.status.unlocked) {
      const url = await getActiveTabUrl();
      if (seq !== refreshSeqRef.current) return;

      const [listRes, notesRes] = await Promise.all([
        callRpc<{
          ok: true;
          credentials: CredentialSummary[];
          activeOrigin?: string;
        }>({
          type: 'CREDENTIALS_LIST_MASKED',
          tabUrl: url,
        }),
        callRpc<{
          ok: true;
          notes: NoteSummary[];
        }>({
          type: 'NOTES_LIST_MASKED',
        }),
      ]);
      if (seq !== refreshSeqRef.current) return;

      setActiveTabUrl(url);
      setCredentials(listRes.credentials);
      setActiveOrigin(listRes.activeOrigin);
      setNotes(notesRes.notes);
    } else {
      setCredentials([]);
      setNotes([]);
      setActiveOrigin(undefined);
      setActiveTabUrl(undefined);
      setPendingGeneratedPassword(null);
      setTab('vault');
    }
  }, []);

  useEffect(() => {
    refreshAll().catch(() => {});
    const unregisterClipboard = registerClipboardClearListener();

    const handleStorageChange = (
      changes: Record<string, chrome.storage.StorageChange>,
      areaName: string,
    ) => {
      if (
        (areaName === 'session' && 'aegis_session_keys_v1' in changes) ||
        (areaName === 'local' &&
          ('aegis_vault_v1' in changes ||
            'aegis_settings_v1' in changes ||
            'aegis_lockout_v1' in changes))
      ) {
        refreshAll().catch(() => {});
      }
    };

    chrome.storage?.onChanged?.addListener(handleStorageChange);
    return () => {
      if (toastTimerRef.current !== null) {
        window.clearTimeout(toastTimerRef.current);
        toastTimerRef.current = null;
      }
      unregisterClipboard();
      chrome.storage?.onChanged?.removeListener(handleStorageChange);
    };
  }, [refreshAll]);

  useEffect(() => {
    const mode = status?.settings.theme ?? 'dark';
    const resolved =
      mode === 'system'
        ? window.matchMedia('(prefers-color-scheme: light)').matches
          ? 'light'
          : 'dark'
        : mode;
    document.documentElement.setAttribute('data-theme', resolved);
  }, [status?.settings.theme]);

  async function handleLock() {
    if (lockBusyRef.current) return;
    lockBusyRef.current = true;
    refreshSeqRef.current += 1;
    try {
      const res = await callRpc<{ ok: true; status: VaultStatusResponse }>({
        type: 'VAULT_LOCK',
      });
      setStatus(res.status);
      setCredentials([]);
      setNotes([]);
      setActiveOrigin(undefined);
      setActiveTabUrl(undefined);
      setPendingGeneratedPassword(null);
      setTab('vault');
    } catch {
      refreshAll().catch(() => {});
    } finally {
      lockBusyRef.current = false;
    }
  }

  return (
    <I18nProvider
      settingsLanguage={status?.settings.language}
      onLanguagePersisted={(nextLang) =>
        setStatus((prev) =>
          prev ? { ...prev, settings: { ...prev.settings, language: nextLang } } : prev,
        )
      }
    >
      <AppContent
        status={status}
        credentials={credentials}
        notes={notes}
        activeOrigin={activeOrigin}
        activeTabUrl={activeTabUrl}
        tab={tab}
        restoreView={restoreView}
        pendingGeneratedPassword={pendingGeneratedPassword}
        toast={toast}
        setStatus={setStatus}
        setTab={setTab}
        setPendingGeneratedPassword={setPendingGeneratedPassword}
        refreshAll={refreshAll}
        handleLock={handleLock}
        showToast={showToast}
      />
    </I18nProvider>
  );
}

interface AppContentProps {
  status: VaultStatusResponse | null;
  credentials: CredentialSummary[];
  notes: NoteSummary[];
  activeOrigin?: string;
  activeTabUrl?: string;
  tab: ActiveTab;
  restoreView: boolean;
  pendingGeneratedPassword: string | null;
  toast: string | null;
  setStatus: React.Dispatch<React.SetStateAction<VaultStatusResponse | null>>;
  setTab: (tab: ActiveTab) => void;
  setPendingGeneratedPassword: (pwd: string | null) => void;
  refreshAll: () => Promise<void>;
  handleLock: () => Promise<void>;
  showToast: (msg: string) => void;
}

function AppContent({
  status,
  credentials,
  notes,
  activeOrigin,
  activeTabUrl,
  tab,
  restoreView,
  pendingGeneratedPassword,
  toast,
  setStatus,
  setTab,
  setPendingGeneratedPassword,
  refreshAll,
  handleLock,
  showToast,
}: AppContentProps) {
  const { t } = useI18n();

  if (!status) {
    return (
      <div className="h-screen flex items-center justify-center text-xs text-[var(--text-secondary)]">
        {t('app.loadingEngine')}
      </div>
    );
  }

  if (!status.initialized) {
    return (
      <div className="h-screen bg-[var(--bg-base)]">
        <OnboardingView
          initialImportMode={restoreView}
          onComplete={(next) => {
            setStatus(next);
            refreshAll().catch(() => {});
          }}
        />
      </div>
    );
  }

  if (!status.unlocked) {
    return (
      <div className="h-screen bg-[var(--bg-base)]">
        <UnlockView
          status={status}
          initialShowRestore={restoreView}
          onUnlocked={(next) => {
            setStatus(next);
            refreshAll().catch(() => {});
          }}
        />
      </div>
    );
  }

  const isOptionsPage = isExtensionOptionsPage();

  return (
    <div className="h-screen flex flex-col bg-[var(--bg-base)] text-[var(--text-primary)]">
      {/* Barra superior con sello CNSA 2.0 y selector de idioma */}
      <header className="px-3.5 py-2.5 border-b border-[var(--border-subtle)] bg-[var(--bg-surface)] flex items-center justify-between gap-2">
        <div className="flex items-center gap-2 min-w-0">
          <AegisAppIcon className="w-7 h-7 rounded-lg shrink-0" />
          <div className="min-w-0">
            <div className="font-display text-xs font-bold leading-tight">Aegis PQC</div>
            <div className="text-[10px] font-mono-secure text-[var(--status-verified)] leading-tight truncate">
              {status.settings.autoFillEnabled ? t('app.modeAutoOn') : t('app.modeManual')}
            </div>
          </div>
        </div>

        <div className="flex items-center gap-1.5 shrink-0">
          <LanguageSelector />
          {!isOptionsPage && (
            <button
              type="button"
              onClick={() => {
                Promise.resolve(chrome.runtime?.openOptionsPage?.()).catch(() => {});
              }}
              title={t('app.openFullView')}
              aria-label={t('app.openFullView')}
              className="p-1.5 rounded-lg text-[var(--text-secondary)] hover:text-[var(--text-primary)] hover:bg-[var(--bg-elevated)] cursor-pointer"
            >
              <Maximize2 className="w-3.5 h-3.5" />
            </button>
          )}
          <button
            type="button"
            onClick={handleLock}
            title={t('app.lockNow')}
            aria-label={t('app.lockNow')}
            className="p-1.5 rounded-lg text-[var(--text-secondary)] hover:text-rose-400 hover:bg-[var(--bg-elevated)] cursor-pointer"
          >
            <Lock className="w-3.5 h-3.5" />
          </button>
        </div>
      </header>

      {/* Navegación principal */}
      <nav className="px-2.5 py-2 border-b border-[var(--border-subtle)] bg-[var(--bg-surface)] flex gap-1">
        <button
          type="button"
          onClick={() => setTab('vault')}
          className={`flex-1 py-1.5 px-1.5 rounded-lg text-[11px] font-semibold flex items-center justify-center gap-1 whitespace-nowrap transition cursor-pointer ${
            tab === 'vault'
              ? 'bg-[var(--accent-solid)] text-white'
              : 'text-[var(--text-secondary)] hover:bg-[var(--bg-elevated)]'
          }`}
        >
          <KeyRound className="w-3.5 h-3.5 shrink-0" />
          {t('app.navPortals', { count: credentials.length })}
        </button>
        <button
          type="button"
          onClick={() => setTab('generator')}
          className={`flex-1 py-1.5 px-1.5 rounded-lg text-[11px] font-semibold flex items-center justify-center gap-1 whitespace-nowrap transition cursor-pointer ${
            tab === 'generator'
              ? 'bg-[var(--accent-solid)] text-white'
              : 'text-[var(--text-secondary)] hover:bg-[var(--bg-elevated)]'
          }`}
        >
          <Dices className="w-3.5 h-3.5 shrink-0" />
          {t('app.navGenerator')}
        </button>
        <button
          type="button"
          onClick={() => setTab('notes')}
          className={`flex-1 py-1.5 px-1.5 rounded-lg text-[11px] font-semibold flex items-center justify-center gap-1 whitespace-nowrap transition cursor-pointer ${
            tab === 'notes'
              ? 'bg-[var(--accent-solid)] text-white'
              : 'text-[var(--text-secondary)] hover:bg-[var(--bg-elevated)]'
          }`}
        >
          <FileSignature className="w-3.5 h-3.5 shrink-0" />
          {t('app.navNotes', { count: notes.length })}
        </button>
        <button
          type="button"
          onClick={() => setTab('settings')}
          className={`flex-1 py-1.5 px-1.5 rounded-lg text-[11px] font-semibold flex items-center justify-center gap-1 whitespace-nowrap transition cursor-pointer ${
            tab === 'settings'
              ? 'bg-[var(--accent-solid)] text-white'
              : 'text-[var(--text-secondary)] hover:bg-[var(--bg-elevated)]'
          }`}
        >
          <Settings className="w-3.5 h-3.5 shrink-0" />
          {isOptionsPage ? t('app.navSettingsFull') : t('app.navSettingsCompact')}
        </button>
      </nav>

      {/* Contenido */}
      <main className={`flex-1 overflow-hidden ${isOptionsPage ? 'max-w-2xl w-full mx-auto' : ''}`}>
        {tab === 'vault' ? (
          <VaultListView
            credentials={credentials}
            activeOrigin={activeOrigin}
            activeTabUrl={activeTabUrl}
            settings={status.settings}
            externalDraftPassword={pendingGeneratedPassword}
            onConsumeExternalDraft={() => setPendingGeneratedPassword(null)}
            onRefresh={refreshAll}
            onToast={showToast}
          />
        ) : tab === 'generator' ? (
          <PasswordGeneratorView
            clipboardClearSeconds={status.settings.clipboardClearSeconds}
            onSaveAsCredential={(generatedPassword) => {
              setPendingGeneratedPassword(generatedPassword);
              setTab('vault');
            }}
            onToast={showToast}
          />
        ) : tab === 'notes' ? (
          <NotesView
            notes={notes}
            settings={status.settings}
            onRefresh={refreshAll}
            onToast={showToast}
          />
        ) : (
          <SettingsView
            status={status}
            initialHighlightRestore={restoreView}
            onSettingsChanged={(nextSettings) =>
              setStatus((prev) => (prev ? { ...prev, settings: nextSettings } : prev))
            }
            onStatusUpdated={(nextStatus) => {
              setStatus(nextStatus);
              refreshAll().catch(() => {});
            }}
            onToast={showToast}
          />
        )}
      </main>

      {toast && (
        <div className="fixed bottom-3 left-1/2 -translate-x-1/2 z-50 px-3 py-1.5 rounded-lg bg-[var(--bg-elevated)] border border-[var(--accent-primary)]/60 text-[11px] font-medium shadow-lg whitespace-nowrap">
          {toast}
        </div>
      )}
    </div>
  );
}
