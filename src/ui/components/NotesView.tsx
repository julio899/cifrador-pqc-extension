import { useCallback, useEffect, useMemo, useRef, useState, type FormEvent } from 'react';
import {
  Check,
  ChevronDown,
  Copy,
  Download,
  Eye,
  EyeOff,
  FileCheck2,
  FileSignature,
  FileText,
  Lock,
  Pencil,
  Plus,
  Search,
  ShieldAlert,
  ShieldCheck,
  Star,
  Trash2,
} from 'lucide-react';
import { formatArmoredSignedMessage } from '../../crypto/signed-notes.js';
import {
  formatDateTime,
  translateSystemMessage,
  type TranslationKey,
} from '../../shared/i18n.js';
import type {
  ExtensionSettings,
  NoteCategory,
  NoteSummary,
  RevealedNote,
  SignedMessageVerificationResult,
} from '../../shared/types.js';
import { useI18n } from '../i18n-context.js';
import { downloadArmoredSignedNote, downloadJsonSignedNote } from '../note-io.js';
import { callRpc, copySecretWithAutoClear } from '../rpc-client.js';

interface Props {
  notes: NoteSummary[];
  settings: ExtensionSettings;
  onRefresh: () => Promise<void>;
  onToast: (msg: string) => void;
}

type PanelMode = 'view' | 'edit' | 'verify';
type FilterScope = 'all' | 'pinned' | NoteCategory;

const CATEGORY_LABEL_KEYS: Record<NoteCategory, TranslationKey> = {
  general: 'notes.categories.general',
  seed: 'notes.categories.seed',
  apikey: 'notes.categories.apikey',
  'signed-message': 'notes.categories.signed-message',
  personal: 'notes.categories.personal',
};

const CATEGORY_OPTIONS: NoteCategory[] = [
  'signed-message',
  'general',
  'seed',
  'apikey',
  'personal',
];

const FILTER_SCOPE_KEYS: Array<[FilterScope, TranslationKey]> = [
  ['all', 'notes.filters.all'],
  ['pinned', 'notes.filters.pinned'],
  ['signed-message', 'notes.categories.signed-message'],
  ['seed', 'notes.categories.seed'],
  ['apikey', 'notes.categories.apikey'],
  ['personal', 'notes.categories.personal'],
  ['general', 'notes.categories.general'],
];

const MASKED_LINES = [
  '••••••••••••••••••••••••••••••••',
  '••••••••••••••••••••••••••••',
  '••••••••••••••••••••••••••••••••••',
];

export function NotesView({ notes, settings, onRefresh, onToast }: Props) {
  const { lang, t, formatError } = useI18n();
  const [mode, setMode] = useState<PanelMode>(() => (notes.length > 0 ? 'view' : 'edit'));
  const [selectedId, setSelectedId] = useState<string | null>(() => notes[0]?.id ?? null);
  const [dropdownOpen, setDropdownOpen] = useState(false);
  const [searchQuery, setSearchQuery] = useState('');
  const [filterScope, setFilterScope] = useState<FilterScope>('all');

  const [revealedNote, setRevealedNote] = useState<RevealedNote | null>(null);
  const [revealSecondsLeft, setRevealSecondsLeft] = useState<number>(0);
  const [copiedAction, setCopiedAction] = useState<'content' | 'signed' | null>(null);
  const [confirmDeleteId, setConfirmDeleteId] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  // Estado de editor
  const [editingId, setEditingId] = useState<string | undefined>(undefined);
  const [titleInput, setTitleInput] = useState('');
  const [contentInput, setContentInput] = useState('');
  const [categoryInput, setCategoryInput] = useState<NoteCategory>('signed-message');
  const [pinnedInput, setPinnedInput] = useState(false);

  // Estado de verificador ML-DSA-87
  const [verifyInput, setVerifyInput] = useState('');
  const [verifyResult, setVerifyResult] = useState<SignedMessageVerificationResult | null>(null);

  const dropdownRef = useRef<HTMLDivElement | null>(null);
  const revealIntervalRef = useRef<number | null>(null);
  const copiedTimerRef = useRef<number | null>(null);

  const clearRevealState = useCallback(() => {
    if (revealIntervalRef.current) {
      window.clearInterval(revealIntervalRef.current);
      revealIntervalRef.current = null;
    }
    setRevealedNote(null);
    setRevealSecondsLeft(0);
  }, []);

  useEffect(() => {
    return () => {
      if (revealIntervalRef.current) window.clearInterval(revealIntervalRef.current);
      if (copiedTimerRef.current) window.clearTimeout(copiedTimerRef.current);
    };
  }, []);

  // Sincronizar selección cuando cambia la lista de notas
  useEffect(() => {
    if (notes.length === 0) {
      setSelectedId(null);
      clearRevealState();
      if (mode === 'view') {
        setMode('edit');
      }
      return;
    }
    if (!selectedId || !notes.some((n) => n.id === selectedId)) {
      setSelectedId(notes[0]!.id);
      clearRevealState();
    }
  }, [notes, selectedId, mode, clearRevealState]);

  // Cerrar el desplegable de la esquina al hacer clic fuera
  useEffect(() => {
    if (!dropdownOpen) return;
    const handleOutsideClick = (event: MouseEvent) => {
      if (dropdownRef.current && !dropdownRef.current.contains(event.target as Node)) {
        setDropdownOpen(false);
      }
    };
    document.addEventListener('mousedown', handleOutsideClick);
    return () => document.removeEventListener('mousedown', handleOutsideClick);
  }, [dropdownOpen]);

  const selectedSummary = useMemo(
    () => notes.find((n) => n.id === selectedId) ?? null,
    [notes, selectedId],
  );

  const filteredDropdownNotes = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    return notes.filter((note) => {
      if (filterScope === 'pinned' && !note.pinned) return false;
      if (filterScope !== 'all' && filterScope !== 'pinned' && note.category !== filterScope) {
        return false;
      }
      if (!q) return true;
      return note.title.toLowerCase().includes(q);
    });
  }, [notes, searchQuery, filterScope]);

  const revealDurationSeconds = Math.max(5, settings.revealTimeoutSeconds);
  const isCurrentRevealed = Boolean(
    selectedSummary && revealedNote && revealedNote.id === selectedSummary.id,
  );

  async function fetchRevealedNote(id: string): Promise<RevealedNote> {
    const res = await callRpc<{ ok: true; revealedNote: RevealedNote }>({
      type: 'NOTE_REVEAL',
      id,
    });
    return res.revealedNote;
  }

  function startRevealCountdown(note: RevealedNote) {
    if (revealIntervalRef.current) {
      window.clearInterval(revealIntervalRef.current);
      revealIntervalRef.current = null;
    }
    setRevealedNote(note);
    setRevealSecondsLeft(revealDurationSeconds);

    const expiresAt = Date.now() + revealDurationSeconds * 1000;
    revealIntervalRef.current = window.setInterval(() => {
      const remaining = Math.ceil((expiresAt - Date.now()) / 1000);
      if (remaining <= 0) {
        clearRevealState();
      } else {
        setRevealSecondsLeft(remaining);
      }
    }, 500);
  }

  async function handleToggleReveal() {
    if (!selectedSummary) return;
    if (isCurrentRevealed) {
      clearRevealState();
      return;
    }

    setBusy(true);
    try {
      const revealed = await fetchRevealedNote(selectedSummary.id);
      startRevealCountdown(revealed);
      if (!revealed.signatureValid) {
        onToast(t('notes.viewer.warnInvalidSignature'));
      }
    } catch (err) {
      onToast(formatError(err, 'notes.viewer.errDecryptFallback'));
    } finally {
      setBusy(false);
    }
  }

  function handleSelectNote(id: string) {
    clearRevealState();
    setConfirmDeleteId(null);
    setSelectedId(id);
    setDropdownOpen(false);
    setMode('view');
  }

  function openNewEditor() {
    clearRevealState();
    setConfirmDeleteId(null);
    setDropdownOpen(false);
    setEditingId(undefined);
    setTitleInput('');
    setContentInput('');
    setCategoryInput('signed-message');
    setPinnedInput(false);
    setMode('edit');
  }

  async function openEditForSelected() {
    if (!selectedSummary) return;
    setBusy(true);
    try {
      const data =
        isCurrentRevealed && revealedNote
          ? revealedNote
          : await fetchRevealedNote(selectedSummary.id);
      clearRevealState();
      setConfirmDeleteId(null);
      setEditingId(data.id);
      setTitleInput(data.title);
      setContentInput(data.content);
      setCategoryInput(data.category);
      setPinnedInput(data.pinned);
      setMode('edit');
    } catch (err) {
      onToast(formatError(err, 'notes.editor.errLoadEdit'));
    } finally {
      setBusy(false);
    }
  }

  function openVerifier() {
    setDropdownOpen(false);
    setConfirmDeleteId(null);
    setVerifyResult(null);
    setMode('verify');
  }

  async function handleSaveNote(e: FormEvent) {
    e.preventDefault();
    const cleanTitle = titleInput.replace(/[\r\n]+/g, ' ').trim();
    if (!cleanTitle) {
      onToast(t('notes.editor.errEmptyTitle'));
      return;
    }
    if (!contentInput.trim()) {
      onToast(t('notes.editor.errEmptyContent'));
      return;
    }

    setBusy(true);
    try {
      const res = await callRpc<{ ok: true; savedId: string }>({
        type: 'NOTE_SAVE',
        payload: {
          id: editingId,
          title: cleanTitle,
          content: contentInput,
          category: categoryInput,
          pinned: pinnedInput,
        },
      });
      clearRevealState();
      await onRefresh();
      setSelectedId(res.savedId);
      setMode('view');
      onToast(t('notes.editor.toastSaved'));
    } catch (err) {
      onToast(formatError(err, 'notes.editor.errSaveFallback'));
    } finally {
      setBusy(false);
    }
  }

  async function handleTogglePin(id: string) {
    try {
      await callRpc({ type: 'NOTE_TOGGLE_PIN', id });
      await onRefresh();
    } catch (err) {
      onToast(formatError(err, 'notes.viewer.errPinFallback'));
    }
  }

  async function handleDeleteNote(id: string) {
    setBusy(true);
    try {
      await callRpc({ type: 'NOTE_DELETE', id });
      clearRevealState();
      setConfirmDeleteId(null);
      await onRefresh();
      onToast(t('notes.viewer.toastDeleted'));
    } catch (err) {
      onToast(formatError(err, 'notes.viewer.errDeleteFallback'));
    } finally {
      setBusy(false);
    }
  }

  function markCopied(kind: 'content' | 'signed') {
    setCopiedAction(kind);
    if (copiedTimerRef.current) window.clearTimeout(copiedTimerRef.current);
    copiedTimerRef.current = window.setTimeout(() => {
      setCopiedAction((curr) => (curr === kind ? null : curr));
    }, 2000);
  }

  async function getEnvelopeForSelected() {
    if (!selectedSummary) return null;
    const data =
      isCurrentRevealed && revealedNote
        ? revealedNote
        : await fetchRevealedNote(selectedSummary.id);
    return data;
  }

  async function handleCopyContent() {
    if (!selectedSummary) return;
    try {
      const data = await getEnvelopeForSelected();
      if (!data) return;
      const msg = await copySecretWithAutoClear(data.content, settings.clipboardClearSeconds, lang);
      markCopied('content');
      onToast(msg);
    } catch (err) {
      onToast(formatError(err, 'notes.viewer.errCopyContent'));
    }
  }

  async function handleCopySignedBlock() {
    if (!selectedSummary) return;
    try {
      const data = await getEnvelopeForSelected();
      if (!data) return;
      const armored = formatArmoredSignedMessage(data.signedEnvelope);
      await navigator.clipboard.writeText(armored);
      markCopied('signed');
      onToast(t('notes.viewer.toastSignedCopied'));
    } catch (err) {
      onToast(formatError(err, 'notes.viewer.errCopySigned'));
    }
  }

  async function handleDownload(kind: 'txt' | 'json') {
    if (!selectedSummary) return;
    try {
      const data = await getEnvelopeForSelected();
      if (!data) return;
      const filename =
        kind === 'txt'
          ? downloadArmoredSignedNote(data.signedEnvelope)
          : downloadJsonSignedNote(data.signedEnvelope);
      onToast(t('notes.viewer.toastDownloaded', { filename }));
    } catch (err) {
      onToast(formatError(err, 'notes.viewer.errDownload'));
    }
  }

  async function handleVerifyMessage(e: FormEvent) {
    e.preventDefault();
    if (!verifyInput.trim()) {
      onToast(t('notes.verifier.errEmptyVerify'));
      return;
    }
    setBusy(true);
    try {
      const res = await callRpc<{ ok: true; verification: SignedMessageVerificationResult }>({
        type: 'NOTE_VERIFY_MESSAGE',
        rawInput: verifyInput,
      });
      setVerifyResult(res.verification);
    } catch (err) {
      onToast(formatError(err, 'notes.verifier.errVerifyFallback'));
    } finally {
      setBusy(false);
    }
  }

  const contentLinesCount = contentInput ? contentInput.split('\n').length : 0;

  return (
    <div className="flex flex-col h-full">
      {/* Cabecera: acciones rápidas a la izquierda y desplegable de títulos en la esquina superior derecha */}
      <div className="px-3 py-2.5 border-b border-[var(--border-subtle)] bg-[var(--bg-surface)] flex items-center justify-between gap-2">
        <div className="flex items-center gap-1.5 shrink-0">
          <button
            type="button"
            onClick={openNewEditor}
            className={`px-2 py-1.5 rounded-lg text-[11px] font-semibold flex items-center gap-1 transition cursor-pointer ${
              mode === 'edit' && !editingId
                ? 'bg-[var(--accent-solid)] text-white'
                : 'bg-[var(--bg-base)] border border-[var(--border-subtle)] text-[var(--text-primary)] hover:border-[var(--accent-primary)]'
            }`}
          >
            <Plus className="w-3.5 h-3.5" />
            {t('notes.toolbar.newBtn')}
          </button>

          <button
            type="button"
            onClick={openVerifier}
            title={t('notes.toolbar.verifyTitle')}
            className={`px-2 py-1.5 rounded-lg text-[11px] font-semibold flex items-center gap-1 transition cursor-pointer ${
              mode === 'verify'
                ? 'bg-[var(--accent-solid)] text-white'
                : 'bg-[var(--bg-base)] border border-[var(--border-subtle)] text-[var(--text-secondary)] hover:text-[var(--text-primary)] hover:border-[var(--accent-primary)]'
            }`}
          >
            <FileCheck2 className="w-3.5 h-3.5" />
            {t('notes.toolbar.verifyBtn')}
          </button>
        </div>

        {/* Selector desplegable de títulos en la esquina superior derecha */}
        <div ref={dropdownRef} className="relative min-w-0">
          <button
            type="button"
            onClick={() => setDropdownOpen((open) => !open)}
            aria-expanded={dropdownOpen}
            aria-label={t('notes.toolbar.selectSavedAria')}
            className="max-w-[190px] px-2.5 py-1.5 rounded-lg text-[11px] font-semibold bg-[var(--bg-base)] border border-[var(--border-subtle)] hover:border-[var(--accent-primary)] flex items-center gap-1.5 transition cursor-pointer"
          >
            {selectedSummary?.pinned && (
              <Star className="w-3 h-3 shrink-0 text-amber-400 fill-amber-400" />
            )}
            <span className="truncate">
              {selectedSummary
                ? selectedSummary.title
                : t('notes.toolbar.notesCount', { count: notes.length })}
            </span>
            <span className="text-[10px] font-mono-secure text-[var(--text-secondary)] shrink-0">
              ({notes.length})
            </span>
            <ChevronDown
              className={`w-3.5 h-3.5 shrink-0 text-[var(--text-secondary)] transition-transform ${
                dropdownOpen ? 'rotate-180' : ''
              }`}
            />
          </button>

          {dropdownOpen && (
            <div className="absolute right-0 top-full mt-1.5 w-72 max-w-[calc(100vw-24px)] rounded-xl bg-[var(--bg-surface)] border border-[var(--border-subtle)] shadow-2xl z-30 p-2 space-y-2">
              <div className="relative">
                <Search className="w-3.5 h-3.5 absolute left-2.5 top-1/2 -translate-y-1/2 text-[var(--text-secondary)]" />
                <input
                  type="text"
                  value={searchQuery}
                  onChange={(e) => setSearchQuery(e.target.value)}
                  placeholder={t('notes.toolbar.filterPlaceholder')}
                  className="w-full pl-8 pr-2.5 py-1.5 rounded-lg text-[11px] bg-[var(--bg-base)] border border-[var(--border-subtle)] focus:outline-none focus:border-[var(--accent-primary)]"
                />
              </div>

              <div className="flex flex-wrap gap-1">
                {FILTER_SCOPE_KEYS.map(([scope, labelKey]) => (
                  <button
                    key={scope}
                    type="button"
                    onClick={() => setFilterScope(scope)}
                    className={`px-1.5 py-0.5 rounded text-[10px] font-medium border cursor-pointer transition ${
                      filterScope === scope
                        ? 'bg-[var(--accent-solid)] text-white border-transparent'
                        : 'bg-[var(--bg-base)] text-[var(--text-secondary)] border-[var(--border-subtle)] hover:text-[var(--text-primary)]'
                    }`}
                  >
                    {t(labelKey)}
                  </button>
                ))}
              </div>

              <div className="max-h-52 overflow-y-auto space-y-1 pr-0.5">
                {filteredDropdownNotes.length === 0 ? (
                  <div className="py-4 text-center text-[11px] text-[var(--text-secondary)]">
                    {notes.length === 0
                      ? t('notes.toolbar.emptySaved')
                      : t('notes.toolbar.emptyFilter')}
                  </div>
                ) : (
                  filteredDropdownNotes.map((item) => {
                    const active = item.id === selectedId && mode === 'view';
                    return (
                      <button
                        key={item.id}
                        type="button"
                        onClick={() => handleSelectNote(item.id)}
                        className={`w-full text-left px-2.5 py-1.5 rounded-lg border transition flex items-center justify-between gap-2 cursor-pointer ${
                          active
                            ? 'bg-[var(--bg-elevated)] border-[var(--accent-primary)]'
                            : 'bg-[var(--bg-base)] border-transparent hover:border-[var(--border-subtle)]'
                        }`}
                      >
                        <div className="min-w-0 flex-1">
                          <div className="flex items-center gap-1">
                            {item.pinned && (
                              <Star className="w-3 h-3 shrink-0 text-amber-400 fill-amber-400" />
                            )}
                            <span className="text-[11px] font-semibold truncate text-[var(--text-primary)]">
                              {item.title}
                            </span>
                          </div>
                          <div className="text-[10px] text-[var(--text-secondary)] truncate">
                            {t(CATEGORY_LABEL_KEYS[item.category])} ·{' '}
                            {formatDateTime(item.updatedAt, lang, false)}
                          </div>
                        </div>
                        <Lock className="w-3 h-3 shrink-0 text-[var(--text-secondary)] opacity-75" />
                      </button>
                    );
                  })
                )}
              </div>
            </div>
          )}
        </div>
      </div>

      {/* Cuerpo principal */}
      <div className="flex-1 overflow-y-auto p-3 space-y-3">
        {mode === 'edit' && (
          <form
            onSubmit={handleSaveNote}
            className="rounded-xl p-3.5 bg-[var(--bg-surface)] border border-[var(--border-subtle)] space-y-3"
          >
            <div className="flex items-center justify-between gap-2">
              <div className="flex items-center gap-1.5">
                <FileSignature className="w-4 h-4 text-[var(--accent-primary)]" />
                <h2 className="font-display text-xs font-bold">
                  {editingId ? t('notes.editor.titleEdit') : t('notes.editor.titleNew')}
                </h2>
              </div>
              <button
                type="button"
                onClick={() => setPinnedInput((p) => !p)}
                title={pinnedInput ? t('notes.editor.unpinTitle') : t('notes.editor.pinTitle')}
                className={`px-2 py-1 rounded-lg text-[10px] font-semibold border flex items-center gap-1 cursor-pointer transition ${
                  pinnedInput
                    ? 'border-amber-400/50 bg-amber-500/10 text-amber-400'
                    : 'border-[var(--border-subtle)] bg-[var(--bg-base)] text-[var(--text-secondary)]'
                }`}
              >
                <Star className={`w-3 h-3 ${pinnedInput ? 'fill-amber-400' : ''}`} />
                {pinnedInput ? t('notes.editor.pinnedBtn') : t('notes.editor.pinBtn')}
              </button>
            </div>

            <div>
              <label className="block text-[11px] font-medium text-[var(--text-secondary)] mb-1">
                {t('notes.editor.titleLabel')}
              </label>
              <input
                type="text"
                value={titleInput}
                onChange={(e) => setTitleInput(e.target.value)}
                placeholder={t('notes.editor.titlePlaceholder')}
                className="w-full px-3 py-2 rounded-lg text-xs bg-[var(--bg-base)] border border-[var(--border-subtle)] focus:outline-none focus:border-[var(--accent-primary)]"
                required
              />
            </div>

            <div>
              <label className="block text-[11px] font-medium text-[var(--text-secondary)] mb-1">
                {t('notes.editor.tagLabel')}
              </label>
              <div className="flex flex-wrap gap-1.5">
                {CATEGORY_OPTIONS.map((cat) => (
                  <button
                    key={cat}
                    type="button"
                    onClick={() => setCategoryInput(cat)}
                    className={`px-2 py-1 rounded-md text-[10px] font-semibold border cursor-pointer transition ${
                      categoryInput === cat
                        ? 'bg-[var(--accent-solid)] text-white border-transparent'
                        : 'bg-[var(--bg-base)] text-[var(--text-secondary)] border-[var(--border-subtle)] hover:text-[var(--text-primary)]'
                    }`}
                  >
                    {t(CATEGORY_LABEL_KEYS[cat])}
                  </button>
                ))}
              </div>
            </div>

            <div>
              <div className="flex items-center justify-between mb-1">
                <label className="text-[11px] font-medium text-[var(--text-secondary)]">
                  {t('notes.editor.contentLabel')}
                </label>
                <span className="text-[10px] font-mono-secure text-[var(--text-secondary)]">
                  {t('notes.editor.statsCount', {
                    chars: contentInput.length,
                    lines: contentLinesCount,
                  })}
                </span>
              </div>
              <textarea
                rows={7}
                value={contentInput}
                onChange={(e) => setContentInput(e.target.value)}
                placeholder={t('notes.editor.contentLabel')}
                className="w-full px-3 py-2 rounded-lg text-xs font-mono-secure bg-[var(--bg-base)] border border-[var(--border-subtle)] focus:outline-none focus:border-[var(--accent-primary)] resize-y leading-relaxed"
                required
              />
            </div>

            <div className="text-[10px] text-[var(--text-secondary)] flex items-center gap-1.5">
              <ShieldCheck className="w-3.5 h-3.5 text-[var(--status-verified)] shrink-0" />
              <span>{t('notes.editor.securityNotice')}</span>
            </div>

            <div className="flex items-center justify-end gap-2 pt-1">
              {notes.length > 0 && (
                <button
                  type="button"
                  onClick={() => setMode('view')}
                  className="px-3 py-1.5 rounded-lg text-xs border border-[var(--border-subtle)] text-[var(--text-secondary)] hover:text-[var(--text-primary)] cursor-pointer"
                >
                  {t('notes.editor.cancelBtn')}
                </button>
              )}
              <button
                type="submit"
                disabled={busy}
                className="px-3.5 py-2 rounded-lg text-xs font-semibold bg-[var(--accent-solid)] text-white hover:opacity-95 disabled:opacity-60 flex items-center gap-1.5 cursor-pointer"
              >
                <FileSignature className="w-3.5 h-3.5" />
                {busy ? t('notes.editor.signingBtn') : t('notes.editor.signAndSaveBtn')}
              </button>
            </div>
          </form>
        )}

        {mode === 'verify' && (
          <div className="rounded-xl p-3.5 bg-[var(--bg-surface)] border border-[var(--border-subtle)] space-y-3">
            <div className="flex items-center justify-between gap-2">
              <div className="flex items-center gap-1.5">
                <FileCheck2 className="w-4 h-4 text-[var(--accent-primary)]" />
                <h2 className="font-display text-xs font-bold">
                  {t('notes.verifier.title')}
                </h2>
              </div>
              {notes.length > 0 && (
                <button
                  type="button"
                  onClick={() => setMode('view')}
                  className="text-[11px] text-[var(--accent-primary)] hover:underline cursor-pointer"
                >
                  {t('notes.verifier.backToNotes')}
                </button>
              )}
            </div>

            <form onSubmit={handleVerifyMessage} className="space-y-2.5">
              <textarea
                rows={6}
                value={verifyInput}
                onChange={(e) => {
                  setVerifyInput(e.target.value);
                  setVerifyResult(null);
                }}
                placeholder={t('notes.verifier.placeholder')}
                className="w-full px-3 py-2 rounded-lg text-[11px] font-mono-secure bg-[var(--bg-base)] border border-[var(--border-subtle)] focus:outline-none focus:border-[var(--accent-primary)] resize-y"
              />

              <div className="flex items-center justify-between gap-2">
                <div className="flex items-center gap-1.5">
                  {revealedNote && (
                    <button
                      type="button"
                      onClick={() => {
                        setVerifyInput(formatArmoredSignedMessage(revealedNote.signedEnvelope));
                        setVerifyResult(null);
                      }}
                      className="px-2 py-1.5 rounded-lg text-[10px] font-semibold bg-[var(--bg-base)] border border-[var(--border-subtle)] text-[var(--text-secondary)] hover:text-[var(--text-primary)] cursor-pointer"
                    >
                      {t('notes.verifier.loadActiveBtn')}
                    </button>
                  )}
                  {verifyInput && (
                    <button
                      type="button"
                      onClick={() => {
                        setVerifyInput('');
                        setVerifyResult(null);
                      }}
                      className="px-2 py-1.5 rounded-lg text-[10px] text-[var(--text-secondary)] hover:text-[var(--text-primary)] cursor-pointer"
                    >
                      {t('notes.verifier.clearBtn')}
                    </button>
                  )}
                </div>

                <button
                  type="submit"
                  disabled={busy}
                  className="px-3 py-1.5 rounded-lg text-xs font-semibold bg-[var(--accent-solid)] text-white hover:opacity-95 disabled:opacity-60 cursor-pointer"
                >
                  {busy ? t('notes.verifier.verifyingBtn') : t('notes.verifier.verifySubmitBtn')}
                </button>
              </div>
            </form>

            {verifyResult && (
              <div
                className={`rounded-xl p-3 border space-y-2 ${
                  verifyResult.valid
                    ? 'bg-emerald-500/10 border-emerald-500/40'
                    : 'bg-rose-500/10 border-rose-500/40'
                }`}
              >
                <div className="flex items-center justify-between gap-2">
                  <div
                    className={`flex items-center gap-1.5 text-xs font-bold ${
                      verifyResult.valid ? 'text-[var(--status-verified)]' : 'text-rose-400'
                    }`}
                  >
                    {verifyResult.valid ? (
                      <ShieldCheck className="w-4 h-4" />
                    ) : (
                      <ShieldAlert className="w-4 h-4" />
                    )}
                    {verifyResult.valid
                      ? t('notes.verifier.validSignature')
                      : t('notes.verifier.invalidSignature')}
                  </div>

                  {verifyResult.valid && (
                    <span className="px-1.5 py-0.5 rounded text-[9px] font-semibold bg-[var(--bg-base)] border border-[var(--border-subtle)] text-[var(--text-primary)]">
                      {verifyResult.trustedOwnVault
                        ? t('notes.verifier.ownVaultBadge')
                        : t('notes.verifier.externalSignerBadge')}
                    </span>
                  )}
                </div>

                {verifyResult.valid ? (
                  <div className="space-y-1.5 text-[11px]">
                    <div className="font-semibold text-[var(--text-primary)]">
                      {verifyResult.title}
                    </div>
                    <div className="text-[10px] font-mono-secure text-[var(--text-secondary)] space-y-0.5">
                      <div>
                        {t('notes.verifier.dateLabel')}{' '}
                        {verifyResult.signedAt
                          ? formatDateTime(verifyResult.signedAt, lang)
                          : '—'}
                      </div>
                      <div className="truncate">
                        {t('notes.verifier.signerSha384Label')}{' '}
                        {verifyResult.signerDsaFingerprintSha384?.slice(0, 32)}…
                      </div>
                      <div className="truncate">
                        {t('notes.verifier.digestSha384Label')}{' '}
                        {verifyResult.contentSha384?.slice(0, 32)}…
                      </div>
                    </div>
                    <pre className="p-2 rounded-lg bg-[var(--bg-base)] border border-[var(--border-subtle)] text-[11px] font-mono-secure whitespace-pre-wrap break-words max-h-40 overflow-y-auto">
                      {verifyResult.content}
                    </pre>
                  </div>
                ) : (
                  <div className="text-[11px] text-rose-400">
                    {verifyResult.error ? translateSystemMessage(verifyResult.error, lang) : ''}
                  </div>
                )}
              </div>
            )}
          </div>
        )}

        {mode === 'view' && selectedSummary && (
          <div className="rounded-xl p-3.5 bg-[var(--bg-surface)] border border-[var(--border-subtle)] space-y-3">
            {/* Encabezado de nota */}
            <div className="flex items-start justify-between gap-2">
              <div className="min-w-0 flex-1 space-y-1">
                <div className="flex items-center gap-1.5 flex-wrap">
                  <h2 className="font-display text-sm font-bold text-[var(--text-primary)] break-words">
                    {selectedSummary.title}
                  </h2>
                  <span className="px-1.5 py-0.5 rounded text-[9px] font-semibold bg-sky-500/15 text-[var(--accent-primary)]">
                    {t(CATEGORY_LABEL_KEYS[selectedSummary.category])}
                  </span>
                </div>
                <div className="text-[10px] text-[var(--text-secondary)] flex items-center gap-1.5 flex-wrap">
                  <span>{formatDateTime(selectedSummary.updatedAt, lang)}</span>
                  <span>·</span>
                  {isCurrentRevealed && revealedNote ? (
                    <span
                      className={`inline-flex items-center gap-1 font-semibold ${
                        revealedNote.signatureValid
                          ? 'text-[var(--status-verified)]'
                          : 'text-rose-400'
                      }`}
                    >
                      <ShieldCheck className="w-3 h-3" />
                      {revealedNote.signatureValid
                        ? t('notes.viewer.signatureVerified')
                        : t('notes.viewer.signatureInvalid')}
                    </span>
                  ) : (
                    <span className="font-mono-secure">ML-KEM-1024 · AES-256-GCM</span>
                  )}
                </div>
              </div>

              <div className="flex items-center gap-1 shrink-0">
                <button
                  type="button"
                  onClick={() => handleTogglePin(selectedSummary.id)}
                  title={
                    selectedSummary.pinned
                      ? t('notes.viewer.unpinTitle')
                      : t('notes.viewer.pinTitle')
                  }
                  className="p-1.5 rounded-lg text-[var(--text-secondary)] hover:text-amber-400 hover:bg-[var(--bg-elevated)] cursor-pointer"
                >
                  <Star
                    className={`w-3.5 h-3.5 ${
                      selectedSummary.pinned ? 'text-amber-400 fill-amber-400' : ''
                    }`}
                  />
                </button>
                <button
                  type="button"
                  onClick={openEditForSelected}
                  disabled={busy}
                  title={t('notes.viewer.editTitle')}
                  className="p-1.5 rounded-lg text-[var(--text-secondary)] hover:text-[var(--text-primary)] hover:bg-[var(--bg-elevated)] cursor-pointer"
                >
                  <Pencil className="w-3.5 h-3.5" />
                </button>
                {confirmDeleteId === selectedSummary.id ? (
                  <button
                    type="button"
                    onClick={() => handleDeleteNote(selectedSummary.id)}
                    disabled={busy}
                    className="px-2 py-1 rounded-md text-[10px] font-semibold bg-rose-600 text-white cursor-pointer"
                  >
                    {t('notes.viewer.confirmBtn')}
                  </button>
                ) : (
                  <button
                    type="button"
                    onClick={() => setConfirmDeleteId(selectedSummary.id)}
                    title={t('notes.viewer.deleteTitle')}
                    className="p-1.5 rounded-lg text-[var(--text-secondary)] hover:text-rose-400 hover:bg-[var(--bg-elevated)] cursor-pointer"
                  >
                    <Trash2 className="w-3.5 h-3.5" />
                  </button>
                )}
              </div>
            </div>

            {/* Caja de mensaje ofuscado con botón de Ojo en esquina */}
            <div className="rounded-xl bg-[var(--bg-base)] border border-[var(--border-subtle)] p-3 space-y-2">
              <div className="flex items-center justify-between gap-2">
                <span className="text-[10px] font-mono-secure uppercase tracking-wider text-[var(--text-secondary)]">
                  {isCurrentRevealed
                    ? t('notes.viewer.decryptedCountdown', { seconds: revealSecondsLeft })
                    : t('notes.viewer.obfuscatedHint')}
                </span>

                <button
                  type="button"
                  onClick={handleToggleReveal}
                  disabled={busy}
                  aria-label={
                    isCurrentRevealed ? t('notes.viewer.hideAria') : t('notes.viewer.revealAria')
                  }
                  title={
                    isCurrentRevealed ? t('notes.viewer.hideAria') : t('notes.viewer.revealAria')
                  }
                  className={`px-2 py-1 rounded-lg border text-[11px] font-semibold flex items-center gap-1 transition cursor-pointer ${
                    isCurrentRevealed
                      ? 'border-[var(--accent-primary)]/50 bg-[var(--accent-primary)]/10 text-[var(--accent-primary)]'
                      : 'border-[var(--border-subtle)] bg-[var(--bg-surface)] text-[var(--text-primary)] hover:border-[var(--accent-primary)]'
                  }`}
                >
                  {isCurrentRevealed ? (
                    <>
                      <EyeOff className="w-3.5 h-3.5" />
                      {t('notes.viewer.hideBtn')}
                    </>
                  ) : (
                    <>
                      <Eye className="w-3.5 h-3.5" />
                      {t('notes.viewer.revealBtn')}
                    </>
                  )}
                </button>
              </div>

              {isCurrentRevealed && revealedNote ? (
                <>
                  <div className="h-1 w-full rounded-full bg-[var(--bg-surface)] overflow-hidden">
                    <div
                      className="h-full rounded-full bg-[var(--accent-primary)] transition-all duration-500"
                      style={{
                        width: `${Math.max(
                          0,
                          Math.min(100, Math.round((revealSecondsLeft / revealDurationSeconds) * 100)),
                        )}%`,
                      }}
                    />
                  </div>
                  <pre className="text-xs font-mono-secure text-[var(--text-primary)] whitespace-pre-wrap break-words max-h-56 overflow-y-auto leading-relaxed select-text">
                    {revealedNote.content}
                  </pre>
                  <div className="pt-1 border-t border-[var(--border-subtle)] text-[10px] font-mono-secure text-[var(--text-secondary)] truncate">
                    SHA-384: {revealedNote.contentSha384.slice(0, 36)}…
                  </div>
                </>
              ) : (
                <div className="py-2 space-y-1.5 select-none">
                  {MASKED_LINES.map((line, idx) => (
                    <div
                      key={idx}
                      className="font-mono-secure text-xs text-[var(--text-secondary)] tracking-widest opacity-65 blur-[1.5px]"
                    >
                      {line}
                    </div>
                  ))}
                </div>
              )}
            </div>

            {/* Botones de acción enriquecidos */}
            <div className="grid grid-cols-2 gap-1.5">
              <button
                type="button"
                onClick={handleCopyContent}
                className={`px-2.5 py-2 rounded-lg border text-[11px] font-semibold flex items-center justify-center gap-1.5 transition cursor-pointer ${
                  copiedAction === 'content'
                    ? 'border-emerald-500/40 bg-emerald-500/10 text-[var(--status-verified)]'
                    : 'border-[var(--border-subtle)] bg-[var(--bg-base)] text-[var(--text-primary)] hover:border-[var(--accent-primary)]'
                }`}
              >
                {copiedAction === 'content' ? (
                  <Check className="w-3.5 h-3.5" />
                ) : (
                  <Copy className="w-3.5 h-3.5" />
                )}
                {copiedAction === 'content'
                  ? t('notes.viewer.copiedBtn')
                  : t('notes.viewer.copyContentBtn')}
              </button>

              <button
                type="button"
                onClick={handleCopySignedBlock}
                className={`px-2.5 py-2 rounded-lg border text-[11px] font-semibold flex items-center justify-center gap-1.5 transition cursor-pointer ${
                  copiedAction === 'signed'
                    ? 'border-emerald-500/40 bg-emerald-500/10 text-[var(--status-verified)]'
                    : 'border-transparent bg-[var(--accent-solid)] text-white hover:opacity-95'
                }`}
              >
                {copiedAction === 'signed' ? (
                  <Check className="w-3.5 h-3.5" />
                ) : (
                  <FileSignature className="w-3.5 h-3.5" />
                )}
                {copiedAction === 'signed'
                  ? t('notes.viewer.signedCopiedBtn')
                  : t('notes.viewer.copySignedBtn')}
              </button>

              <button
                type="button"
                onClick={() => handleDownload('txt')}
                className="px-2.5 py-1.5 rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-base)] text-[11px] font-medium text-[var(--text-secondary)] hover:text-[var(--text-primary)] hover:border-[var(--accent-primary)] flex items-center justify-center gap-1.5 transition cursor-pointer"
              >
                <FileText className="w-3.5 h-3.5" />
                {t('notes.viewer.downloadTxtBtn')}
              </button>

              <button
                type="button"
                onClick={() => handleDownload('json')}
                className="px-2.5 py-1.5 rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-base)] text-[11px] font-medium text-[var(--text-secondary)] hover:text-[var(--text-primary)] hover:border-[var(--accent-primary)] flex items-center justify-center gap-1.5 transition cursor-pointer"
              >
                <Download className="w-3.5 h-3.5" />
                {t('notes.viewer.downloadJsonBtn')}
              </button>
            </div>
          </div>
        )}
      </div>
    </div>
  );
}
