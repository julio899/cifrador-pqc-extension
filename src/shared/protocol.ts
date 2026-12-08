import type { BackupFileEnvelope } from '../crypto/vault-envelope.js';
import type {
  AppLanguage,
  CredentialSummary,
  ExtensionSettings,
  NoteCategory,
  NoteSummary,
  RevealedNote,
  SignedMessageVerificationResult,
  VaultStatusResponse,
} from './types.js';

export type RpcRequest =
  | { type: 'VAULT_STATUS' }
  | { type: 'VAULT_INITIALIZE'; masterPassword: string }
  | { type: 'VAULT_UNLOCK'; masterPassword: string }
  | { type: 'VAULT_LOCK' }
  | { type: 'VAULT_ROTATE_MASTER'; currentPassword: string; newPassword: string }
  | { type: 'CREDENTIALS_LIST_MASKED'; tabUrl?: string }
  | { type: 'CREDENTIAL_REVEAL'; id: string }
  | {
      type: 'CREDENTIAL_SAVE';
      payload: {
        id?: string;
        portalName: string;
        origin: string;
        loginUrl: string;
        username: string;
        password: string;
        notes?: string;
        autoFillPreferred: boolean;
      };
    }
  | { type: 'CREDENTIAL_DELETE'; id: string }
  | { type: 'NOTES_LIST_MASKED' }
  | { type: 'NOTE_REVEAL'; id: string }
  | {
      type: 'NOTE_SAVE';
      payload: {
        id?: string;
        title: string;
        content: string;
        category: NoteCategory;
        pinned: boolean;
      };
    }
  | { type: 'NOTE_TOGGLE_PIN'; id: string }
  | { type: 'NOTE_DELETE'; id: string }
  | { type: 'NOTE_VERIFY_MESSAGE'; rawInput: string }
  | { type: 'SETTINGS_UPDATE'; patch: Partial<ExtensionSettings> }
  | { type: 'BACKUP_EXPORT'; masterPassword: string }
  | { type: 'BACKUP_IMPORT'; backup: BackupFileEnvelope; masterPassword: string }
  | { type: 'CLIPBOARD_SCHEDULE_CLEAR' }
  | { type: 'POPUP_FILL_ACTIVE_TAB'; id: string }
  | { type: 'CONTENT_QUERY_PORTAL' }
  | { type: 'CONTENT_REQUEST_FILL'; id?: string }
  | {
      type: 'CONTENT_OFFER_SAVE';
      username: string;
      password: string;
      portalName?: string;
    };

export interface PortalMatchAccount {
  id: string;
  portalName: string;
  username: string;
  autoFillPreferred: boolean;
  updatedAt: number;
}

export type RpcResponse =
  | { ok: true; status: VaultStatusResponse }
  | { ok: true; credentials: CredentialSummary[]; activeOrigin?: string }
  | { ok: true; revealed: { id: string; username: string; password: string; notes?: string } }
  | { ok: true; notes: NoteSummary[] }
  | { ok: true; revealedNote: RevealedNote }
  | { ok: true; verification: SignedMessageVerificationResult }
  | { ok: true; savedId: string }
  | { ok: true; deleted: true }
  | { ok: true; settings: ExtensionSettings }
  | { ok: true; backup: BackupFileEnvelope }
  | { ok: true; filled: { username: string; password: string; portalName: string } }
  | {
      ok: true;
      portalState: {
        unlocked: boolean;
        autoFillAllowed: boolean;
        promptSaveCredentials: boolean;
        origin: string;
        language: AppLanguage;
        accounts: PortalMatchAccount[];
      };
    }
  | { ok: true; ack: true }
  | { ok: false; error: string; lockedUntil?: number };
