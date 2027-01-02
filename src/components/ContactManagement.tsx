"use client";

import { useHasShards } from '@/components/recovery/use-has-shards';
import React, { useState, useEffect, useCallback, useRef } from 'react';
import { UNPROTECTED_CONTACT_ROWS_LINE } from '@/lib/contacts/unprotected-rows-copy';
import { blockedPersonIndex, derivedIdOfStoredRow } from '@/lib/trust/admit-person';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { Label } from '@/components/ui/label';
import { Alert, AlertDescription, AlertTitle } from '@/components/ui/alert';
import {
  Shield, UserPlus, Search, Share2,
  Check, Edit, Download, Upload, RefreshCw, FileJson,
  ShieldCheck, Copy, MoreHorizontal, Users
} from 'lucide-react';
import {
  Dialog, DialogContent, DialogDescription, DialogHeader,
  DialogTitle, DialogFooter
} from '@/components/ui/dialog';
import {
  DropdownMenu, DropdownMenuContent, DropdownMenuItem,
  DropdownMenuLabel, DropdownMenuSeparator, DropdownMenuTrigger
} from '@/components/ui/dropdown-menu';
import { Textarea } from '@/components/ui/textarea';
import { ContactShareDialog } from '@/components/ContactShareDialog';
import { ImportContactsDialog } from '@/components/ImportContactsDialog';
import { ShardGiveDialog } from '@/components/ShardGiveDialog';
import { MasterAddressBookList } from '@/components/contacts/MasterAddressBookList';
import { BOOK_SORTS, sortBookContacts, type BookSort } from '@/components/contacts/sort-book';
import { ContactActionCard } from '@/components/contacts/ContactActionCard';
import { bulkResultLines, deleteReach, runBulkAct, standsInBook, staySelected, type ActOutcome, type BulkAct } from '@/components/contacts/bulk-act';
import { ContactVisibilityControl } from '@/components/contacts/ContactVisibilityControl';
import { KnowStatusNotice } from '@/components/trust/KnowRunNotices';
import { VivreCaution } from '@/components/VivreBurn';
import { contactHasDistress } from '@/lib/trust/distress';
import { InviteToSvrntyDialog } from '@/components/contacts/InviteToSvrntyDialog';
import { ContactDeliveryDialog } from '@/components/settings/ContactDeliveryDialog';
import { contactDeliveryPatch, type ContactDeliveryChoice } from '@/components/settings/delivery-actions';
import { DELIVERY_COPY } from '@/components/settings/delivery-copy';
import { CardMenuItem } from '@/components/ui/CardActionMenu';
import { FirstVisitHint } from '@/components/ui/FirstVisitHint';
import { ContactMethodLink } from '@/components/contacts/ContactMethodLink';
import { safeEmailLink, safePhoneLink } from '@/lib/contacts/safe-contact-link';
import { VerifySheet } from '@/components/verify/VerifySheet';
import { VERIFY_ENTRY_COPY } from '@/components/verify/verify-copy';
import { trustItemShown } from '@/lib/trust/trust-item';
import { useTrustMirrorTick } from '@/lib/trust/use-trust-mirror-tick';
import { isSvrnNetworkContact } from '@/lib/contacts/is-svrn-contact';
import { UNNAMED, contactLabel } from '@/lib/contacts/contact-label';
import { contactRecordToEdge, edgeTrusted } from '@/lib/trust/contact-edge';
import { contactKeyFields, currentFingerprintOf, VerificationKeyChanged, ownerHasVerified, type OwnerLocalVerify } from '@/lib/trust/trust-recipe';
import { livingEdgeStatus } from '@/lib/trust/living-edge-status';
import { visualForEdge } from '@/components/trust/trust-phase-visual';
import {
  bindLinkTarget,
  defaultShareSettings,
  isPendingSvrntyContact,
  readShareSettings,
  type ContactShareSettings,
} from '@/lib/contacts/contact-lane';
import { createRelay } from '@/lib/sync/relay';
import { VaultExportDialog } from '@/components/export/VaultExportDialog';
import { ExportAuthGate } from '@/components/export/ExportAuthGate';
import { solarEmber as E } from '@/components/recovery/solar-ember';
import {
  getAllContacts, listReadableContacts, assertBookOpens, UnreadableContactRows, hasUnprotectedContactRows, addContactByHand, addContactFromFile, updateContact, unblockPerson, ownerVerifyContact, ContactAlreadyHere, AddBlockedError, refuseIfBlocked,
  getContact, getContactByFingerprint, readBeaconKeyRecord, ContactRefused, recordFirstIdentity,
  readRemovedList, dropRemovedForOwner,
  type ContactRecord,
} from '@/lib/identity/client-store';
import { wasRemovedBefore } from '@/lib/trust/readd-removed';
import { publicKeyOf as beaconPublicKeyOf } from '@/lib/identity/beacon-key-record';
import { ownBeaconFrom, knownBeaconOf, decideBeaconIntake, updateLineAfterBackfill } from '@/lib/trust/beacon-contact-key';
import { backfillContactBeaconKey, backfillContactBeaconSigner, replaceContactBeaconKey } from '@/lib/trust/beacon-key-intake-real';
import { idFromKeys } from '@/lib/contacts/person-lookup';
import { rowDerivedId, rowKeysOf } from '@/lib/trust/beacon-row-id';
import { replaceNotice } from '@/lib/trust/beacon-key-replace-copy';
import { beaconKeyConflictMessage } from '@/lib/identity/beacon-key-copy';
import { subscribeContactChanges } from '@/lib/contacts/contact-events';
import { startPsiDiscovery } from '@/lib/sync/psi-discovery-start';
import { reconcileAllowedOnConsentChange, reconcileAllowedOnRemove, runAllowedRevokeTick } from '@/lib/sync/reconcile-allowed-hook';
import { toggleTagPatch, renameTagPatch, removeTagPatch, addTagPatch } from '@/lib/contacts/tag-patches';
import { shareSettingsPatch, consentFromRecord, NO_CONSENT } from '@/lib/contacts/share-settings-patch';
import { withSafetyWrite, describeSafetyWriteFailure } from '@/lib/contacts/safety-write';
import { blockedImportNote, countBlocked, joinSummaries, splitBlocked } from '@/lib/contacts/own-file-blocks';
import { importBlockedInto } from '@/lib/contacts/own-file-blocks-wiring';
import { editFormPatch, linkHeldPatch } from '@/lib/contacts/metadata-patches';
import { blockContactWithSets, removeContactWithLatch, setContactBlocked, unblockBeforeAdding, BlockUnfinishedError } from '@/lib/trust/block-latch-wiring';
import { ADD_BLOCK_COPY, UnblockUnfinishedError, addBlockedMessage } from '@/lib/trust/block-list-error';
import { afterUnblock } from '@/lib/trust/unblock-before-adding';
import { BlockedAddNotice, type BlockedAdd } from '@/components/contacts/BlockedAddNotice';
import { cardIdentity, classifyImportedCard } from '@/lib/identity/identity-card-sign';
import { buildOwnCard } from '@/lib/identity/own-card';
import { emailFromOutside, nameFromOutside } from '@/lib/contacts/contact-text';
import { knownCardBackfill } from '@/lib/contacts/known-card-backfill';
import { authorityPinConflictMessage, unverifiedCardMessage, addedUnverifiedContactMessage } from '@/lib/identity/authority-pin-copy';
import { applyTrustTransition } from '@/lib/trust/apply-trust-transition';
import { toVCardFile } from '@/lib/contacts/vcard';
import { toContactBookJson } from '@/lib/contacts/book-export';
import { exportable, exportCountLine, vcfEdge } from '@/lib/contacts/exportable';
import { ContactBookTooLarge, contactBookEntries, contactBookFile, importContactBook, importMessage } from '@/lib/contacts/book-import';
import { errorTag, plainPasteFailureMessage } from '@/lib/contacts/contact-io-errors';
import { ContactInputError, contactFailureMessage, INVITE_STEP_DEFERRED_MESSAGES, UNREADABLE_BOOK_LINE, UNREADABLE_REFUSAL_LINE, type ContactFailureSite } from './contact-management-copy';
import { CONTACT_REFUSAL_MESSAGES } from '@/lib/contacts/contact-refusal';
import { SEALED_BOOK_MESSAGES, looksSealed, namesDifferentOwner, openSealedBook, sealedFailureMessage, splitMissingKeys, splitUnbindable } from '@/lib/contacts/sealed-book-import';
import {
  ClassicalFieldsEditor,
  fieldsFromContactInfo,
  fieldsToContactInfo,
  type BookField,
} from '@/components/contacts/ClassicalFieldsEditor';
import { TrustActionConfirmDialog } from '@/components/trust-actions/TrustActionConfirmDialog';
import { HeldMessagesView } from '@/components/held/HeldMessagesView';
import { realHeldPort } from '@/components/held/held-port';
import { HOLD_VIEW_ENTRY } from '@/components/held/hold-view-copy';
import { PASSPHRASE_LOSS_NOTICE_CONTACTS } from '@/lib/identity/passphrase-loss-notice';
import {
  applyTrustAction,
  isContactBlocked,
  type TrustActionKind,
  type TrustActionTarget,
} from '@/components/trust-actions/trust-actions';
import { VISIBILITY_SWITCH_COPY, handAddAlreadyLine, visibilitySwitchFill } from '@/components/contacts/visibility-switch-copy';


// --- Types ---
// Binary trust: known or trusted. No tiers.

interface Contact {
  did?: unknown;
  current_fp?: unknown;
  id: string;
  name: string;
  email: string;
  fingerprint: string;
  public_key: string;
  trust_level: 'unverified' | 'verified' | 'trusted'; // legacy API format
  added_at: string;
  verified_at?: string;
  /** Owner-local mute (CUR-5) — never publish. */
  blocked?: boolean;
  /** Per-contact Delivery choice; absent = follow the global setting (delivery-receipt-setting.ts). */
  delivery_receipts?: 'on' | 'off';
  metadata?: {
    notes?: string;
    tags?: string[];
    connection_method?: 'manual' | 'qr' | 'burner_link' | 'mutual';
    mutual_contacts?: string[];
    blocked?: boolean;
    connection_status?: string;
    pending?: boolean;
    share_settings?: import('@/lib/contacts/contact-lane').ContactShareSettings;
    classical_extras?: import('@/lib/contacts/contact-lane').ClassicalExtras;
  };
  // Imported contact channels (vCard). Phones parse + persist on the ContactRecord but were never
  // surfaced to the UI — carry them so the detail view can render them.
  contact_info?: {
    phones?: string[];
    emails?: string[];
    urls?: string[];
    handles?: Record<string, string>;
    org?: string;
    title?: string;
    nickname?: string;
    bday?: string;
    adr?: string;
    extras?: Array<{ label: string; value: string }>;
  };
  connection_status?: string;
  /** Forwarded so livingEdgeStatus can see reciprocity (not a trust recompute). */
  trusted?: boolean;
  mutual?: { they_trust_me?: boolean | null; last_sync?: string | null; reciprocal?: boolean };
  verification?: { method: string; verified_at: string | null };
  pending_intro?: unknown;
}

const heldIdentityLine = (name: string) => contactLabel(name) === UNNAMED
  ? `This card wasn't added, and nobody in your contacts was changed. Its identity belongs to a contact listed as "${UNNAMED}". Ask them in person before you do anything else.`
  : `This card wasn't added, and nobody in your contacts was changed. Ask ${contactLabel(name)} in person before you do anything else.`;
const existingIdentityLine = (name: string) => contactLabel(name) === UNNAMED
  ? `svrnty didn't take this card's identity for the contact listed as "${UNNAMED}". Ask them in person before you do anything else.`
  : `svrnty didn't take this card's identity for ${contactLabel(name)}. Ask ${contactLabel(name)} in person before you do anything else.`;
const ownIdentityLine = "This card carries your own identity with other keys, so it wasn't added. Nobody in your contacts was changed.";

// Map legacy API values to binary trust
function isTrusted(contact: Contact): boolean {
  return contact.trust_level === 'verified' || contact.trust_level === 'trusted';
}

// piece-1 ★★ TRUSTED-DEFINITION CONSISTENCY (Athena #158853): the SET-path clamp (H1) tests "trusted" with
// the REVEAL's derivation via the shared `edgeTrusted` (imported from contact-edge.ts), NOT the trust_level-
// only isTrusted() above — an explicit `c.trusted === false` WINS over trust_level. clamp-trusted ≡ reveal-
// trusted by construction (one source), so a {trusted:false, trust_level:'trusted'} edge (which getKnownPeers
// HIDES) can never slip the clamp.

function visualForContact(contact: Contact) {
  return visualForEdge(contactRecordToEdge(contact), {
    blocked: isContactBlocked(contact),
    verified: ownerHasVerified(contactRecordToEdge(contact)),
  });
}

interface ContactsProps {
  identity: any;
  onContactsChange?: () => void;
  /** Same hop as Galaxy → Chat. */
  onOpenChat?: (contact: { fingerprint: string; name: string }) => void;
  /** Same hop as Galaxy → Send update (revise a method for this peer). */
  onSendMethodUpdate?: (contact: { fingerprint: string; name: string }) => void;
}

// Convert IndexedDB ContactRecord to component Contact type
function recordToContact(r: ContactRecord): Contact {
  const blocked = isContactBlocked(r as { blocked?: boolean; metadata?: { blocked?: boolean } });
  return {
    id: r.id,
    ...contactKeyFields(r),
    name: r.name || '',
    email: r.email || '',
    fingerprint: r.fingerprint || '',
    public_key: r.public_key || '',
    trust_level: (r.trust_level as Contact['trust_level']) || 'unverified',
    added_at: r.added_at || new Date().toISOString(),
    verified_at: r.verified_at,
    blocked,
    delivery_receipts: r.delivery_receipts,
    metadata: r.metadata,
    contact_info: r.contact_info, // vCard-imported phones/emails/urls
    connection_status: (r as any).connection_status,
    trusted: (r as { trusted?: boolean }).trusted,
    mutual: (r as { mutual?: Contact['mutual'] }).mutual,
    verification: (r as { verification?: Contact['verification'] }).verification,
    pending_intro: (r as { pending_intro?: unknown }).pending_intro || r.metadata?.pending_intro,
  };
}

// --- Main Component ---

export function ContactManagement({ identity, onContactsChange, onOpenChat, onSendMethodUpdate }: ContactsProps) {
  const [contacts, setContacts] = useState<Contact[]>([]);
  // Live-beat: contact ids whose latest repaint came from a peer's incoming apply (reason:'live-apply') → data-live="push".
  const [liveIds, setLiveIds] = useState<Set<string>>(() => new Set());
  const [loading, setLoading] = useState(false);
  const [unprotectedRows, setUnprotectedRows] = useState(false);
  const [bookUnreadable, setBookUnreadable] = useState(false); // a row of the book does not open: one neutral line, never a count or a name
  const [error, setError] = useState<string | null>(null);
  const [searchQuery, setSearchQuery] = useState('');
  const [bookSort, setBookSort] = useState<BookSort>('name-asc');
  const [selectedContact, setSelectedContact] = useState<Contact | null>(null);
  const [bookSheetExpanded, setBookSheetExpanded] = useState(true);
  const [bookActionsOpen, setBookActionsOpen] = useState(false);
  const bookCardRef = useRef<HTMLDivElement>(null);
  const [verifyOpen, setVerifyOpen] = useState(false);
  // Redraw when the trust mirror changes (the Trust item below reads it): the hook only bumps a counter.
  useTrustMirrorTick();
  const [trustAfterVerify, setTrustAfterVerify] = useState(false);
  const verifiedForTrust = useRef(false);

  // Dialog visibility
  const [showAddDialog, setShowAddDialog] = useState(false);
  const [showEditDialog, setShowEditDialog] = useState(false);
  const [, setShowDetailDialog] = useState(false);
  const [showImportDialog, setShowImportDialog] = useState(false);
  const [showShareIdentityDialog, setShowShareIdentityDialog] = useState(false);
  const [showImportExchangeDialog, setShowImportExchangeDialog] = useState(false);
  const [showVcardImport, setShowVcardImport] = useState(false);
  const [showShardGiveDialog, setShowShardGiveDialog] = useState(false);
  const [showVaultExportDialog, setShowVaultExportDialog] = useState(false);
  const [pendingBookExport, setPendingBookExport] = useState<'json' | 'vcard' | null>(null);
  const [vaultExporting, setVaultExporting] = useState(false);
  const [confirmKind, setConfirmKind] = useState<TrustActionKind | null>(null);
  // The hold view is open for this contact (its normalised fingerprint), or for nobody. Chosen by the owner from the contact's own menu; nothing is read or shown before that.
  const [heldOpenFor, setHeldOpenFor] = useState<string | null>(null);
  const [confirmBusy, setConfirmBusy] = useState(false);
  /** Master book scope — All / Classical / SVRNTY (not living/resting). Default All so network peers stay visible (demo-arc beat 3/4). */
  const [bookScope, setBookScope] = useState<'all' | 'classical' | 'svrn'>('all');
  /** Quiet: view blocked list (⋯ menu — not a primary tab). */
  const [showBlocked, setShowBlocked] = useState(false);
  /** Within SVRNTY: known vs trusted (binary trust, not a score). */
  const [svrnFilter, setSvrnFilter] = useState<'all' | 'known' | 'trusted'>('all');
  const [selectionMode, setSelectionMode] = useState(false);
  const [selectedIds, setSelectedIds] = useState<Set<string>>(() => new Set());
  /** Inline group label for multi-select (same local-tag model as Social Graph). */
  const [bulkGroupName, setBulkGroupName] = useState('');
  const [bulkGroupNote, setBulkGroupNote] = useState<string | null>(null);
  /** One act on the whole selection: running, and what its result says. Its own state, because every single act and every reload clears `error`. */
  const [bulkRunning, setBulkRunning] = useState(false);
  const [bulkSaid, setBulkSaid] = useState<{ owner: string; lines: string[]; failed: boolean } | null>(null);
  const [groupsOpen, setGroupsOpen] = useState(false);
  const [editingGroupTag, setEditingGroupTag] = useState<string | null>(null);
  const [editGroupTagName, setEditGroupTagName] = useState('');
  const [groupFilterTag, setGroupFilterTag] = useState<string | null>(null);
  const [inviteOpen, setInviteOpen] = useState(false);
  const [inviteUrl, setInviteUrl] = useState<string | null>(null);
  const [inviteLoading, setInviteLoading] = useState(false);
  const [inviteError, setInviteError] = useState<string | null>(null);


  // Form state
  const [newContactForm, setNewContactForm] = useState({
    name: '', email: '', fingerprint: '', public_key: '',
  });
  // The hand-add dialog shows no switch: a person added by hand starts private and unanswered. `handAddAlready`: the last Add found the person already a contact and changed nothing (the
  // dialog stays open and says so); it holds the line handAddAlreadyLine chose for the row found.
  const [handAddAlready, setHandAddAlready] = useState<false | string>(false);
  // The last add (typed or from a card) was refused by the block list: the line, and Unblock beside it. The two dialogs are never open together.
  const [blockedAdd, setBlockedAdd] = useState<BlockedAdd | null>(null);
  const [editContactForm, setEditContactForm] = useState({
    id: '', name: '', email: '', fingerprint: '', public_key: '',
    notes: '',
    phonesText: '',
    emailsText: '',
    urlsText: '',
    handlesText: '',
  });
  const [linkDialogOpen, setLinkDialogOpen] = useState(false);
  const [deliveryOpen, setDeliveryOpen] = useState(false);
  const [deliveryBusy, setDeliveryBusy] = useState(false);
  const [deliveryError, setDeliveryError] = useState<string | null>(null);
  const [linkFingerprint, setLinkFingerprint] = useState('');
  const [linkPublicKey, setLinkPublicKey] = useState('');
  const [linkError, setLinkError] = useState<string | null>(null);
  const [bookFields, setBookFields] = useState<BookField[]>([]);

  // Share state
  const [importData, setImportData] = useState('');
  const [importError, setImportError] = useState<string | null>(null);
  const [importNote, setImportNote] = useState<string | null>(null);
  const [exportNote, setExportNote] = useState<string | null>(null);
  const [importPassword, setImportPassword] = useState('');
  const [importWriting, setImportWriting] = useState(false); // contacts are being written: half a book is worse than waiting, so Cancel is off until it ends
  const importWritingNow = useRef(false); // the same, known at once: the state shows a moment later
  const importRound = useRef(0); // one for each time the import window was closed
  const importWork = useRef<AbortController | null>(null); // the file being opened: closing the window ends it
  // A pasted password-sealed export (what "Export Contacts" writes) asks for its password; a plain paste does not.
  const importSealed = React.useMemo(() => looksSealed(importData), [importData]);
  const [exchangePackage, setExchangePackage] = useState('');
  const [exchangeImportData, setExchangeImportData] = useState('');
  const [exchangeResult, setExchangeResult] = useState<{ success: boolean; message: string } | null>(null);

  const fingerprint = identity?.identity?.fingerprint;
  const canGive = useHasShards(fingerprint);

  // --- IndexedDB operations ---

  // A write this screen starts, refused while a row of the book does not open: the neutral line (never err.message), and nothing written.
  const bookRefused = async (site: ContactFailureSite): Promise<boolean> => {
    try { await assertBookOpens(fingerprint!); return false; } catch (err) { setError(contactFailureMessage(err, site)); return true; }
  };

  const loadContacts = useCallback(async () => {
    if (!fingerprint) return;
    try {
      setLoading(true);
      setError(null);
      // The rows that open, and whether any did not: one row that doesn't open no longer empties the whole book (it is skipped, never repaired or deleted).
      const { contacts: records, unreadable } = await listReadableContacts(fingerprint);
      setBookUnreadable(unreadable > 0);
      // a row shows blocked if ANY row of its person is blocked (isBlockedPerson), the same rule inbound admission uses, so a
      // blocked person's twin row never reads "not blocked" in the book.
      const blockedOf = blockedPersonIndex(records);
      setContacts(records.map((r) => ({ ...recordToContact(r), blocked: blockedOf(r) })));
      setUnprotectedRows(await hasUnprotectedContactRows(fingerprint));
    } catch (err) {
      setError(contactFailureMessage(err, 'load'));
      setContacts([]);
    } finally {
      setLoading(false);
    }
  }, [fingerprint]);

  useEffect(() => {
    if (fingerprint) loadContacts();
  }, [fingerprint, loadContacts]);

  useEffect(() => {
    if (!selectedContact || selectionMode) return;
    bookCardRef.current?.scrollIntoView({ behavior: 'auto', block: 'nearest' });
  }, [selectedContact?.id, selectionMode]);

  // "You removed this person before" (task 912, owner's private contact book only; the Galaxy never gets it). Shown while the person is in the book AND on the removed list. Keep is the ONE caller
  // of the drop; Remove them again is the normal Remove. The state names the contact it belongs to, so an answer that lands after the selection moved is never applied to another card.
  const [removedBefore, setRemovedBefore] = useState<{ contactId: string; failed: boolean; busy: boolean } | null>(null);
  useEffect(() => {
    setRemovedBefore(null);
    const contactId = selectedContact?.id;
    const peer = selectedContact?.fingerprint;
    if (!fingerprint || !contactId || !peer || selectionMode) return;
    let cancelled = false;
    void readRemovedList(fingerprint)
      .then((held) => { if (!cancelled && wasRemovedBefore(held, peer)) setRemovedBefore({ contactId, failed: false, busy: false }); })
      .catch(() => { /* an unreadable list shows nothing: the screen says only what it can back */ });
    return () => { cancelled = true; };
  }, [fingerprint, selectedContact?.id, selectedContact?.fingerprint, selectionMode]);
  const keepRemovedPerson = async () => {
    const contactId = selectedContact?.id;
    const peer = selectedContact?.fingerprint;
    if (!fingerprint || !contactId || !peer) return;
    const settle = (next: { contactId: string; failed: boolean; busy: boolean } | null) => setRemovedBefore((cur) => (cur && cur.contactId === contactId ? next : cur));
    settle({ contactId, failed: false, busy: true });
    try {
      const r = await dropRemovedForOwner(fingerprint, peer);
      settle(r.kind === 'refuse' ? { contactId, failed: true, busy: false } : null);
    } catch {
      settle({ contactId, failed: true, busy: false });
    }
  };

  // Live-beat: a peer's edit → the return-channel caller applies it IN Alice's page → emits reason:'live-apply'.
  // We re-project the book IN-PLACE (no reload / no navigation — the honest hinge) and mark the ignited rows
  // data-live="push" so beat-4 can prove Alice self-updated LIVE, not via pull-to-refresh. `source:'broadcast'`
  // (cross-tab) is a separate uninstantiable invariant; the single-Alice-page demo rides source:'local' + reason:'live-apply'.
  useEffect(() => {
    return subscribeContactChanges((evt) => {
      loadContacts(); // reflect the applied update in place (any reason keeps the book fresh, incl. cross-tab)
      if (evt.reason === 'live-apply' && evt.ids.length > 0) {
        setLiveIds(new Set(evt.ids)); // only a real incoming apply earns the "push" marker
      }
    });
  }, [loadContacts]);

  // Living book poll lives on the app shell (page.tsx) so Galaxy / Grow catch
  // joiners without this tab being mounted. Rows still ignite via subscribeContactChanges.

  // KNOW-layer PSI: bind the raw sign key, then tick syncMutualTrust with layer "know".
  // Fail-closed: locked session / failed bind ⇒ no options ⇒ no sync.
  useEffect(() => {
    if (!fingerprint) return;
    // Gated by claim-gates.isPSIDiscoveryLive (build-time, opt-in): startPsiDiscovery checks it BEFORE the bind ceremony, so a build with
    // discovery off (prod: no satellite pin) makes no request to /api/satellite at all and advertises nothing.
    let stopped = false;
    let handle: { stop: () => void } | undefined;
    // #959: ask the satellite what it still lists for this owner and send every DELETE that is owed, NOW and whether or not the PSI session work below manages to start (it needs the
    // satellite pin). Quiet, gated, and a no-op while the identity is locked.
    void runAllowedRevokeTick(fingerprint);
    void startPsiDiscovery(identity, { cancelled: () => stopped }).then((h) => {
      if (h) handle = h;
    });
    return () => {
      stopped = true;
      handle?.stop();
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps -- keyed on the stable fingerprint
  }, [fingerprint]);

  // Filter contacts — binary: all, trusted, known; blocked is a separate local list
  const filteredContacts = contacts.filter(contact => {
    const q = searchQuery.trim().toLowerCase();
    if (q) {
      const hay = `${contact.name} ${contact.email} ${contact.fingerprint}`.toLowerCase();
      if (!hay.includes(q)) return false;
    }
    const svrn = isSvrnNetworkContact(contact);
    const blocked = isContactBlocked(contact);

    if (showBlocked) {
      if (!blocked) return false;
      if (bookScope === 'classical' && svrn) return false;
      if (bookScope === 'svrn' && !svrn) return false;
      return true;
    }

    if (blocked) return false;
    if (bookScope === 'classical' && svrn) return false;
    if (bookScope === 'svrn' && !svrn) return false;
    if (bookScope === 'svrn') {
      if (svrnFilter === 'trusted' && !isTrusted(contact)) return false;
      if (svrnFilter === 'known' && isTrusted(contact)) return false;
    }
    if (groupFilterTag && !(contact.metadata?.tags || []).includes(groupFilterTag)) return false;
    return true;
  });

  const sortedContacts = sortBookContacts(filteredContacts, bookSort);

  const masterRows = sortedContacts.map((c) => {
    const edge = contactRecordToEdge(c);
    const living = livingEdgeStatus(edge);
    return {
      id: c.id,
      name: c.name,
      email: c.email,
      ...contactKeyFields(edge),
      fingerprint: edge.peer_fingerprint,
      public_key: c.public_key,
      trust_level: c.trust_level,
      blocked: isContactBlocked(c),
      tags: c.metadata?.tags || [],
      pending: isPendingSvrntyContact(c),
      living,
      lastMoment: living.lastMoment,
      distress: contactHasDistress(c),
    };
  });

  const knownGroupTags = Array.from(
    new Set(contacts.flatMap((c) => c.metadata?.tags || []).filter(Boolean)),
  ).sort((a, b) => a.localeCompare(b));

  const selectedHasSvrn = contacts.some(
    (c) => selectedIds.has(c.id) && isSvrnNetworkContact(c),
  );

  const allCount = contacts.filter((c) => !isContactBlocked(c)).length;
  const classicalCount = contacts.filter((c) => !isSvrnNetworkContact(c) && !isContactBlocked(c)).length;
  const svrnCount = contacts.filter((c) => isSvrnNetworkContact(c) && !isContactBlocked(c)).length;
  const trustedCount = contacts.filter((c) => isSvrnNetworkContact(c) && isTrusted(c) && !isContactBlocked(c)).length;
  const knownCount = contacts.filter((c) => isSvrnNetworkContact(c) && !isTrusted(c) && !isContactBlocked(c)).length;
  const blockedCount = contacts.filter((c) => isContactBlocked(c)).length;
  const activeContacts = contacts.filter((c) => !isContactBlocked(c));

  const toggleSelected = (id: string) => {
    setSelectedIds((prev) => {
      const next = new Set(prev);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });
  };

  const prepareInvite = async () => {
    if (!fingerprint || !identity) return;
    setInviteLoading(true);
    setInviteError(null);
    setInviteUrl(null);
    try {
      const signed = await buildOwnCard(identity);
      if (!signed) throw new ContactInputError('invite-no-key');
      const packed = JSON.stringify(signed);
      const result = await createRelay(packed);
      setInviteUrl(result.url);
    } catch (e) {
      setInviteError(contactFailureMessage(e, 'invite'));
    } finally {
      setInviteLoading(false);
    }
  };


  // --- Handlers ---

  // Each opening of the dialog starts without the already-a-contact line.
  useEffect(() => { setHandAddAlready(false); }, [showAddDialog]);
  useEffect(() => { setBlockedAdd(null); }, [showAddDialog, showImportExchangeDialog]);

  const refusedByList = (err: unknown): boolean => {
    if (!(err instanceof AddBlockedError)) return false;
    setBlockedAdd({ person: err.person, line: addBlockedMessage(err)!, offer: err.standing === 'on-list' });
    return true;
  };
  // Unblock beside the refusal. The dialog keeps what it holds; the owner taps Add again, and the add asks the list again.
  const handleUnblockBeforeAdding = async () => {
    if (!fingerprint || !blockedAdd) return;
    const { person } = blockedAdd;
    setLoading(true);
    try {
      await assertBookOpens(fingerprint); // the whole book must open before a write (a row that doesn't could be a blocked person's)
      setBlockedAdd({ person, ...afterUnblock(await unblockBeforeAdding(fingerprint, person), showAddDialog ? ADD_BLOCK_COPY.unblockedTyped : ADD_BLOCK_COPY.unblockedCard) });
      await loadContacts();
      onContactsChange?.();
    } catch (err) {
      setBlockedAdd({ person, line: contactFailureMessage(err, 'unblock'), offer: true });
    } finally {
      setLoading(false);
    }
  };

    const handleAddContact = async () => {
    if (!fingerprint) return;
    try {
      await assertBookOpens(fingerprint); // the whole book must open before a write (a row that doesn't could be a blocked person's)
      setLoading(true);
      setError(null);
      if (!newContactForm.name || !newContactForm.fingerprint) {
        throw new ContactInputError('add-missing');
      }
      if (newContactForm.fingerprint === fingerprint) {
        throw new ContactInputError('add-self');
      }
      setBlockedAdd(null);
      let unasked: string | null = null;
      await addContactByHand(fingerprint, {
        name: newContactForm.name,
        email: newContactForm.email,
        fingerprint: newContactForm.fingerprint,
        public_key: newContactForm.public_key,
        trust_level: 'unverified',
      }, (why) => { unasked = why === 'no-list' ? ADD_BLOCK_COPY.addedNoList : ADD_BLOCK_COPY.addedUnchecked; });
      setNewContactForm({ name: '', email: '', fingerprint: '', public_key: '' });
      if (unasked !== null) setHandAddAlready(unasked); // added; the dialog stays open, emptied, for this one line
      else setShowAddDialog(false);
      await loadContacts();
      onContactsChange?.();
    } catch (err) {
      // The person is already a contact: nothing was added and their row was not touched, so the dialog stays open and says so (never closes as if it had added them).
      if (err instanceof ContactAlreadyHere) { setHandAddAlready(handAddAlreadyLine(err.existing)); return; }
      if (refusedByList(err)) return;
      setError(contactFailureMessage(err, 'add'));
    } finally {
      setLoading(false);
    }
  };

  const handleUpdateContact = async () => {
    if (!fingerprint) return;
    try {
      await assertBookOpens(fingerprint); // the whole book must open before a write (a row that doesn't could be a blocked person's)
      setLoading(true);
      setError(null);
      if (!editContactForm.name) {
        throw new ContactInputError('edit-no-name');
      }
      const info = fieldsToContactInfo(bookFields);
      // Classical-only edit — refuse to mutate SVRNTY profile fields here.
      if (selectedContact && isSvrnNetworkContact(selectedContact)) {
        throw new ContactInputError('edit-key-bound');
      }
      // Built from the record held when the write runs: tags, connection method and the rest of the metadata are whatever the store has now.
      await updateContact(editContactForm.id, (fresh) =>
        editFormPatch(fresh, { name: editContactForm.name, email: editContactForm.email || '', contact_info: info, notes: editContactForm.notes }),
      );
      setShowEditDialog(false);
      await loadContacts();
      onContactsChange?.();
    } catch (err) {
      setError(contactFailureMessage(err, 'edit'));
    } finally {
      setLoading(false);
    }
  };

  const handleDeleteContact = async (contactId: string) => {
    if (!fingerprint) return { ok: false };
    try {
      await assertBookOpens(fingerprint); // the whole book must open before a write (a row that doesn't could be a blocked person's)
      setLoading(true);
      setError(null);
      // #572 part 2 (6th invariant-exit, Flint seal #157713): contact-REMOVE is a reveal-set exit too —
      // and a survivor's most intuitive "cut them off" is DELETE, not Block. Capture the peer fp BEFORE
      // removeContact (the record is gone after), then reconcile its satellite allowed_senders row to
      // "gone" (all-false consent → unconditional DELETE), closing the same stale-row discovery hole as
      // block. Fire-and-forget + fail-soft (gated dark pre-flip). removeContact does NO satellite call.
      const removedFp = contacts.find((c) => c.id === contactId)?.fingerprint;
      // A write that protects the owner: it takes the book lock (shared) and the contact's lock so a poll-driven write cannot make it lose its comparison.
      // Remove records the removal FIRST (a restore rebuilds the latch from that list), then sets the beacon latch, and only then deletes the contact. A contact with no
      // canonical fingerprint has no pair to latch and is simply deleted (see removeWithLatch).
      // The satellite's row for this person is revoked from the owner's allowed set (see reconcileAllowedOnRemove): a contact that was never added sends nothing, and a revoke that
      // does not go out is still owed at the next change or tick. No consent is read here: the set, not a read made before the removal, says whether a row may exist.
      const removed = await withSafetyWrite(contactId, () => removeContactWithLatch(fingerprint, contactId, removedFp));
      // Gone from the book: their open card goes too, whatever happens below. Somebody else's card stays open.
      setSelectedContact((open) => (open?.id === contactId ? null : open));
      setHeldOpenFor((open) => (open && open === String(removedFp ?? '').replace(/[^0-9a-fA-F]/g, '').toLowerCase() ? null : open));
      if (removedFp) {
        void reconcileAllowedOnRemove({ ownerFp: fingerprint, senderFp: removedFp });
      }
      setShowDetailDialog(false);
      setShowEditDialog(false);
      await loadContacts();
      onContactsChange?.();
      if (removed.inviteDeferred) setError(INVITE_STEP_DEFERRED_MESSAGES.remove);
      return { ok: true, words: removed.inviteDeferred ? INVITE_STEP_DEFERRED_MESSAGES.remove : undefined };
    } catch (err) {
      const words = describeSafetyWriteFailure(err, 'Remove') ?? contactFailureMessage(err, 'remove');
      setError(words);
      return { ok: false, words };
    } finally {
      setLoading(false);
    }
  };

  const handleToggleTrust = async (contact: Contact): Promise<ActOutcome> => {
    if (!fingerprint) return { ok: false };
    const newLevel = isTrusted(contact) ? 'unverified' : 'trusted';
    try {
      await assertBookOpens(fingerprint); // the whole book must open before a write (a row that doesn't could be a blocked person's)
      setLoading(true);
      setError(null);
      // Route through the single trust-transition chokepoint: local write (+trust_history +#111) +
      // blind satellite commit/revoke + PSI reconcile + EMIT-ONLY deposit — so this surface and the
      // trust-MAP surface (app/page.tsx) can't drift (Flint floor-verify #173014). EMIT-ONLY: nothing
      // local flips reciprocal; the peer's verified receive does.
      await applyTrustTransition(
        {
          fingerprint,
          publicKeyArmored: identity?.identity?.public_key,
          pqKemPublicKey: identity?.post_quantum?.kem_public_key,
          pqSigPublicKey: identity?.post_quantum?.sig_public_key,
        },
        {
          contactId: contact.id,
          fingerprint: contact.fingerprint,
          publicKeyArmored: contact.public_key,
        },
        newLevel === 'trusted',
      );
      if (selectedContact && selectedContact.id === contact.id) {
        setSelectedContact({
          ...selectedContact,
          trust_level: newLevel,
          blocked: selectedContact.blocked,
        });
      }
      await loadContacts();
      return { ok: true };
    } catch (err) {
      const words = contactFailureMessage(err, 'trust');
      setError(words);
      return { ok: false, words };
    } finally {
      setLoading(false);
    }
  };

  const handleOwnerVerify = async (contact: Contact, method: OwnerLocalVerify['method'], compared: string) => {
    if (!fingerprint) return false;
    try {
      await assertBookOpens(fingerprint); // the whole book must open before a write (a row that doesn't could be a blocked person's)
      setLoading(true);
      setError(null);
      // Owner-local verify (trust prereq): persist owner_verified_at via the REAL recipe patch
      // (in-person / other-channel) — NOT a flag-flip/force-true. This is the missing card leg:
      // once verified, confirmTarget.ownerVerified flips true → card-Trust (PR#149) applies.
      await ownerVerifyContact(contact.id, method, compared);
      await loadContacts();
    } catch (err) {
      if (err instanceof VerificationKeyChanged) throw err;
      setError(contactFailureMessage(err, 'verify'));
      return false;
    } finally {
      setLoading(false);
    }
  };

  const handleSetBlocked = async (contact: Contact, blocked: boolean): Promise<ActOutcome> => {
    if (!fingerprint) return { ok: false };
    try {
      await assertBookOpens(fingerprint); // the whole book must open before a write (a row that doesn't could be a blocked person's)
      setLoading(true);
      setError(null);
      // Blocking clears open_visibility so the peer leaves every PSI reveal set (a blocked peer must never keep discovering you via a stale
      // open_vis flag); the read side is fail-closed too (ownerEdges !blocked). See blockPatch.
      // A write that protects the owner: it takes the book lock (shared) and the contact's lock so a poll-driven write cannot make it lose its comparison.
      // Block sets the beacon latch FIRST (it is the write that stops deposits), then the flag, then the suppression-record write, which is now AWAITED: a record write that did
      // not finish is said out loud (and the repair at the next unlock or export completes it). Unblock takes the record entry away first, then the flag, and leaves the latch (a later Trust tap clears its own).
      // Unblock clears the flag on EVERY row of the person (a twin row left flagged would keep them refused: an unblock that does not unblock), all in one commit or none (unblockPerson).
      // Block writes the clicked row only: admission reads every row of the person, so one flag is enough.
      // the person's durable id comes from the row's KEYS, so a Block clicked on a row stored as a short prefix or in colon form still latches and suppresses
      // the PERSON (the stored string alone would be 'no-durable-id': flag only). Falls back to the stored string when the keys can't be read.
      const clickedRow = (await getContact(contact.id, fingerprint)) ?? { id: contact.id, fingerprint: contact.fingerprint };
      const durableId = (await derivedIdOfStoredRow(clickedRow)) ?? contact.fingerprint;
      const writeBlockFlag = () => withSafetyWrite(contact.id, () => (blocked ? blockContactWithSets(fingerprint, contact.id, durableId) : unblockPerson(fingerprint, contact.id)));
      const { finished, inviteDeferred, unblock } = await setContactBlocked(fingerprint, durableId, blocked, writeBlockFlag);
      const afterBlock = await getContact(contact.id, fingerprint);
      setShowDetailDialog(false);
      // #572 part 2 (flip-blocker b + #111 satellite-completeness): block → DELETE the allowed_senders
      // row so a blocked adversary's stale row can't keep the mutual-gate open (their client would still
      // discover the survivor). Unblock does NOT re-add — trust + open-vis must be re-granted explicitly.
      void reconcileAllowedOnConsentChange({
        ownerFp: fingerprint,
        senderFp: contact.fingerprint,
        consent: afterBlock ? consentFromRecord(afterBlock) : NO_CONSENT,
      });
      // Piece-2: block ALSO populates the durable owner-local suppression RECORD (the load-bearing emit-side source; the `blocked` flag is defense-in-depth). That write is
      // fail-closed and never throws; it now runs inside blockWithLatch / unblockKeepingLatch above (awaited), so this screen can say when it did not finish.
      await loadContacts();
      onContactsChange?.();
      // The suppression write did not finish (the latch and the flag are in place): the existing catch words it as a failed Block, after the screen above has refreshed.
      if (unblock && unblock !== 'done') throw new UnblockUnfinishedError(unblock);
      if (!finished) throw new BlockUnfinishedError();
      if (blocked && inviteDeferred) setError(INVITE_STEP_DEFERRED_MESSAGES.block);
      return { ok: true, words: blocked && inviteDeferred ? INVITE_STEP_DEFERRED_MESSAGES.block : undefined };
    } catch (err) {
      const words = describeSafetyWriteFailure(err, blocked ? 'Block' : 'Unblock') ?? contactFailureMessage(err, blocked ? 'block' : 'unblock');
      setError(words);
      return { ok: false, words };
    } finally {
      setLoading(false);
    }
  };

  const latestContact = selectedContact ? (contacts.find((c) => c.id === selectedContact.id) ?? selectedContact) : null;
  const handleSetDelivery = async (choice: ContactDeliveryChoice) => {
    if (!latestContact) return;
    try {
      await assertBookOpens(fingerprint); // the whole book must open before a write (a row that doesn't could be a blocked person's)
      setDeliveryBusy(true);
      setDeliveryError(null);
      await updateContact(latestContact.id, (fresh) => contactDeliveryPatch(fresh, choice));
      await loadContacts();
      onContactsChange?.();
    } catch (err) {
      setDeliveryError(err instanceof UnreadableContactRows ? UNREADABLE_REFUSAL_LINE : DELIVERY_COPY.writeFailed);
    } finally {
      setDeliveryBusy(false);
    }
  };

  const confirmTarget: TrustActionTarget | null = latestContact
    ? {
        id: latestContact.id,
        fingerprint: latestContact.fingerprint,
        name: latestContact.name,
        trusted: isTrusted(latestContact),
        // Beating-heart last-mile fix (KB#90832): populate ownerVerified from the peer's REAL
        // owner-verify state (mirror TrustMap.tsx:444) so an already-verified peer can be Trusted
        // from the contact card. Previously omitted → applyTrustAction always returned 'need-verify'
        // → trust_level never set → edge.trusted never true → /initiate never fired → no psi_sessions
        // row. This PRESERVES verify-before-trust: an unverified peer still returns need-verify (no
        // bypass — unlike the bulk-select path). Full fix also needs a verify AFFORDANCE on the card
        // (persist owner_verified_at) so an unverified peer can be verified-then-trusted here — see PR body.
        ownerVerified: ownerHasVerified(contactRecordToEdge(latestContact)),
        blocked: isContactBlocked(latestContact),
      }
    : null;

  const runConfirmedAction = async (kind: TrustActionKind, opts?: { reason?: string }) => {
    if (!selectedContact || !confirmTarget) return;
    setConfirmBusy(true);
    try {
      if (await bookRefused('trust')) return; // the whole book must open before a write (a row that doesn't could be a blocked person's)
      const result = await applyTrustAction(kind, confirmTarget, {
        applyLocal: async (patch) => {
          if (patch.kind === 'remove') {
            await handleDeleteContact(selectedContact.id);
            return;
          }
          if (patch.kind === 'trust' || patch.kind === 'break') {
            await handleToggleTrust(selectedContact);
            return;
          }
          if (patch.kind === 'block') {
            await handleSetBlocked(selectedContact, true);
            return;
          }
          if (patch.kind === 'unblock') {
            await handleSetBlocked(selectedContact, false);
          }
        },
      }, opts);
      setConfirmKind(null);
      if (!result.ok) setError(result.message);
    } finally {
      setConfirmBusy(false);
    }
  };

  // One act for everybody selected: person after person, then ONE result, and whoever it did not work for stays selected.
  const actOnSelected = async (act: BulkAct) => {
    if (!fingerprint || bulkRunning) return;
    const people = act === 'delete' ? deleteReach(contacts, selectedIds, showBlocked) : contacts.filter((c) => selectedIds.has(c.id) && (act === 'block' || (isSvrnNetworkContact(c) && isTrusted(c) === (act === 'revoke'))));
    setBulkSaid(null);
    setBulkRunning(true);
    try {
      const result = await runBulkAct(
        act,
        people,
        (c) => (act === 'block' ? handleSetBlocked(c, true) : act === 'delete' ? handleDeleteContact(c.id) : handleToggleTrust(c)),
        async () => standsInBook(act, await listReadableContacts(fingerprint), (row) => isTrusted(recordToContact(row))),
      );
      await loadContacts(); // the last person's own sentence goes, the result below says it all; a book that can't be loaded still says so
      const lines = bulkResultLines(result);
      const stay = staySelected(result);
      setBulkSaid(lines.length === 0 ? null : { owner: fingerprint, lines, failed: result.notDone.length + result.unfinished.length + result.unsure.length > 0 });
      setSelectedIds(new Set(stay));
      if (act === 'delete' && stay.length === 0) setSelectionMode(false);
    } finally {
      setBulkRunning(false);
    }
  };

  const handleShareIdentity = async () => {
    if (!fingerprint || !identity) return;
    try {
      setLoading(true);
      setError(null);
      // Build + SIGN the exchange package (carries pq_kem/pq_sig under the signature). Copy/paste is
      // an untrusted carrier — the card MUST be signed so the receiver can re-verify pq wasn't swapped
      // (an unsigned card is the HNDL hole). Signing needs the unlocked private key.
      const signed = await buildOwnCard(identity);
      if (!signed) throw new ContactInputError('share-no-key');
      setExchangePackage(JSON.stringify(signed, null, 2));
      setShowShareIdentityDialog(true);
    } catch (err) {
      setError(contactFailureMessage(err, 'share'));
    } finally {
      setLoading(false);
    }
  };

  const handleImportExchange = async () => {
    if (!fingerprint || !exchangeImportData.trim()) return;
    try {
      await assertBookOpens(fingerprint); // the whole book must open before a write (a row that doesn't could be a blocked person's)
      setLoading(true);
      setExchangeResult(null);
      setBlockedAdd(null);
      const refuseCard = () => setExchangeResult({ success: false, message: CONTACT_REFUSAL_MESSAGES.importBinding });
      const card = JSON.parse(exchangeImportData.trim());
      const contactIdentity = cardIdentity(card);
      if (card?.type === 'svrnty-card-v2' && (!contactIdentity?.fingerprint || !contactIdentity.public_key)) {
        refuseCard();
        return;
      }
      if (!contactIdentity.fingerprint || !contactIdentity.public_key) {
        throw new ContactInputError('import-incomplete');
      }
      if (contactIdentity.fingerprint === fingerprint) {
        throw new ContactInputError('import-self');
      }

      // Fail-closed disposition — copy/paste is an untrusted carrier, so it re-verifies the card
      // exactly like the relay/QR path (spec §4/§5; the ONE shared decision, no drift).
      // The beacon key on the card is checked against MY OWN key (a card must not reflect it back) and against the key this contact already holds (no rollback,
      // no conflict). Both are read here and passed in: the strict reader never mints, and an unreadable own key drops the card's beacon key (it is counted, not stored).
      const ownBeacon = await ownBeaconFrom(() => readBeaconKeyRecord(fingerprint), beaconPublicKeyOf);
      const heldContact = await getContactByFingerprint(fingerprint, contactIdentity.fingerprint);
      const d = await classifyImportedCard(card, {
        ownBeaconPublicKey: ownBeacon.state === 'readable' ? ownBeacon.publicKey : undefined,
        knownBeacon: knownBeaconOf(heldContact ?? undefined),
      });
      if (!d.importClassical) {
        // Branch 1 — fp↔key mismatch / malformed: refuse the card entirely.
        refuseCard();
        return;
      }

      await refuseIfBlocked(fingerprint, contactIdentity); // before the look-up below: a blocked contact is refused, never answered as "you already have" and never filled in from the card

      const document = d.branch === '4b' && d.document && d.document !== 'absent' && 'first' in d.document
        ? d.document : undefined;
      const recordCard = async (row: ContactRecord) => {
        if (!document) return;
        const person = await idFromKeys(contactIdentity);
        if (!person) return;
        const fresh = await getContactByFingerprint(fingerprint, person);
        if (fresh?.id !== row.id || await idFromKeys(fresh) !== person) return;
        const result = await recordFirstIdentity(fingerprint, document.first, document.firstKeys);
        if (typeof result === 'object' && ['held-number', 'held-did', 'own-did'].includes(result.refused)) {
          setExchangeResult({ success: false, message: existingIdentityLine(fresh.name) });
        }
      };
      const displayName = nameFromOutside(contactIdentity.display_name, contactIdentity.name);
      const pqFields = d.pq
        ? { pq_kem_public_key: d.pq.pq_kem_public_key, pq_sig_public_key: d.pq.pq_sig_public_key }
        : {};
      // piece-2: carry the authenticated device-mailbox (onion seal-target) ONLY when present under a
      // valid signature (classifyImportedCard sets it non-null in branch 4 only). Threaded exactly like pq.
      const mailboxField = d.deviceMailbox ? { device_mailbox: d.deviceMailbox } : {};
      // #787: keep the card's authority pin, ONLY under a valid signature (branch 4), and FIRST WRITE WINS (see the back-fill below).
      const pinField = d.authorityPin ? { next_authority_commitment: d.authorityPin } : {};
      // The beacon key: ONE decision shared with the Grow-link path. It writes only on 'add' / 'backfill'; a held key is never replaced here.
      // The id the ROW's own keys hash to (for a contact not stored yet: the keys about to be stored). The decision stores the key only for the identity this row IS.
      const existing = await getContactByFingerprint(fingerprint, contactIdentity.fingerprint);
      const beaconFor = async (held: ContactRecord | null) => {
        const rowSource = held ?? { public_key: contactIdentity.public_key, ...pqFields };
        const rowId = await rowDerivedId(rowSource);
        return { rowKeys: rowKeysOf(rowSource), beaconIntake: decideBeaconIntake(held ?? undefined, d, ownBeacon, rowId) };
      };
      const { rowKeys, beaconIntake } = await beaconFor(existing);

      if (existing) {
        // A held key with no signer gets it from a valid card at the same key and generation: its own compare-and-set, which re-checks the row (never the generic update).
        const backfillSigner = async () => { if (beaconIntake.verdict === 'backfill-signer' && beaconIntake.signerBackfill) await backfillContactBeaconSigner(existing.id, { ...beaconIntake.signerBackfill, rowKeys }); };
        // Upgrade-on-re-exchange (§7#5): a known contact re-sharing a VALID pq card back-fills
        // pq on the existing edge — no duplicate; NEVER silently replaces a different stored pq
        // (that's a deliberate, lineage-tracked rotation, not a re-import side effect).
        const needsGenericWrite = knownCardBackfill(existing, d) !== null;
        const backfillsKeyMaterial = needsGenericWrite || beaconIntake.verdict === 'backfill';
        if (d.alarm === 'loud') {
          // Security warnings name the BOOK's contact (existing.name), never the card's display name.
          setExchangeResult({ success: false, message: unverifiedCardMessage(existing.name) });
        } else if (d.authorityPin && existing.next_authority_commitment && existing.next_authority_commitment !== d.authorityPin) {
          // #787: first write wins. A DIFFERENT pin on a valid card is loud and changes nothing.
          setExchangeResult({ success: false, message: authorityPinConflictMessage(existing.name) });
        } else if (beaconIntake.verdict === 'loud') {
          // The same generation with a DIFFERENT beacon key is loud and changes nothing; the sentence carries no key and no generation.
          setExchangeResult({ success: false, message: beaconKeyConflictMessage(existing.name) });
        } else if (backfillsKeyMaterial || beaconIntake.verdict === 'replace') {
          // Back-fill authenticated pq, the device-mailbox and/or the authority pin onto a known edge that lacks them (the pin only if none is held). For a 'replace' verdict
          // `fields` is EMPTY, so this one write can never carry the new beacon key: that goes through the release-first function below, AFTER this write.
          let keyBackfillRefused = false;
          if (beaconIntake.verdict === 'backfill' && beaconIntake.keyBackfill) {
            // A key for a contact that holds none: its own compare-and-set, which re-checks the FRESH row (no key yet, the same keys the id was derived from). The generic update below never carries a beacon field.
            keyBackfillRefused = !(await backfillContactBeaconKey(existing.id, { ...beaconIntake.keyBackfill, rowKeys }));
          }
          if (needsGenericWrite) {
            // Decided again on the record the write is applied to: another tab may have filled a gap meanwhile.
            await updateContact(existing.id, (held) => knownCardBackfill(held, d) ?? {});
          }
          await backfillSigner();
          if (beaconIntake.verdict === 'replace' && beaconIntake.replace) {
            // A newer SIGNED card for a contact we hold a beacon key for (the verdict exists only under a valid signature, for the contact whose identity key signed it:
            // `existing` was looked up by that verified fingerprint). The new key goes through the one release-first function, which queues the old key's withdraws
            // before it writes anything. The words name the BOOK's contact (existing.name), never the card's display name: the card may be the impersonator's.
            const replaced = await replaceContactBeaconKey(fingerprint, { contact: existing, next: { ...beaconIntake.replace, rowKeys } });
            setExchangeResult({ success: replaced.kind === 'replaced', message: replaceNotice(replaced, existing.name) });
          } else if (updateLineAfterBackfill(keyBackfillRefused, needsGenericWrite) === 'already-have') {
            // the key backfill was refused and nothing else was written: the contact is unchanged, so say so (the update line would be false)
            setExchangeResult({ success: true, message: `You already have "${displayName}".` });
          } else {
            setExchangeResult({ success: true, message: `Updated "${displayName}" — their key material is now stored.` });
          }
          await recordCard(existing);
        } else {
          await backfillSigner();
          setExchangeResult({ success: true, message: `You already have "${displayName}".` });
          await recordCard(existing);
        }
      } else {
        // A card is a straight-to-book add, like a hand-add: the person starts private and stays so until the two phones are linked.
        let unasked: string | null = null;
        try {
          await addContactByHand(fingerprint, {
            name: displayName,
            email: emailFromOutside(contactIdentity.email),
            fingerprint: contactIdentity.fingerprint,
            public_key: contactIdentity.public_key,
            trust_level: 'unverified',
            metadata: { connection_method: 'manual' as const },
            ...pqFields, // present ONLY on branch 4b (authenticated pq); dropped on 2/3/4a/4c
            ...mailboxField, // present ONLY under a valid signature (branch 4); dropped on 1/2/3
            ...pinField, // present ONLY under a valid signature (branch 4) and only if canonical; dropped on 1/2/3
            ...beaconIntake.fields, // the beacon key and its generation: ONLY under a valid signature, a key that passed the checks and a readable own key
          } as Omit<ContactRecord, 'id' | 'added_at' | 'owner_fingerprint'>, (why) => { unasked = why === 'no-list' ? ADD_BLOCK_COPY.addedNoList : ADD_BLOCK_COPY.addedUnchecked; }, document);
        } catch (err) {
          if (err instanceof ContactAlreadyHere) {
            const winner = err.existing;
            if (d.alarm === 'loud') {
              setExchangeResult({ success: false, message: unverifiedCardMessage(winner.name) });
            } else if (d.authorityPin && winner.next_authority_commitment && winner.next_authority_commitment !== d.authorityPin) {
              setExchangeResult({ success: false, message: authorityPinConflictMessage(winner.name) });
            } else if ((await beaconFor(winner)).beaconIntake.verdict === 'loud') {
              setExchangeResult({ success: false, message: beaconKeyConflictMessage(winner.name) });
            } else {
              setExchangeResult({ success: true, message: winner.name ? `You already have "${winner.name}".` : VISIBILITY_SWITCH_COPY.HAND_ADD_ALREADY_SHORT });
              await recordCard(winner);
              await loadContacts();
            }
            return;
          }
          if (err instanceof ContactRefused && err.reason === 'own-did') {
            setExchangeResult({ success: false, message: ownIdentityLine });
            return;
          }
          if (err instanceof ContactRefused && err.heldId) {
            const book = await getAllContacts(fingerprint, undefined, 'stored');
            const held = book.find(row => row.id === err.heldId);
            if (!held) throw err;
            setExchangeResult({ success: false, message: heldIdentityLine(held.name) });
            return;
          }
          throw err;
        }
        // Message tracks the pq disposition — loud only on a present-but-invalid signature (branch 3).
        const message =
          d.alarm === 'loud'
            ? addedUnverifiedContactMessage() // no trusted name exists yet: the contact is created FROM this card
            : d.alarm === 'soft-info'
              ? `Added "${displayName}" — their post-quantum key uses an unsupported format, so classical only.`
              : `Contact "${displayName}" added successfully.`;
        setExchangeResult({ success: d.alarm !== 'loud', message: unasked === null ? message : `${message} ${unasked}` });
      }
      await loadContacts();
    } catch (err) {
      if (err instanceof SyntaxError) {
        setExchangeResult({ success: false, message: 'Invalid JSON — paste a valid identity exchange package' });
      } else if (refusedByList(err)) {
        // the line and Unblock are drawn from blockedAdd
      } else {
        setExchangeResult({ success: false, message: contactFailureMessage(err, 'import') });
      }
    } finally {
      setLoading(false);
    }
  };

  const handleVaultExport = () => {
    if (!fingerprint) return;
    setShowVaultExportDialog(true);
  };

  const runBookExport = async (kind: 'json' | 'vcard') => {
    if (!fingerprint) return;
    try {
      setLoading(true);
      setError(null);
      setExportNote(null);
      // ONE filter for both formats (exportable.ts): blocked, switched-off and unreadable contacts stay home, notes never go, and the owner is told only HOW MANY were left out.
      const all = await getAllContacts(fingerprint);
      const { records, leftOut } = exportable(all, kind === 'json' ? 'book' : 'vcf');
      if (kind === 'json') {
        // Firewall: project each record through the safe-field allowlist (book-export.ts) so
        // device-local metadata (tags/blocked/notes/last_interaction) never lands in the plaintext
        // downloadable file. Full-fidelity backup is the ENCRYPTED vault export, not this. KB#88313.
        const exportData = toContactBookJson(records, new Date().toISOString());
        const blob = new Blob([exportData], { type: 'application/json' });
        const url = URL.createObjectURL(blob);
        const a = document.createElement('a');
        a.href = url;
        a.download = `svrnty-contacts-${new Date().toISOString().slice(0, 10)}.json`;
        document.body.appendChild(a);
        a.click();
        a.remove();
        URL.revokeObjectURL(url);
      } else {
        const edges = records.map((r) => vcfEdge(contactRecordToEdge(r)));
        const vcf = toVCardFile(edges);
        const blob = new Blob([vcf], { type: 'text/vcard' });
        const url = URL.createObjectURL(blob);
        const a = document.createElement('a');
        a.href = url;
        a.download = `svrnty-contacts-${new Date().toISOString().slice(0, 10)}.vcf`;
        document.body.appendChild(a);
        a.click();
        a.remove();
        URL.revokeObjectURL(url);
      }
      setExportNote(exportCountLine(leftOut));
    } catch (err) {
      setError(contactFailureMessage(err, 'export'));
    } finally {
      setLoading(false);
    }
  };

  const closeImport = () => {
    if (importWritingNow.current) return;
    importRound.current++;
    if (importWork.current) { importWork.current.abort(); importWork.current = null; setLoading(false); }
    setShowImportDialog(false);
    setImportNote(null);
    setImportPassword('');
  };

  const handleImportContacts = async () => {
    if (!fingerprint || !importData) return;
    if (importSealed && !importPassword) return;
    const mine = importRound.current;
    const here = () => importRound.current === mine;
    const ctl = new AbortController();
    importWork.current = ctl;
    setLoading(true);
    try {
      await assertBookOpens(fingerprint); // the whole book must open before a write (a row that doesn't could be a blocked person's)
      if (!here()) return;
      setImportError(null);
      setImportNote(null);
      let entries: unknown[];
      let unbindable = 0;
      let differentOwner = false;
      let marked: unknown[] = [];
      let markedInFile = 0;
      if (importSealed) {
        // Open the sealed file, then hand its plaintext to the same parser and importer a plain paste uses (caps, unverified, the store's own checks).
        try {
          const file = contactBookFile(await openSealedBook(importData, importPassword, undefined, undefined, ctl.signal));
          // Rows exported without their post-quantum keys can never bind to their fingerprint: counted with the keyless rows, not tried.
          const split = splitUnbindable(file.entries);
          ({ blocked: marked, open: entries } = splitBlocked(split.attempt, file.entries));
          markedInFile = countBlocked(file.entries);
          unbindable = split.unbindable;
          differentOwner = namesDifferentOwner(file.owner, fingerprint);
        } catch (err) {
          if (!here()) return; // closed: a cancelled import is no failure
          setImportError(err instanceof ContactBookTooLarge ? SEALED_BOOK_MESSAGES.tooLarge : sealedFailureMessage(err));
          return;
        }
      } else {
        entries = contactBookEntries(importData);
      }
      if (!here()) return; // closed before the first write: nothing is written
      importWritingNow.current = true;
      setImportWriting(true);
      // The contacts a SEALED file marks as blocked come back blocked, and first (own-file-blocks.ts). For a plain paste nothing about blocking is read: `marked` stays empty.
      const shut = markedInFile > 0 ? await importBlockedInto(fingerprint, marked, markedInFile) : null;
      // A file carries identity only: book-import builds each contact field by field, always 'unverified', and the store still checks every binding.
      const openSummary = await importContactBook(entries, async (contact) => {
        const before = await getContactByFingerprint(fingerprint, contact.fingerprint);
        await addContactFromFile(fingerprint, contact); // a file: saved pending, never from the default; checks the binding first, so a mismatch still throws; an existing fingerprint returns the existing record
        return before ? 'existing' : 'added';
      });
      const summary = shut ? joinSummaries(shut.summary, openSummary) : openSummary;
      await loadContacts();
      // A sealed file's keyless rows get one fixed sentence (a count, no names from the file); its owner, when it is not this identity, one fixed notice.
      const keyless = importSealed ? splitMissingKeys(summary.failed) : { missingKeys: 0, other: summary.failed };
      const withoutKeys = keyless.missingKeys + unbindable;
      const message = importSealed
        ? [
            importMessage({ ...summary, failed: keyless.other, total: summary.total - keyless.missingKeys }),
            withoutKeys > 0 ? SEALED_BOOK_MESSAGES.missingKeys(withoutKeys) : null,
            shut ? blockedImportNote(shut) : null,
            differentOwner ? SEALED_BOOK_MESSAGES.differentOwner : null,
          ].filter(Boolean).join(' ') || null
        : importMessage(summary);
      if (summary.refused || summary.failed.length > 0 || unbindable > 0 || (shut?.unfinished ?? 0) > 0) {
        setImportError(message);
        return;
      }
      if (summary.total === 0) {
        setImportError('No contacts found in that file.');
        return;
      }
      if (message) {
        setImportNote(message);
        return;
      }
      setImportData('');
      setImportPassword('');
      setShowImportDialog(false);
    } catch (err) {
      if (!here()) return;
      if (!(err instanceof ContactBookTooLarge || err instanceof SyntaxError || err instanceof UnreadableContactRows)) console.error('Contact import failed:', errorTag(err));
      setImportError(plainPasteFailureMessage(err));
    } finally {
      if (here()) { importWork.current = null; importWritingNow.current = false; setImportWriting(false); setLoading(false); }
    }
  };

  const openEditDialog = (contact: Contact) => {
    if (isSvrnNetworkContact(contact)) {
      setError('SVRNTY contacts are key-bound — profile edit is locked.');
      return;
    }
    setSelectedContact(contact);
    setEditContactForm({
      id: contact.id,
      name: contact.name,
      email: contact.email,
      fingerprint: contact.fingerprint,
      public_key: contact.public_key,
      notes: contact.metadata?.notes || '',
      phonesText: '',
      emailsText: '',
      urlsText: '',
      handlesText: '',
    });
    setBookFields(fieldsFromContactInfo(contact.contact_info));
    setShowEditDialog(true);
  };

  const handleLinkToSvrnty = async () => {
    if (!selectedContact || !fingerprint) return;
    try {
      await assertBookOpens(fingerprint); // the whole book must open before a write (a row that doesn't could be a blocked person's)
      setLinkError(null);
      setLoading(true);
      const fp = linkFingerprint.trim();
      const pk = linkPublicKey.trim();
      if (!fp || !pk) {
        throw new ContactInputError('link-empty');
      }
      // The async step is only the key binding; the write itself is a synchronous function of the held record, which keeps the classical
      // channels on the living card as contact_info + classical_extras.
      const bound = await bindLinkTarget(fp, pk);
      await updateContact(selectedContact.id, (fresh) => linkHeldPatch(fresh, bound));
      setLinkDialogOpen(false);
      setLinkFingerprint('');
      setLinkPublicKey('');
      setShowDetailDialog(false);
      await loadContacts();
      onContactsChange?.();
    } catch (err) {
      setLinkError(contactFailureMessage(err, 'link'));
    } finally {
      setLoading(false);
    }
  };

  const handleToggleGroup = async (tag: string) => {
    if (!selectedContact || !fingerprint) return;
    // The tag list is recomputed from the record held when the write runs, not from the copy this dialog opened with.
    if (await bookRefused('edit')) return; // the whole book must open before a write (a row that doesn't could be a blocked person's)
    await updateContact(selectedContact.id, (fresh) => toggleTagPatch(fresh, tag));
    const after = await getContact(selectedContact.id, fingerprint);
    if (after) setSelectedContact(recordToContact(after));
    await loadContacts();
    onContactsChange?.();
  };

  const handleShareSettingsChange = async (next: ContactShareSettings) => {
    if (!selectedContact || !fingerprint) return;
    if (!isSvrnNetworkContact(selectedContact)) return;
    // piece-1 SET-path clamp (survivor-safety, by-construction): open_visibility is a TRUSTED-only reveal
    // gate in v1. getKnownPeers reads the RECORD, so an unclamped untrusted-open record would REVEAL (B1
    // drops &&trusted) + get an allowed_senders row (C2 drops trusted). Clamp open_vis→false on a
    // non-trusted edge at the WRITE so no untrusted-open edge is ever created — regardless of the toggle
    // UI. (pcp is NOT clamped: it's a privacy control valid on any edge.) piece-2 removes this to go live.
    // ★★ trusted via edgeTrusted (reveal derivation), NOT isTrusted(@112 trust_level-only) — #158853.
    // Only the settings the owner CHANGED are applied, on top of the settings the record holds NOW, and the clamp is decided on the record
    // held NOW (its trust may have changed since this screen was drawn). See applyShareSettingsChange.
    const seen = readShareSettings(selectedContact);
    // Go-private is a write that protects the owner, and a share-settings change cannot be told apart in advance: all of them take the book lock (shared) and the contact's lock.
    try {
      await assertBookOpens(fingerprint); // the whole book must open before a write (a row that doesn't could be a blocked person's)
      await withSafetyWrite(selectedContact.id, () => updateContact(selectedContact.id, (fresh) => shareSettingsPatch(fresh, seen, next)));
    } catch (err) {
      const words = describeSafetyWriteFailure(err, 'Sharing setting');
      if (!words) throw err;
      setError(words);
      return;
    }
    const after = await getContact(selectedContact.id, fingerprint);
    if (!after) {
      // The contact is gone: its allowed-senders row must not outlive it. An all-false consent removes the row (idempotent).
      void reconcileAllowedOnConsentChange({ ownerFp: fingerprint, senderFp: selectedContact.fingerprint, consent: NO_CONSENT });
      return;
    }
    const afterContact = recordToContact(after);
    setSelectedContact(afterContact);
    // #572 part 2 (flip-blocker b): go-private (open_visibility→false) → DELETE; go-open (→true, while
    // trusted ∩ !blocked) → ADD. Reconcile mirrors whichever way the open-visibility axis just moved.
    // Consent is built from the record read back after the write (NOT `next`, NOT the screen's copy) so the allowed_senders mirror matches
    // what was stored (H1 supersedes the D1 edit that used `next`). pcp is unclamped, so it equals next's.
    void reconcileAllowedOnConsentChange({
      ownerFp: fingerprint,
      senderFp: afterContact.fingerprint,
      consent: consentFromRecord(afterContact),
    });
    await loadContacts();
  };

  // --- Render ---

  return (
    <div
      className="w-full"
      style={{
        fontFamily: E.fontSans,
        color: E.text,
        borderRadius: 16,
        border: `1px solid ${E.border}`,
        background: E.surface,
        backdropFilter: 'blur(20px)',
        WebkitBackdropFilter: 'blur(20px)',
        boxShadow: 'var(--se-glass-shadow)',
        overflow: 'visible',
      }}
    >
      
      {bookUnreadable && (
        <p role="status" data-testid="unreadable-contact-rows" style={{ margin: 0, padding: '14px 20px', borderBottom: `1px solid ${E.border}`, color: E.text, fontSize: 13, lineHeight: 1.5 }}>
          {UNREADABLE_BOOK_LINE}
        </p>
      )}
      {unprotectedRows && (
        <p role="status" data-testid="unprotected-contact-rows" style={{ margin: 0, padding: '14px 20px', borderBottom: `1px solid ${E.border}`, color: E.text, fontSize: 13, lineHeight: 1.5 }}>
          {UNPROTECTED_CONTACT_ROWS_LINE}
        </p>
      )}
      <KnowStatusNotice />
      <div style={{ borderBottom: `1px solid ${E.border}`, padding: '20px 20px 16px' }}>
        <div className="flex flex-col sm:flex-row sm:justify-between sm:items-start gap-4">
          <div>
            <p
              style={{
                margin: 0,
                fontSize: 11,
                letterSpacing: '0.2em',
                textTransform: 'uppercase',
                color: E.accent,
                fontFamily: E.fontSans,
                fontWeight: 500,
              }}
            >
              Address book
            </p>
            <h2
              style={{
                margin: '6px 0 0',
                fontFamily: E.fontSerif,
                fontWeight: 300,
                fontSize: 28,
                letterSpacing: '0.03em',
                color: E.text,
                display: 'flex',
                alignItems: 'center',
                gap: 10,
              }}
            >
              <Shield className="h-5 w-5" style={{ color: E.accent }} />
              Living Address Book
            </h2>
            <p
              style={{
                margin: '8px 0 0',
                fontSize: 14,
                fontWeight: 300,
                color: E.muted,
                fontFamily: E.fontSans,
                maxWidth: 480,
                lineHeight: 1.55,
              }}
            >
              Every imported contact (VCF and exchange). Classical entries you can edit;
              SVRNTY peers are key-bound. Share your own identity from the Identity tab.
            </p>
            {/* An empty book with no search and not the Blocked view. Up here, not in the empty box below: on a phone the card above that box
                is ~600px tall, so a notice inside it starts below the fold (e2e/passphrase-loss-notice.spec.ts measures it at scrollY 0). */}
            {!loading && filteredContacts.length === 0 && !searchQuery && !showBlocked && (
              <p
                data-testid="passphrase-loss-notice"
                style={{ fontFamily: E.fontSans, fontSize: 13, fontWeight: 300, color: E.muted, marginTop: 12, maxWidth: 480, lineHeight: 1.5 }}
              >
                {PASSPHRASE_LOSS_NOTICE_CONTACTS}
              </p>
            )}
          </div>
          <div className="flex flex-wrap gap-2">
            <Button variant="outline" size="sm" onClick={() => setShowImportExchangeDialog(true)} style={emberGhostBtn}>
              <Download className="h-4 w-4 mr-2" />
              Import Contact
            </Button>
            <Button variant="outline" size="sm" onClick={() => setShowVcardImport(true)} data-testid="import-contacts-trigger" style={emberGhostBtn}>
              <Upload className="h-4 w-4 mr-2" />
              Import contacts
            </Button>
            <DropdownMenu>
              <DropdownMenuTrigger asChild>
                <Button variant="outline" size="sm" style={emberGhostBtn}>
                  <Share2 className="h-4 w-4 mr-2" />
                  More
                </Button>
              </DropdownMenuTrigger>
              <DropdownMenuContent>
                <DropdownMenuLabel>Vault</DropdownMenuLabel>
                <DropdownMenuSeparator />
                <DropdownMenuItem onClick={handleVaultExport}>
                  <Download className="h-4 w-4 mr-2" style={{ color: E.accent }} />
                  Export Vault (.svrnty)
                </DropdownMenuItem>
                <DropdownMenuSeparator />
                <DropdownMenuLabel>Data</DropdownMenuLabel>
                <DropdownMenuSeparator />
                <DropdownMenuItem onClick={() => setPendingBookExport('json')}>
                  <FileJson className="h-4 w-4 mr-2" />
                  Export Contacts as JSON
                </DropdownMenuItem>
                <DropdownMenuItem onClick={() => setPendingBookExport('vcard')}>
                  <Download className="h-4 w-4 mr-2" />
                  Export all as vCard (phone book)
                </DropdownMenuItem>
                <DropdownMenuItem onClick={() => setShowImportDialog(true)}>
                  <Upload className="h-4 w-4 mr-2" />
                  Import Contacts from JSON
                </DropdownMenuItem>
              </DropdownMenuContent>
            </DropdownMenu>
          </div>
        </div>
      </div>

      <div className="p-4 sm:p-6">
        {error && (
          <Alert variant="destructive" className="mb-4">
            <AlertTitle>Error</AlertTitle>
            <AlertDescription>{error}</AlertDescription>
          </Alert>
        )}
        {exportNote && (
          <Alert className="mb-4">
            <AlertDescription>{exportNote}</AlertDescription>
          </Alert>
        )}

        <div className="flex flex-col sm:flex-row justify-between items-start sm:items-center gap-4 mb-4">
          <div className="flex w-full sm:w-auto flex-1 items-center gap-2">
            <div className="relative min-w-0 flex-1 sm:w-72 sm:flex-none">
              <Search className="absolute left-2 top-2.5 h-4 w-4" style={{ color: E.dim }} />
              <Input
                placeholder="Search by name, email, fingerprint..."
                className="pl-8"
                value={searchQuery}
                onChange={(e) => setSearchQuery(e.target.value)}
                style={{
                  fontFamily: E.fontSans,
                  background: E.inputBg,
                  borderColor: E.border,
                  color: E.text,
                }}
              />
            </div>
            <select
              data-testid="contacts-book-sort"
              aria-label="Sort contacts"
              value={bookSort}
              onChange={(e) => setBookSort(e.target.value as BookSort)}
              style={{
                fontFamily: E.fontSans,
                fontSize: 12,
                color: E.text,
                background: E.inputBg,
                border: `1px solid ${E.border}`,
                borderRadius: 8,
                padding: '8px 10px',
                flexShrink: 0,
              }}
            >
              {BOOK_SORTS.map((s) => (
                <option key={s.id} value={s.id}>
                  {s.label}
                </option>
              ))}
            </select>
          </div>
          <Button onClick={() => setShowAddDialog(true)} style={emberPrimaryBtn}>
            <UserPlus className="h-4 w-4 mr-2" />
            Add Contact
          </Button>
        </div>

        {/* Primary tabs: All / Classical / SVRNTY — Blocked lives in ⋯ */}
        <div className="flex flex-wrap items-center gap-2 mb-3">
          {([
            ['all', `All (${allCount})`],
            ['classical', `Classical (${classicalCount})`],
            ['svrn', `SVRNTY (${svrnCount})`],
          ] as const).map(([id, label]) => (
            <button
              key={id}
              type="button"
              onClick={() => {
                setBookScope(id);
                setSelectedIds(new Set());
                setShowBlocked(false);
              }}
              style={{
                fontFamily: E.fontSans,
                fontSize: 12,
                padding: '6px 12px',
                borderRadius: 999,
                border: `1px solid ${bookScope === id && !showBlocked ? E.borderLit : E.border}`,
                background:
                  bookScope === id && !showBlocked
                    ? 'color-mix(in srgb, var(--se-accent) 14%, transparent)'
                    : 'transparent',
                color: bookScope === id && !showBlocked ? E.accent : E.muted,
                cursor: 'pointer',
              }}
            >
              {label}
            </button>
          ))}
          <DropdownMenu>
            <DropdownMenuTrigger asChild>
              <button
                type="button"
                aria-label="Book options"
                title="Book options"
                style={{
                  fontFamily: E.fontSans,
                  fontSize: 11,
                  padding: '6px 8px',
                  borderRadius: 8,
                  border: `1px solid ${E.border}`,
                  background: showBlocked
                    ? 'color-mix(in srgb, var(--se-accent) 10%, transparent)'
                    : 'transparent',
                  color: E.muted,
                  cursor: 'pointer',
                  display: 'inline-flex',
                  alignItems: 'center',
                }}
              >
                <MoreHorizontal className="h-4 w-4" />
              </button>
            </DropdownMenuTrigger>
            <DropdownMenuContent align="start" style={{ fontFamily: E.fontSans }}>
              <DropdownMenuLabel style={{ fontFamily: E.fontSans }}>Book</DropdownMenuLabel>
              <DropdownMenuSeparator />
              <DropdownMenuItem
                onClick={() => {
                  setShowBlocked((v) => !v);
                  setSelectedIds(new Set());
                  setSelectionMode(false);
                }}
                style={{ fontFamily: E.fontSans, cursor: 'pointer' }}
              >
                {showBlocked ? 'Hide blocked contacts' : 'View blocked contacts'}
                {!showBlocked && blockedCount > 0 ? ` (${blockedCount})` : ''}
              </DropdownMenuItem>
            </DropdownMenuContent>
          </DropdownMenu>
          <button
            type="button"
            data-testid="book-groups-btn"
            onClick={() => setGroupsOpen((v) => !v)}
            style={{
              fontFamily: E.fontSans,
              fontSize: 11,
              padding: '4px 10px',
              borderRadius: 8,
              border: `1px solid ${groupsOpen || groupFilterTag ? E.borderLit : E.border}`,
              background: groupsOpen
                ? 'color-mix(in srgb, var(--se-accent) 14%, transparent)'
                : 'transparent',
              color: E.accent,
              cursor: 'pointer',
              display: 'inline-flex',
              alignItems: 'center',
              gap: 6,
            }}
          >
            <Users className="h-3.5 w-3.5" />
            Groups{groupFilterTag ? ` · ${groupFilterTag}` : knownGroupTags.length ? ` (${knownGroupTags.length})` : ''}
          </button>
          <button
            type="button"
            disabled={bulkRunning}
            onClick={() => {
              setSelectionMode((v) => !v);
              setSelectedIds(new Set());
              setBulkSaid(null);
              setBulkGroupName('');
              setBulkGroupNote(null);
            }}
            style={{
              marginLeft: 'auto',
              fontFamily: E.fontSans,
              fontSize: 11,
              padding: '4px 10px',
              borderRadius: 8,
              border: `1px solid ${E.border}`,
              background: selectionMode ? 'color-mix(in srgb, var(--se-accent) 14%, transparent)' : 'transparent',
              color: E.accent,
              cursor: 'pointer',
            }}
          >
            {selectionMode ? 'Done selecting' : 'Select multiple'}
          </button>
        </div>

        {groupsOpen ? (
          <div
            data-testid="book-groups-panel"
            className="mb-3 p-3 rounded-xl"
            style={{ border: `1px solid ${E.border}`, background: E.surfaceSolid, fontFamily: E.fontSans }}
          >
            <div className="flex justify-between gap-2 mb-2">
              <p style={{ margin: 0, fontSize: 12, color: E.muted }}>
                Local groups · select · rename · remove · never published
              </p>
              <button
                type="button"
                onClick={() => {
                  setGroupFilterTag(null);
                  setGroupsOpen(false);
                }}
                style={{
                  fontSize: 11,
                  padding: '4px 8px',
                  borderRadius: 8,
                  border: `1px solid ${E.border}`,
                  background: 'transparent',
                  color: E.muted,
                  cursor: 'pointer',
                  fontFamily: E.fontSans,
                }}
              >
                Close
              </button>
            </div>
            <div className="flex flex-wrap gap-1.5 mb-2">
              <button
                type="button"
                onClick={() => setGroupFilterTag(null)}
                style={{
                  fontSize: 11,
                  padding: '4px 10px',
                  borderRadius: 8,
                  border: `1px solid ${groupFilterTag === null ? E.borderLit : E.border}`,
                  background: groupFilterTag === null ? 'color-mix(in srgb, var(--se-accent) 12%, transparent)' : 'transparent',
                  color: E.muted,
                  cursor: 'pointer',
                  fontFamily: E.fontSans,
                }}
              >
                All contacts
              </button>
            </div>
            {knownGroupTags.length === 0 ? (
              <p style={{ margin: 0, fontSize: 12, color: E.dim }}>
                No groups yet — Select multiple, then Add to group.
              </p>
            ) : (
              <ul className="flex flex-col gap-2" style={{ listStyle: 'none', margin: 0, padding: 0 }}>
                {knownGroupTags.map((tag) => {
                  const count = contacts.filter((c) => (c.metadata?.tags || []).includes(tag)).length;
                  const isEditing = editingGroupTag === tag;
                  return (
                    <li
                      key={tag}
                      className="flex flex-wrap gap-2 items-center"
                      style={{
                        padding: '8px 10px',
                        borderRadius: 10,
                        border: `1px solid ${groupFilterTag === tag ? E.borderLit : E.border}`,
                        background:
                          groupFilterTag === tag
                            ? 'color-mix(in srgb, var(--se-accent) 10%, transparent)'
                            : 'transparent',
                      }}
                    >
                      {isEditing ? (
                        <>
                          <Input
                            value={editGroupTagName}
                            onChange={(e) => setEditGroupTagName(e.target.value)}
                            className="flex-1 min-w-[120px]"
                            aria-label={`Rename ${tag}`}
                          />
                          <Button
                            type="button"
                            size="sm"
                            disabled={loading || !editGroupTagName.trim()}
                            onClick={async () => {
                              const next = editGroupTagName.trim();
                              if (!next || next === tag) return;
                              try {
                                await assertBookOpens(fingerprint); // the whole book must open before a write (a row that doesn't could be a blocked person's)
                                for (const c of contacts) {
                                  if (!(c.metadata?.tags || []).includes(tag)) continue; // a cheap filter on the loaded list; the write re-checks on the record it holds
                                  await updateContact(c.id, (fresh) => renameTagPatch(fresh, tag, next));
                                }
                                if (groupFilterTag === tag) setGroupFilterTag(next);
                                setEditingGroupTag(null);
                                setEditGroupTagName('');
                                setBulkGroupNote(`Renamed “${tag}” → “${next}” (local only).`);
                                await loadContacts();
                              } catch (err) {
                                setError(contactFailureMessage(err, 'renameGroup'));
                              }
                            }}
                          >
                            Save
                          </Button>
                          <Button
                            type="button"
                            size="sm"
                            variant="outline"
                            onClick={() => {
                              setEditingGroupTag(null);
                              setEditGroupTagName('');
                            }}
                          >
                            Cancel
                          </Button>
                        </>
                      ) : (
                        <>
                          <button
                            type="button"
                            onClick={() => setGroupFilterTag((cur) => (cur === tag ? null : tag))}
                            style={{
                              flex: 1,
                              textAlign: 'left',
                              background: 'none',
                              border: 'none',
                              color: E.text,
                              cursor: 'pointer',
                              fontFamily: E.fontSans,
                              fontSize: 13,
                              padding: 0,
                            }}
                          >
                            {tag}
                            <span style={{ color: E.dim, marginLeft: 8, fontSize: 11 }}>{count}</span>
                          </button>
                          <Button
                            type="button"
                            size="sm"
                            variant="outline"
                            onClick={() => {
                              const ids = contacts
                                .filter((c) => (c.metadata?.tags || []).includes(tag))
                                .map((c) => c.id);
                              setSelectedIds(new Set(ids));
                              setSelectionMode(true);
                              setGroupFilterTag(tag);
                              setGroupsOpen(false);
                            }}
                          >
                            Select
                          </Button>
                          <Button
                            type="button"
                            size="sm"
                            variant="outline"
                            onClick={() => {
                              setEditingGroupTag(tag);
                              setEditGroupTagName(tag);
                            }}
                          >
                            Edit
                          </Button>
                          <Button
                            type="button"
                            size="sm"
                            variant="outline"
                            disabled={loading}
                            onClick={async () => {
                              if (!window.confirm(`Remove group “${tag}” from all contacts? Tags are local-only.`)) return;
                              try {
                                await assertBookOpens(fingerprint); // the whole book must open before a write (a row that doesn't could be a blocked person's)
                                for (const c of contacts) {
                                  if (!(c.metadata?.tags || []).includes(tag)) continue; // a cheap filter on the loaded list; the write re-checks on the record it holds
                                  await updateContact(c.id, (fresh) => removeTagPatch(fresh, tag));
                                }
                                if (groupFilterTag === tag) setGroupFilterTag(null);
                                setBulkGroupNote(`Removed group “${tag}”.`);
                                await loadContacts();
                              } catch (err) {
                                setError(contactFailureMessage(err, 'removeGroup'));
                              }
                            }}
                          >
                            Remove
                          </Button>
                        </>
                      )}
                    </li>
                  );
                })}
              </ul>
            )}
          </div>
        ) : null}

        {showBlocked ? (
          <p
            style={{
              margin: '0 0 10px',
              fontSize: 12,
              color: E.dim,
              fontFamily: E.fontSans,
            }}
          >
            Showing blocked · turn off via ⋯
          </p>
        ) : null}

        {!showBlocked && bookScope === 'svrn' ? (
          <div className="flex flex-wrap items-center gap-2 mb-3">
            {([
              ['all', 'All SVRNTY'],
              ['known', `Known (${knownCount})`],
              ['trusted', `Trusted (${trustedCount})`],
            ] as const).map(([id, label]) => (
              <button
                key={id}
                type="button"
                onClick={() => setSvrnFilter(id)}
                style={{
                  fontFamily: E.fontSans,
                  fontSize: 11,
                  padding: '4px 10px',
                  borderRadius: 8,
                  border: `1px solid ${svrnFilter === id ? E.borderLit : E.border}`,
                  background: svrnFilter === id ? 'color-mix(in srgb, var(--se-accent) 10%, transparent)' : 'transparent',
                  color: E.text,
                  cursor: 'pointer',
                }}
              >
                {label}
              </button>
            ))}
          </div>
        ) : null}

        {bulkSaid && bulkSaid.owner === fingerprint ? (
          <Alert variant={bulkSaid.failed ? 'destructive' : 'default'} className="mb-4" data-testid="bulk-result">
            <AlertDescription>{bulkSaid.lines.map((line) => <p key={line}>{line}</p>)}</AlertDescription>
          </Alert>
        ) : null}
        {selectionMode && (
          <div
            className="flex flex-col gap-2 mb-4 p-3 rounded-xl"
            style={{ border: `1px solid ${E.border}`, background: E.surfaceSolid }}
          >
            <div className="flex flex-wrap gap-2 items-center">
              <span style={{ fontSize: 12, color: E.muted, fontFamily: E.fontSans, alignSelf: 'center' }}>
                {selectedIds.size} selected
              </span>
              <input
                type="text"
                value={bulkGroupName}
                onChange={(e) => {
                  setBulkGroupName(e.target.value);
                  setBulkGroupNote(null);
                }}
                placeholder="Group label (local private tag)"
                disabled={selectedIds.size === 0 || loading || bulkRunning}
                style={{
                  flex: 1,
                  minWidth: 160,
                  fontFamily: E.fontSans,
                  fontSize: 12,
                  padding: '6px 10px',
                  borderRadius: 8,
                  border: `1px solid ${E.border}`,
                  background: E.inputBg,
                  color: E.text,
                  outline: 'none',
                }}
              />
              <Button
                size="sm"
                variant="outline"
                style={emberGhostBtn}
                disabled={loading || bulkRunning || selectedIds.size === 0 || !bulkGroupName.trim()}
                onClick={() => {
                  const name = bulkGroupName.trim();
                  if (!name || selectedIds.size === 0) return;
                  void (async () => {
                    setLoading(true);
                    try {
                      await assertBookOpens(fingerprint); // the whole book must open before a write (a row that doesn't could be a blocked person's)
                      for (const id of selectedIds) {
                        const c = contacts.find((x) => x.id === id);
                        if (!c) continue;
                        await updateContact(id, (fresh) => addTagPatch(fresh, name));
                      }
                      await loadContacts();
                      onContactsChange?.();
                      setBulkGroupNote(`Added “${name}” to ${selectedIds.size} contact(s). Local only — never published.`);
                      setBulkGroupName('');
                      setSelectedIds(new Set());
                    } catch (err) {
                      setError(contactFailureMessage(err, 'assignGroup'));
                    } finally {
                      setLoading(false);
                    }
                  })();
                }}
              >
                Add to group
              </Button>
              {selectedHasSvrn ? (
                <>
                  <Button
                    size="sm"
                    variant="outline"
                    style={emberGhostBtn}
                    disabled={loading || bulkRunning || selectedIds.size === 0}
                    onClick={() => void actOnSelected('trust')}
                  >
                    Trust
                  </Button>
                  <Button
                    size="sm"
                    variant="outline"
                    style={emberGhostBtn}
                    disabled={loading || bulkRunning || selectedIds.size === 0}
                    onClick={() => void actOnSelected('revoke')}
                  >
                    Revoke trust
                  </Button>
                </>
              ) : null}
              <Button
                size="sm"
                variant="outline"
                style={emberGhostBtn}
                disabled={loading || bulkRunning || selectedIds.size === 0}
                onClick={() => void actOnSelected('block')}
              >
                Block
              </Button>
              <Button
                size="sm"
                variant="outline"
                style={emberGhostBtn}
                disabled={loading || bulkRunning || deleteReach(contacts, selectedIds, showBlocked).length === 0}
                onClick={() => {
                  if (!window.confirm(`Delete ${deleteReach(contacts, selectedIds, showBlocked).length} contact(s)? This cannot be undone.`)) return;
                  void actOnSelected('delete');
                }}
              >
                Delete
              </Button>
            </div>
            {knownGroupTags.length > 0 ? (
              <div className="flex flex-wrap gap-1.5 items-center">
                <span style={{ fontSize: 10, color: E.dim, fontFamily: E.fontSans }}>Reuse:</span>
                {knownGroupTags.map((tag) => (
                  <button
                    key={tag}
                    type="button"
                    onClick={() => setBulkGroupName(tag)}
                    style={{
                      fontSize: 10,
                      fontFamily: E.fontSans,
                      color: E.muted,
                      border: `1px solid ${E.border}`,
                      borderRadius: 6,
                      padding: '2px 8px',
                      background: bulkGroupName === tag ? 'color-mix(in srgb, var(--se-accent) 12%, transparent)' : 'transparent',
                      cursor: 'pointer',
                    }}
                  >
                    {tag}
                  </button>
                ))}
              </div>
            ) : null}
            {bulkGroupNote ? (
              <p style={{ margin: 0, fontSize: 11, color: E.ok, fontFamily: E.fontSans }}>{bulkGroupNote}</p>
            ) : (
              <FirstVisitHint id="book-groups" label="Groups stay on this device">
                Groups are local private tags (stripped on the wire). Introduce / resync / privacy need fleet.
              </FirstVisitHint>
            )}
          </div>
        )}

        <div
          className="w-full contacts-book-pane"
          data-card-open={selectedContact && !selectionMode ? '1' : '0'}
        >
            {loading ? (
              <div className="flex justify-center p-8">
                <RefreshCw className="h-8 w-8 animate-spin" style={{ color: E.dim }} />
              </div>
            ) : filteredContacts.length === 0 ? (
              <div
                className="text-center p-12 rounded-lg"
                style={{ border: `1px dashed ${E.border}` }}
              >
                <div
                  className="inline-flex justify-center items-center w-16 h-16 rounded-full mb-4"
                  style={{
                    background: 'color-mix(in srgb, var(--se-accent) 10%, transparent)',
                    border: `1px solid ${E.border}`,
                  }}
                >
                  {searchQuery ? <Search className="h-8 w-8" style={{ color: E.dim }} /> : <UserPlus className="h-8 w-8" style={{ color: E.dim }} />}
                </div>
                <p style={{ fontFamily: E.fontSerif, fontSize: 22, fontWeight: 300, color: E.text, margin: 0 }}>
                  {searchQuery
                    ? 'No matching contacts'
                    : showBlocked
                      ? 'No blocked contacts'
                      : 'No contacts yet'}
                </p>
                <p style={{ fontFamily: E.fontSans, fontSize: 13, fontWeight: 300, color: E.muted, marginTop: 8, maxWidth: 360, marginLeft: 'auto', marginRight: 'auto', lineHeight: 1.55 }}>
                  {searchQuery
                    ? 'Try a different search'
                    : showBlocked
                      ? 'Blocked stays out of the main book — exit via ⋯'
                      : 'Import a VCF or add someone to start your master book'}
                </p>
              </div>
            ) : (
              <div
                key={`${bookScope}-${showBlocked}-${groupFilterTag ?? ''}-${searchQuery}`}
                className="contacts-book-scroll"
                data-testid="contacts-book-scroll"
                role="region"
                aria-label="Contacts"
                tabIndex={0}
              >
                <MasterAddressBookList
                  rows={masterRows}
                  selectedIds={selectedIds}
                  selectionMode={selectionMode}
                  liveIds={liveIds}
                  openId={selectionMode ? undefined : selectedContact?.id}
                  onToggleSelect={toggleSelected}
                onOpen={(id) => {
                  if (selectedContact?.id === id) {
                    setSelectedContact(null);
                    setBookSheetExpanded(false);
                    setBookActionsOpen(false);
                    return;
                  }
                  const contact = contacts.find((c) => c.id === id);
                  if (!contact) return;
                  setSelectedContact(contact);
                  setBookSheetExpanded(true);
                  setBookActionsOpen(false);
                  setShowDetailDialog(false);
                }}
                />
              </div>
            )}
          {selectedContact && !selectionMode ? (() => {
          const focused = contacts.find((c) => c.id === selectedContact.id) ?? selectedContact;
          const edge = contactRecordToEdge(focused);
          const vis = visualForContact(focused);
          const svrn = isSvrnNetworkContact(focused);
          const pending = isPendingSvrntyContact(focused);
          const verified = ownerHasVerified(edge);
          const trusted = isTrusted(focused);
          const fp = String(edge.peer_fingerprint || focused.fingerprint || '').replace(/[^0-9a-fA-F]/g, '');
          const canChat = !!onOpenChat && svrn && fp.length >= 16;
          const closeMenu = () => setBookActionsOpen(false);
          const tags = focused.metadata?.tags || [];
          const groupChoices = Array.from(new Set([...contacts.flatMap((c) => c.metadata?.tags || []), ...tags])).sort();
          const share = readShareSettings(focused);
          return (
            <div ref={bookCardRef} className="contacts-book-card">
            <ContactActionCard
              testId="contact-action-card"
              name={focused.name}
              contact={svrn ? edge : undefined}
              bondLabel={vis.label}
              bondColor={vis.chipColorCss}
              lit={vis.lit}
              distress={contactHasDistress(focused)}
              introPending={pending}
              expanded={bookSheetExpanded}
              onToggleExpand={() => setBookSheetExpanded((v) => !v)}
              onClose={() => {
                setHeldOpenFor(null);
                setSelectedContact(null);
                setBookActionsOpen(false);
                setBookSheetExpanded(false);
              }}
              canChat={canChat}
              onChat={() => onOpenChat?.({ fingerprint: fp, name: focused.name })}
              canSendUpdate={!!onSendMethodUpdate && svrn && !pending && fp.length >= 16}
              onSendUpdate={() => onSendMethodUpdate?.({ fingerprint: fp, name: focused.name })}
              actionsOpen={bookActionsOpen}
              onActionsOpenChange={setBookActionsOpen}
              actionsSide="up"
              removedBeforeNotice={removedBefore && removedBefore.contactId === focused.id ? {
                failed: removedBefore.failed,
                busy: removedBefore.busy,
                onKeep: () => { void keepRemovedPerson(); },
                onRemoveAgain: () => setConfirmKind('remove'),
                onNotNow: () => setRemovedBefore((cur) => (cur ? { ...cur, failed: false } : cur)),
              } : undefined}
              actions={(
                <>
                  {!svrn ? (
                    <CardMenuItem label="Invite to SVRNTY" onClick={() => { setInviteOpen(true); closeMenu(); }} />
                  ) : null}
                  {!svrn ? (
                    <CardMenuItem
                      label="Link to SVRNTY"
                      onClick={() => { setLinkError(null); setLinkDialogOpen(true); closeMenu(); }}
                    />
                  ) : null}
                  <CardMenuItem
                    label="Edit"
                    onClick={() => { openEditDialog(focused); closeMenu(); }}
                  />
                  {/* Verify is its own entry, reachable whatever the trust or block state; the Trust item below still opens the same sheet first when the owner has not verified. */}
                  {svrn && !pending ? (
                    <CardMenuItem
                      testId="galaxy-verify"
                      label={verified ? VERIFY_ENTRY_COPY.verified : VERIFY_ENTRY_COPY.verify}
                      onClick={() => {
                        verifiedForTrust.current = false;
                        setTrustAfterVerify(false);
                        setVerifyOpen(true);
                        closeMenu();
                      }}
                    />
                  ) : null}
                  {/* A blocked contact is not offered "Trust" (a mis-tap would deposit trust for someone the owner is hiding from; Unblock first).
                      Retracting trust that already exists stays available. */}
                  {svrn && !pending && trustItemShown(fingerprint, focused.fingerprint, { trusted, blocked: isContactBlocked(focused) }) ? (
                    <CardMenuItem
                      testId={trusted ? 'galaxy-trust-remove' : 'galaxy-trust'}
                      label={trusted ? 'Remove trust' : 'Trust'}
                      primary={!trusted}
                      danger={trusted}
                      onClick={() => {
                        if (trusted) setConfirmKind('break');
                        else if (!verified) {
                          verifiedForTrust.current = false;
                          setTrustAfterVerify(true);
                          setVerifyOpen(true);
                        } else setConfirmKind('trust');
                        closeMenu();
                      }}
                    />
                  ) : null}
                  {svrn && canGive ? (
                    <CardMenuItem
                      label="Give a piece"
                      onClick={() => { setShowShardGiveDialog(true); closeMenu(); }}
                    />
                  ) : null}
                  <CardMenuItem
                    testId="contact-delivery-open"
                    label={DELIVERY_COPY.title}
                    onClick={() => { setDeliveryError(null); setDeliveryOpen(true); closeMenu(); }}
                  />
                  <CardMenuItem
                    label={isContactBlocked(focused) ? 'Unblock' : 'Block'}
                    danger={!isContactBlocked(focused)}
                    onClick={() => {
                      setConfirmKind(isContactBlocked(focused) ? 'unblock' : 'block');
                      closeMenu();
                    }}
                  />
                  {/* A FROZEN contact's own entry to the notes kept from them: beside Unblock, carrying no count and no digit, shown whether or not anything is held. */}
                  {isContactBlocked(focused) && fp ? (
                    <CardMenuItem
                      testId="held-entry"
                      label={HOLD_VIEW_ENTRY}
                      onClick={() => { setHeldOpenFor(fp.toLowerCase()); closeMenu(); }}
                    />
                  ) : null}
                  <CardMenuItem
                    label="Remove"
                    danger
                    onClick={() => { setConfirmKind('remove'); closeMenu(); }}
                  />
                </>
              )}
              more={(
                <>
                  {contactHasDistress(focused) ? <VivreCaution /> : null}
                  {focused.email ? (
                    <p style={{ margin: '8px 0 0', fontSize: 12 }}>
                      <ContactMethodLink safe={safeEmailLink(focused.email)} style={{ color: E.muted }} />
                    </p>
                  ) : null}
                  {focused.contact_info?.phones?.[0] ? (
                    <p style={{ margin: '4px 0 0', fontSize: 12 }}>
                      <ContactMethodLink
                        safe={safePhoneLink(focused.contact_info.phones[0])}
                        style={{ color: E.muted }}
                      />
                    </p>
                  ) : null}
                  <div style={{ marginTop: 10 }}>
                    {svrn && currentFingerprintOf(focused) ? (
                      <p
                        data-testid="living-fingerprint"
                        style={{
                          margin: 0,
                          fontFamily: E.fontMono,
                          fontSize: 11,
                          color: E.dim,
                          wordBreak: 'break-all',
                        }}
                      >
                        {currentFingerprintOf(focused).match(/.{1,4}/g)?.join(' ')}
                      </p>
                    ) : (
                      <p
                        data-testid="classical-no-fingerprint"
                        style={{ margin: 0, fontSize: 12, color: E.muted, lineHeight: 1.45 }}
                      >
                        Classical book — no fingerprint. A fingerprint exists only with a living key
                        (invite or link this person to SVRNTY).
                      </p>
                    )}
                  </div>
                  {groupChoices.length > 0 ? (
                    <div style={{ display: 'flex', flexWrap: 'wrap', gap: 6, marginTop: 10 }}>
                      {groupChoices.map((tag) => {
                        const on = tags.includes(tag);
                        return (
                          <button
                            key={tag}
                            type="button"
                            onClick={() => { void handleToggleGroup(tag); }}
                            style={{
                              fontSize: 11,
                              color: on ? E.accent : E.muted,
                              border: `1px solid ${on ? E.borderLit : E.border}`,
                              borderRadius: 6,
                              padding: '2px 8px',
                              background: on
                                ? 'color-mix(in srgb, var(--se-accent) 12%, transparent)'
                                : 'transparent',
                              cursor: 'pointer',
                              fontFamily: E.fontSans,
                            }}
                          >
                            {tag}
                          </button>
                        );
                      })}
                    </div>
                  ) : null}
                  {svrn && fingerprint ? (
                    <div data-testid="contact-visibility-block" style={{ marginTop: 10 }}>
                      <ContactVisibilityControl ownerFp={fingerprint} contactFp={focused.fingerprint} name={focused.name} />
                    </div>
                  ) : null}
                  {svrn ? (
                    <div data-testid="contact-share-settings" style={{ marginTop: 10 }}>
                      {([
                        ['share_card', 'Show them my card'],
                        ['open_visibility', 'Open visibility for trusted contacts'],
                      ] as const).map(([key, label]) => (
                        <label
                          key={key}
                          style={{
                            display: 'flex',
                            alignItems: 'center',
                            gap: 8,
                            fontSize: 12,
                            color: E.muted,
                            cursor: 'pointer',
                            marginTop: 6,
                          }}
                        >
                          <input
                            type="checkbox"
                            checked={!!share[key]}
                            disabled={key === 'open_visibility' && (!edgeTrusted(focused) || !!share.per_contact_private)}
                            onChange={(e) => {
                              void handleShareSettingsChange({ ...defaultShareSettings(), ...share, [key]: e.target.checked });
                            }}
                          />
                          {label}
                        </label>
                      ))}
                    </div>
                  ) : null}
                </>
              )}
            />
            {heldOpenFor && fp && heldOpenFor === fp.toLowerCase() ? (
              <HeldMessagesView key={heldOpenFor} fingerprint={heldOpenFor} name={focused.name || null} port={realHeldPort} />
            ) : null}
            </div>
          );
        })() : null}
        </div>

        {/* === DIALOGS === */}

        {/* Add Contact */}
        <Dialog open={showAddDialog} onOpenChange={setShowAddDialog}>
          <DialogContent className="sm:max-w-md">
            <DialogHeader>
              <DialogTitle>Add Contact</DialogTitle>
              <DialogDescription>Enter their details. New contacts start as Known.</DialogDescription>
            </DialogHeader>
            {error && <Alert variant="destructive"><AlertTitle>Error</AlertTitle><AlertDescription>{error}</AlertDescription></Alert>}
            <div className="space-y-4 py-4">
              <div className="space-y-1.5">
                <label htmlFor="name" className="text-sm font-medium">Name</label>
                <Input id="name" value={newContactForm.name} onChange={e => setNewContactForm(p => ({ ...p, name: e.target.value }))} placeholder="Contact name" />
              </div>
              <div className="space-y-1.5">
                <label htmlFor="email" className="text-sm font-medium">Email</label>
                <Input id="email" type="email" value={newContactForm.email} onChange={e => setNewContactForm(p => ({ ...p, email: e.target.value }))} placeholder="contact@example.com" />
              </div>
              <div className="space-y-1.5">
                <label htmlFor="fp" className="text-sm font-medium">Fingerprint</label>
                <Input id="fp" value={newContactForm.fingerprint} onChange={e => { setNewContactForm(p => ({ ...p, fingerprint: e.target.value })); setHandAddAlready(false); setBlockedAdd(null); }} placeholder="PGP fingerprint" />
              </div>
              <div className="space-y-1.5">
                <label htmlFor="pubkey" className="text-sm font-medium">Public Key</label>
                <Textarea id="pubkey" value={newContactForm.public_key} onChange={e => { setNewContactForm(p => ({ ...p, public_key: e.target.value })); setBlockedAdd(null); }} placeholder="Paste PGP public key" className="font-mono text-xs" rows={5} />
              </div>
              <div data-testid="hand-add-visibility">
                <p style={{ margin: 0, fontSize: 12, color: E.dim, lineHeight: 1.5 }}>{visibilitySwitchFill(VISIBILITY_SWITCH_COPY.HAND_ADD_STARTS_PRIVATE, newContactForm.name)}</p>
                {handAddAlready ? (
                  <p role="status" style={{ margin: '8px 0 0', fontSize: 12, color: E.muted, lineHeight: 1.5 }}>{handAddAlready}</p>
                ) : null}
                {blockedAdd ? <BlockedAddNotice blocked={blockedAdd} busy={loading} onUnblock={() => void handleUnblockBeforeAdding()} color={E.muted} accent={E.accent} /> : null}
              </div>
            </div>
            <DialogFooter>
              <Button variant="outline" onClick={() => setShowAddDialog(false)}>Cancel</Button>
              <Button onClick={handleAddContact} disabled={loading || !newContactForm.name || !newContactForm.fingerprint}>
                {loading ? <><RefreshCw className="h-4 w-4 mr-2 animate-spin" />Adding...</> : <><UserPlus className="h-4 w-4 mr-2" />Add as Known</>}
              </Button>
            </DialogFooter>
          </DialogContent>
        </Dialog>

        {/* Edit Contact */}
        <Dialog open={showEditDialog} onOpenChange={setShowEditDialog}>
          <DialogContent className="sm:max-w-md">
            <DialogHeader>
              <DialogTitle>Edit Contact</DialogTitle>
              <DialogDescription>Update contact details.</DialogDescription>
            </DialogHeader>
            {error && <Alert variant="destructive"><AlertTitle>Error</AlertTitle><AlertDescription>{error}</AlertDescription></Alert>}
            <div className="space-y-4 py-4">
              <div className="space-y-1.5">
                <label htmlFor="edit-name" className="text-sm font-medium">Name</label>
                <Input id="edit-name" value={editContactForm.name} onChange={e => setEditContactForm(p => ({ ...p, name: e.target.value }))} />
              </div>
              <div className="space-y-1.5">
                <label htmlFor="edit-email" className="text-sm font-medium">Email</label>
                <Input id="edit-email" type="email" value={editContactForm.email} onChange={e => setEditContactForm(p => ({ ...p, email: e.target.value }))} />
              </div>
              <div className="space-y-1.5">
                <label htmlFor="edit-notes" className="text-sm font-medium">Notes</label>
                <Textarea id="edit-notes" value={editContactForm.notes} onChange={e => setEditContactForm(p => ({ ...p, notes: e.target.value }))} placeholder="Private notes about this contact..." rows={3} />
              </div>
              <ClassicalFieldsEditor fields={bookFields} onChange={setBookFields} />
              <div className="space-y-1.5">
                <label className="text-sm font-medium">Fingerprint</label>
                <Input value={editContactForm.fingerprint} readOnly className="font-mono text-xs opacity-60" />
                <p className="text-xs text-muted-foreground">Fingerprint is immutable</p>
              </div>
            </div>
            <DialogFooter>
              <Button variant="outline" onClick={() => setShowEditDialog(false)}>Cancel</Button>
              <Button onClick={handleUpdateContact} disabled={loading || !editContactForm.name}>
                {loading ? <><RefreshCw className="h-4 w-4 mr-2 animate-spin" />Saving...</> : <><Check className="h-4 w-4 mr-2" />Save</>}
              </Button>
            </DialogFooter>
          </DialogContent>
        </Dialog>

        <VerifySheet
          open={!!(verifyOpen && latestContact)}
          onClose={() => {
            const continueTrust = trustAfterVerify && verifiedForTrust.current;
            setVerifyOpen(false);
            setTrustAfterVerify(false);
            verifiedForTrust.current = false;
            if (continueTrust) setConfirmKind('trust');
          }}
          displayName={latestContact?.name || ''}
          fingerprint={currentFingerprintOf(latestContact ?? {})}
          beforeTrust={trustAfterVerify}
          onConfirm={async (method, compared) => {
            if (!latestContact) return false;
            if (!isSvrnNetworkContact(latestContact)) {
              setError('Trust is SVRNTY-only — link this classical contact first.');
              return false;
            }
            if (await handleOwnerVerify(latestContact, method, compared) === false) return false;
            verifiedForTrust.current = true;
          }}
        />

        <TrustActionConfirmDialog
          open={!!confirmKind && !!confirmTarget}
          kind={confirmKind}
          target={confirmTarget}
          busy={confirmBusy || loading}
          onCancel={() => setConfirmKind(null)}
          onConfirm={(opts) => {
            if (!confirmKind) return;
            return runConfirmedAction(confirmKind, opts);
          }}
        />

        {/* Import */}
        <Dialog open={showImportDialog} onOpenChange={(open) => { if (open) setShowImportDialog(true); else closeImport(); }}>
          <DialogContent className="sm:max-w-md">
            <DialogHeader>
              <DialogTitle>Import Contacts</DialogTitle>
              <DialogDescription>Paste exported JSON to import.</DialogDescription>
            </DialogHeader>
            {importError && <Alert variant="destructive"><AlertTitle>Error</AlertTitle><AlertDescription>{importError}</AlertDescription></Alert>}
            {importNote && <Alert><AlertDescription>{importNote}</AlertDescription></Alert>}
            <div className="py-4">
              <Textarea value={importData} onChange={e => setImportData(e.target.value)} placeholder="Paste contacts JSON here..." className="font-mono text-xs" rows={8} />
            </div>
            {importSealed && (
              <div className="space-y-2 pb-2">
                <Label htmlFor="contacts-import-password">{SEALED_BOOK_MESSAGES.passwordLabel}</Label>
                <Input id="contacts-import-password" data-testid="contacts-import-password" type="password" autoComplete="off" value={importPassword} onChange={e => setImportPassword(e.target.value)} />
                <p className="text-xs text-muted-foreground">{SEALED_BOOK_MESSAGES.passwordHelper}</p>
                <p className="text-xs text-muted-foreground">{SEALED_BOOK_MESSAGES.alwaysUnverified}</p>
              </div>
            )}
            <DialogFooter>
              <Button variant="outline" onClick={closeImport} disabled={importWriting}>Cancel</Button>
              <Button onClick={handleImportContacts} disabled={loading || !importData || (importSealed && !importPassword)}>
                {loading ? <><RefreshCw className="h-4 w-4 mr-2 animate-spin" />Importing...</> : <><Upload className="h-4 w-4 mr-2" />Import</>}
              </Button>
            </DialogFooter>
          </DialogContent>
        </Dialog>

        
        <Dialog open={linkDialogOpen} onOpenChange={setLinkDialogOpen}>
          <DialogContent className="sm:max-w-md">
            <DialogHeader>
              <DialogTitle>Link to SVRNTY</DialogTitle>
              <DialogDescription>
                Paste their living fingerprint and public key once you have them (in person, from their
                card, or after they join). They leave Classical and appear under SVRNTY as pending until
                they add you back. Classical numbers stay on the card as additional information.
              </DialogDescription>
            </DialogHeader>
            {linkError && <Alert variant="destructive"><AlertTitle>Error</AlertTitle><AlertDescription>{linkError}</AlertDescription></Alert>}
            <div className="space-y-3 py-2">
              <div className="space-y-1.5">
                <label className="text-sm font-medium" htmlFor="link-fp">Fingerprint</label>
                <Input id="link-fp" value={linkFingerprint} onChange={e => setLinkFingerprint(e.target.value)} placeholder="40-hex fingerprint" className="font-mono text-xs" />
              </div>
              <div className="space-y-1.5">
                <label className="text-sm font-medium" htmlFor="link-pk">Public key</label>
                <Textarea id="link-pk" value={linkPublicKey} onChange={e => setLinkPublicKey(e.target.value)} placeholder="Armored or base64 public key" className="font-mono text-xs" rows={4} />
              </div>
            </div>
            <DialogFooter>
              <Button variant="outline" onClick={() => setLinkDialogOpen(false)}>Cancel</Button>
              <Button onClick={() => { void handleLinkToSvrnty(); }} disabled={loading || !linkFingerprint.trim() || !linkPublicKey.trim()}>
                {loading ? 'Linking…' : 'Link & move to SVRNTY'}
              </Button>
            </DialogFooter>
          </DialogContent>
        </Dialog>

        <ContactDeliveryDialog
          open={deliveryOpen && !!latestContact}
          contactName={latestContact?.name || 'contact'}
          stored={latestContact?.delivery_receipts}
          busy={deliveryBusy}
          error={deliveryError}
          onClose={() => setDeliveryOpen(false)}
          onChoose={(choice) => { void handleSetDelivery(choice); }}
        />

        <InviteToSvrntyDialog
          open={inviteOpen}
          contactName={selectedContact?.name || 'contact'}
          inviteUrl={inviteUrl}
          loading={inviteLoading}
          error={inviteError}
          onClose={() => setInviteOpen(false)}
          onPrepare={prepareInvite}
        />

        {/* Share Identity — QR, NFC, Short Code, Copy */}
        <ContactShareDialog
          open={showShareIdentityDialog}
          onClose={() => setShowShareIdentityDialog(false)}
          exchangePackage={exchangePackage}
          fingerprint={fingerprint || ''}
        />

        {/* Give a piece of your recovery — "the tear" */}
        <ShardGiveDialog
          open={canGive && showShardGiveDialog}
          onClose={() => setShowShardGiveDialog(false)}
          ownerFingerprint={fingerprint || ''}
          ownerName={identity?.identity?.name || identity?.identity?.display_name || 'a keeper'}
          contact={selectedContact}
          onGiven={() => { /* custody recorded in IndexedDB; lattice/custody badges are a follow-up */ }}
        />

        {/* Import Contact from Exchange Package */}
        <Dialog open={showImportExchangeDialog} onOpenChange={(open) => {
          setShowImportExchangeDialog(open);
          if (!open) { setExchangeImportData(''); setExchangeResult(null); }
        }}>
          <DialogContent className="sm:max-w-lg">
            <DialogHeader>
              <DialogTitle>Import Contact</DialogTitle>
              <DialogDescription>
                Paste a signed identity package from someone who wants to connect. Their signature will be verified automatically.
              </DialogDescription>
            </DialogHeader>
            <div className="py-4 space-y-3">
              <Textarea
                value={exchangeImportData}
                onChange={(e) => { setExchangeImportData(e.target.value); setBlockedAdd(null); }}
                placeholder="Paste the signed identity package here..."
                className="font-mono text-xs h-48"
              />
              {blockedAdd ? <BlockedAddNotice blocked={blockedAdd} busy={loading} onUnblock={() => void handleUnblockBeforeAdding()} color={E.muted} accent={E.accent} /> : null}
              {exchangeResult && (
                <Alert variant={exchangeResult.success ? 'default' : 'destructive'}>
                  <AlertDescription className={exchangeResult.success ? 'text-emerald-400' : ''}>
                    {exchangeResult.message}
                  </AlertDescription>
                </Alert>
              )}
            </div>
            <DialogFooter>
              <Button variant="outline" onClick={() => { setShowImportExchangeDialog(false); setExchangeImportData(''); setExchangeResult(null); }}>
                Cancel
              </Button>
              <Button
                onClick={handleImportExchange}
                disabled={loading || !exchangeImportData.trim()}
              >
                {loading ? <><RefreshCw className="h-4 w-4 mr-2 animate-spin" />Verifying...</> : <><ShieldCheck className="h-4 w-4 mr-2" />Verify & Import</>}
              </Button>
            </DialogFooter>
          </DialogContent>
        </Dialog>

        {fingerprint && (
          <ImportContactsDialog
            ownerFingerprint={fingerprint}
            open={showVcardImport}
            onOpenChange={setShowVcardImport}
            onImported={loadContacts}
          />
        )}

        {fingerprint && (
          <>
            <VaultExportDialog
              open={showVaultExportDialog}
              onClose={() => setShowVaultExportDialog(false)}
              fingerprint={fingerprint}
              onSessionLocked={() => {
                window.location.reload();
              }}
            />
            <ExportAuthGate
              open={pendingBookExport !== null}
              fingerprint={fingerprint}
              exportLabel={
                pendingBookExport === 'vcard'
                  ? 'all contacts as a phone-book vCard'
                  : 'contacts as JSON'
              }
              onClose={() => setPendingBookExport(null)}
              onAuthenticated={() => {
                const kind = pendingBookExport;
                setPendingBookExport(null);
                if (kind) void runBookExport(kind);
              }}
              onSessionLocked={() => {
                window.location.reload();
              }}
            />
          </>
        )}

      </div>
    </div>
  );
}

const emberPrimaryBtn: React.CSSProperties = {
  background: 'color-mix(in srgb, var(--se-accent) 14%, transparent)',
  border: `1px solid ${E.borderLit}`,
  color: E.accent,
  fontFamily: E.fontSans,
  letterSpacing: '0.04em',
};

const emberGhostBtn: React.CSSProperties = {
  background: 'transparent',
  border: `1px solid ${E.border}`,
  color: E.muted,
  fontFamily: E.fontSans,
};
