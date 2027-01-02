// src/lib/identity/sealed-stores.ts
// ONE table of everything this app stores for an owner in its databases: every object store, every family of settings rows, every database of its own.
// Data only. It reads and writes nothing, and imports nothing from client-store.ts.
//
// WHY. Which rows exist, which hang on the unlock password, and what a row means when it can't be opened were answered in several lists, each
// right for its own question. Here they stand in one place, and sealed-stores.test.ts holds the table against the code in both directions:
// a store that isn't here turns it red, and so does an entry that nothing in the code makes.
//
// EVERY ENTRY HAS EXACTLY ONE ANSWER to "what if it can't be opened":
//   lost: 'remade'  keys that can come back, but only by the way that `back` names. Without that way they are gone for good
//   lost: 'strict'  a decision of the owner that only tightens. Never read as absent: its readers take the state named in `strict`
//   lost: 'empty'   may start empty. `say` is there when the person has to be told
//   lost: 'held'    kept for somebody else; stays as it is
//   plain           not sealed: nothing to open
//   special         neither of these; `special` says what a new seal does with it
//
// No answer here is a reason to delete a row that can't be opened.
// The answers are for a row that nothing opens any more. What a change of the password does when it meets one is a question of its own: it may have to refuse, also where
// the answer here is a strict state. 'strict' never means: go on without the row.
//
// LIMIT. The table says what a store is. Whether its readers keep to it is tested where they are read. What the app keeps in localStorage isn't here:
// settings of the device, nothing sealed and nothing made from the password; test T8 names every file that writes there.

/** Where the rows are. `setting` = one row per owner, its key is the prefix + owner. `family` = many rows, prefix + owner + ':' + more. */
export type StorePlace =
  | { in: 'store'; store: string }
  | { in: 'setting'; prefix: string }
  | { in: 'family'; prefix: string }
  /** Several rows per owner: prefix + the name of a row + ':' + the owner. */
  | { in: 'named'; prefix: string }
  /** One row with a fixed name for the whole device. */
  | { in: 'device'; key: string }
  /** A database of its own. `perOwner`: its name ends in '-' + owner. */
  | { in: 'database'; name: string; perOwner: boolean };

/** What the authenticated data of a sealed row names. 'none': the row opens wherever it lies. 'owner-kit': the store and the owner in the newer form, none in the older one. */
export type Bound = 'none' | 'owner-kit' | 'id+owner' | 'row-key+owner';

/**
 * How a lost key comes back.
 *   'envelope'         the recovery words together with the recovery envelope, here or in a backup file
 *   'words-identity'   the recovery words, only if the identity was made from its words. An older one drew it at random: then only a backup file that carries it
 *   'no-second-secret' the recovery words, only if the identity has no second secret. With one, that secret stands nowhere else: then only a backup file
 *   'file'             only a backup file that carries it
 */
export type WayBack = 'envelope' | 'words-identity' | 'no-second-secret' | 'file';

interface Named {
  readonly name: string;
  readonly at: StorePlace;
  readonly why: string;
  /** Counted when a restore or an unlock asks what this device holds for the owner (readHeldSet). 'row-local': counted, but a damaged one never refuses. */
  readonly held?: 'member' | 'row-local';
  /** In the picture that is taken before and after a restore (snapshotOwnerRows). */
  readonly snapshot?: true;
}
interface Sealed extends Named {
  readonly bound: Bound;
  /** The row's own NAME is made with a key that comes from the unlock password. */
  readonly renamed?: true;
  /** What else in the row is made with such a key: fields outside the seal, and contents inside it. */
  readonly remake?: { readonly outer?: readonly string[]; readonly inner?: string };
}
export type SealedStore =
  | (Sealed & { readonly lost: 'remade'; readonly back: WayBack; readonly strict?: never; readonly say?: never; readonly plain?: never; readonly special?: never })
  | (Sealed & { readonly lost: 'held'; readonly back?: never; readonly strict?: never; readonly say?: never; readonly plain?: never; readonly special?: never })
  | (Sealed & { readonly lost: 'strict'; readonly strict: string; readonly back?: never; readonly say?: string; readonly plain?: never; readonly special?: never })
  | (Sealed & { readonly lost: 'empty'; readonly say?: string; readonly back?: never; readonly strict?: never; readonly plain?: never; readonly special?: never });
export type PlainStore = Named & { readonly plain: true; readonly back?: never; readonly lost?: never; readonly special?: never };
export type SpecialStore = Named & { readonly special: 'made-again' | 'removed' | 'carried' | 'own-key'; readonly renamed?: true; readonly back?: never; readonly lost?: never; readonly plain?: never };
export type StoredThing = SealedStore | PlainStore | SpecialStore;

const store = (s: string): StorePlace => ({ in: 'store', store: s });
const setting = (prefix: string): StorePlace => ({ in: 'setting', prefix });
const family = (prefix: string): StorePlace => ({ in: 'family', prefix });
const device = (key: string): StorePlace => ({ in: 'device', key });

const TABLE = [
  // ── the identity's keys ──
  { name: 'keys', at: store('keys'), bound: 'none', lost: 'remade', back: 'envelope', held: 'member', snapshot: true, why: 'the identity\'s private key' },
  { name: 'pq_keys', at: store('pq_keys'), bound: 'none', lost: 'remade', back: 'envelope', held: 'member', snapshot: true, why: 'its post-quantum keys' },
  { name: 'vaults', at: store('vaults'), bound: 'owner-kit', lost: 'remade', back: 'no-second-secret', held: 'member', snapshot: true, why: 'the recovery envelope; the second secret stands only in it' },
  { name: 'device_mailbox', at: store('device_mailbox'), bound: 'none', lost: 'remade', back: 'words-identity', held: 'member', snapshot: true, why: 'the device\'s own mailbox keys' },
  { name: 'mailbox_auth', at: store('mailbox_auth'), bound: 'none', lost: 'remade', back: 'words-identity', held: 'member', snapshot: true, why: 'the mailbox root, with its generation and counter; the words don\'t know those two, the envelope and the backup file do' },
  { name: 'beacon-key', at: setting('beacon_key:'), bound: 'id+owner', lost: 'remade', back: 'file', held: 'member', snapshot: true, why: 'the beacon\'s key record, drawn at random' },
  { name: 'file-key', at: setting('file_key:'), bound: 'id+owner', lost: 'remade', back: 'envelope', held: 'member', snapshot: true, why: 'the key that locks this identity\'s backup files' },
  { name: 'shards', at: store('shards'), bound: 'owner-kit', lost: 'empty', say: 'New recovery pieces have to be made and given out again.', held: 'member', snapshot: true, why: 'the owner\'s own recovery pieces' },
  { name: 'held_shards', at: store('held_shards'), bound: 'row-key+owner', lost: 'held', why: 'pieces kept for other people' },

  // ── the owner's decisions: they only tighten, so they are never read as absent ──
  { name: 'suppression', at: setting('suppression:'), bound: 'id+owner', lost: 'strict', strict: 'can\'t tell', held: 'member', snapshot: true, why: 'who may see nothing' },
  { name: 'suppression-pending', at: setting('suppression_pending:'), bound: 'id+owner', lost: 'strict', strict: 'the question is asked again', held: 'member', snapshot: true, why: 'a restore\'s open question' },
  { name: 'removed-contacts', at: setting('removed_contacts:'), bound: 'id+owner', lost: 'strict', strict: 'can\'t tell', held: 'member', snapshot: true, why: 'who was removed' },
  { name: 'beacon-latch-rows', at: family('beacon_latch:'), bound: 'id+owner', renamed: true, lost: 'strict', strict: 'frozen', held: 'member', snapshot: true, why: 'the stops, one row per pair' },
  { name: 'beacon-pair-rows', at: family('beacon_pair:'), bound: 'id+owner', renamed: true, remake: { inner: 'the record names its own pair id' }, lost: 'strict', strict: 'can\'t tell', held: 'member', snapshot: true, why: 'what was deposited for a pair and what is still owed' },
  { name: 'beacon-seeds', at: setting('beacon_seeds:'), bound: 'id+owner', lost: 'strict', strict: 'none possible', say: 'These people need a new link.', held: 'member', snapshot: true, why: 'a pair\'s seeds; without them it deposits nothing' },
  { name: 'pair-keys', at: setting('pair_keys:'), bound: 'id+owner', lost: 'strict', strict: 'needs a new link', held: 'member', snapshot: true, why: 'the keys of each pair' },
  { name: 'trust-grants', at: setting('trust_grants:'), bound: 'id+owner', lost: 'strict', strict: 'nobody', held: 'member', snapshot: true, why: 'whom the owner trusts' },
  { name: 'restore-mark', at: setting('restore_mark:'), bound: 'id+owner', lost: 'strict', strict: 'not proved', held: 'member', snapshot: true, why: 'that a restore has not been proved yet' },
  { name: 'gate-passes', at: setting('gate_passes:'), bound: 'id+owner', lost: 'strict', strict: 'nobody gets in', held: 'member', snapshot: true, why: 'the passes the owner gave out' },
  { name: 'pending-visibility', at: setting('pending_visibility:'), bound: 'id+owner', lost: 'strict', strict: 'off', held: 'member', snapshot: true, why: 'on or off for people who are still to come' },
  { name: 'visibility-default', at: setting('visibility_default:'), bound: 'id+owner', lost: 'strict', strict: 'off', held: 'member', snapshot: true, why: 'on or off for new people' },
  { name: 'delivery-default', at: setting('delivery_receipts:'), bound: 'id+owner', lost: 'strict', strict: 'off', held: 'member', snapshot: true, why: 'delivery receipts' },
  { name: 'lens-book', at: setting('lens_book:'), bound: 'id+owner', lost: 'strict', strict: 'can\'t tell', held: 'member', snapshot: true, why: 'who sees which details' },
  { name: 'consumed-answers', at: setting('consumed_answers:'), bound: 'id+owner', lost: 'strict', strict: 'every open invite ends', held: 'member', snapshot: true, why: 'answers already used once' },
  { name: 'atrest-codes', at: setting('atrest:codes:'), bound: 'id+owner', lost: 'strict', strict: 'every open invite ends', held: 'row-local', snapshot: true, why: 'the codes the owner gave out' },
  { name: 'proven-identities', at: setting('proven_identities:'), bound: 'id+owner', lost: 'strict', strict: 'can\'t tell', held: 'member', snapshot: true, why: 'whose identity document was proven' },
  { name: 'identity-hold-index', at: setting('identity_hold_index:'), bound: 'id+owner', remake: { inner: 'the row ids it lists, and the check value of the key they are made with' }, lost: 'strict', strict: 'can\'t tell', held: 'member', snapshot: true, why: 'which key changes are held' },
  { name: 'identity-hold-rows', at: family('identity_hold:'), bound: 'row-key+owner', renamed: true, lost: 'strict', strict: 'can\'t tell', held: 'member', snapshot: true, why: 'what is known of one person\'s key changes' },

  { name: 'own-document', at: setting('own_document:'), bound: 'row-key+owner', lost: 'strict', strict: 'can\'t tell', why: 'the identity\'s own first document; its reader says "unreadable", never "none"' },

  // ── the owner's data ──
  { name: 'contacts', at: store('contacts'), bound: 'id+owner', remake: { outer: ['fingerprint'] }, lost: 'empty', say: 'These people can no longer be read on this device.', held: 'member', snapshot: true, why: 'the contact book' },
  { name: 'install', at: setting('install:'), bound: 'id+owner', lost: 'empty', held: 'member', snapshot: true, why: 'this installation\'s own id' },
  { name: 'held-affirms', at: setting('held_affirms:'), bound: 'id+owner', lost: 'empty', held: 'member', snapshot: true, why: 'what others confirmed; without it fewer lines show' },
  { name: 'beacon-confirmed', at: setting('beacon_confirmed:'), bound: 'id+owner', remake: { inner: 'the map\'s keys are pair ids' }, lost: 'empty', held: 'member', snapshot: true, why: 'which requests were confirmed; absent = none' },
  { name: 'restored-from-old-backup', at: setting('restored_from_old_backup:'), bound: 'id+owner', lost: 'empty', held: 'member', snapshot: true, why: 'a reminder after a restore' },
  { name: 'gate-outbound-passes', at: setting('gate_outbound:'), bound: 'id+owner', lost: 'empty', held: 'member', snapshot: true, why: 'the passes others gave the owner' },
  { name: 'second-sets', at: setting('second_sets:'), bound: 'id+owner', lost: 'empty', held: 'member', snapshot: true, why: 'key sets that are not proved yet' },
  { name: 'unanswered-sets', at: setting('unanswered_sets:'), bound: 'id+owner', lost: 'empty', say: 'Somebody you have just let in may need a new link.', held: 'member', snapshot: true, why: 'key sets sent and not answered; they are not sent again' },
  { name: 'ended-invites', at: setting('ended_invites:'), bound: 'id+owner', lost: 'empty', held: 'member', snapshot: true, why: 'notices about invites that ended; a mark alone claims nothing, without it one line is missing' },
  { name: 'held-answers', at: setting('held_answers:'), bound: 'id+owner', lost: 'empty', held: 'member', snapshot: true, why: 'answers waiting for a yes' },
  { name: 'open-invites', at: setting('open_invites:'), bound: 'id+owner', lost: 'empty', held: 'member', snapshot: true, why: 'invites still open; without their roots they can\'t be answered' },
  { name: 'meet-answer-rows', at: family('meet_answer:'), bound: 'id+owner', lost: 'empty', held: 'member', snapshot: true, why: 'answers of a meeting that wait here' },
  { name: 'method-history', at: setting('method_history:'), bound: 'id+owner', lost: 'empty', held: 'member', snapshot: true, why: 'the owner\'s earlier contact details' },
  { name: 'owner-card', at: setting('owner_card:'), bound: 'id+owner', lost: 'empty', held: 'member', snapshot: true, why: 'the owner\'s own card' },
  { name: 'local-methods', at: setting('local_methods:'), bound: 'id+owner', lost: 'empty', held: 'member', snapshot: true, why: 'the owner\'s contact details' },
  { name: 'atrest-gate', at: setting('atrest:gate:'), bound: 'id+owner', lost: 'empty', held: 'row-local', snapshot: true, why: 'who is waiting at the gate' },
  { name: 'gate-document-rows', at: family('gate_document:'), bound: 'row-key+owner', renamed: true, lost: 'empty', held: 'row-local', snapshot: true, why: 'the documents of the people who wait' },
  { name: 'owed-updates', at: setting('owed_updates:'), bound: 'id+owner', lost: 'empty', say: 'What was still to be sent to these people will not be sent.', why: 'changes still to be sent' },

  // ── letters fetched and not yet taken in ──
  { name: 'inbox-queue-state', at: setting('inq_state:'), bound: 'row-key+owner', lost: 'strict', strict: 'a fault, never an empty queue', why: 'the queue\'s numbers' },
  { name: 'inbox-queue-pages', at: family('inq:'), bound: 'row-key+owner', lost: 'empty', say: 'Letters that had arrived here can\'t be opened any more.', why: 'the letters themselves; the mailbox may no longer have them' },

  // ── caches ──
  { name: 'trust-line-tables', at: setting('trust_line_tables:'), bound: 'id+owner', lost: 'empty', why: 'dark until each contact\'s next table' },
  { name: 'gate-claim-rows', at: family('gc:'), bound: 'row-key+owner', lost: 'empty', why: 'protection against letters that come twice' },
  { name: 'gate-claim-salt', at: setting('gc_salt:'), bound: 'id+owner', lost: 'empty', why: 'the salt of those marks' },
  { name: 'know-session', at: family('know_session:'), bound: 'row-key+owner', renamed: true, lost: 'empty', why: 'an exchange that is open' },
  { name: 'know-run', at: family('know_run:'), bound: 'row-key+owner', renamed: true, lost: 'empty', why: 'a run that is open' },
  { name: 'know-table', at: family('know_table:'), bound: 'row-key+owner', renamed: true, lost: 'empty', why: 'the newest table of a contact' },
  { name: 'know-held', at: family('know_held:'), bound: 'row-key+owner', renamed: true, lost: 'empty', why: 'what a contact sent last' },
  { name: 'know-viewer', at: family('know_viewer:'), bound: 'row-key+owner', renamed: true, lost: 'empty', why: 'what a contact was sent; the next one is a full one' },
  { name: 'know-viewer-count', at: setting('know_viewer_count:'), bound: 'row-key+owner', lost: 'empty', why: 'a number and the people removed since. Lost = LEFT ABSENT, never written new: absent beside a viewer row means a full one for everybody, a fresh 0 would forget who was removed' },
  { name: 'know-token', at: setting('know_token:'), bound: 'row-key+owner', lost: 'empty', why: 'how much may still be sent' },
  { name: 'know-clock', at: setting('know_clock:'), bound: 'row-key+owner', lost: 'empty', why: 'when the last round began' },
  { name: 'know-owed', at: setting('know_owed:'), bound: 'row-key+owner', lost: 'strict', strict: 'owed', why: 'whether everybody is owed a run' },
  { name: 'know-lap', at: setting('know_lap:'), bound: 'row-key+owner', lost: 'empty', why: 'how far the walk has come' },

  // ── the update carrier: every name holds a generation made from the password ──
  { name: 'carrier-row', at: family('carrier_row:'), bound: 'row-key+owner', renamed: true, lost: 'strict', strict: 'its own guarded reset decides', why: 'what is on its way to one contact' },
  { name: 'carrier-relink', at: family('carrier_relink:'), bound: 'row-key+owner', renamed: true, lost: 'strict', strict: 'needs a new link', why: 'that a pair can\'t reach each other' },
  { name: 'carrier-count', at: family('carrier_count:'), bound: 'row-key+owner', renamed: true, lost: 'strict', strict: 'used up', why: 'how many numbers were used' },
  { name: 'carrier-resets', at: family('carrier_resets:'), bound: 'row-key+owner', renamed: true, lost: 'strict', strict: 'full', why: 'how often a row was reset' },
  { name: 'carrier-restored', at: family('carrier_restored:'), bound: 'row-key+owner', renamed: true, lost: 'strict', strict: 'not proved', why: 'that a restore is still to be told' },
  { name: 'carrier-era', at: family('carrier_era:'), bound: 'row-key+owner', renamed: true, lost: 'strict', strict: 'starts over, and the features are told', why: 'the order of a contact\'s updates' },
  { name: 'carrier-parting', at: family('carrier_parting:'), bound: 'row-key+owner', renamed: true, lost: 'strict', strict: 'none possible', say: 'Some people may not have been told that you ended it.', why: 'last letters still to be sent' },
  { name: 'carrier-owner', at: family('carrier_owner:'), bound: 'row-key+owner', renamed: true, lost: 'empty', why: 'the carrier\'s own numbers' },
  { name: 'carrier-sent', at: family('carrier_sent:'), bound: 'row-key+owner', renamed: true, lost: 'empty', why: 'when something was sent' },
  { name: 'carrier-canary', at: family('carrier_canary:'), special: 'made-again', renamed: true, why: 'shows that the key is the right one' },
  { name: 'carrier-due', at: family('carrier_due:'), special: 'made-again', renamed: true, why: 'an index of the carrier\'s rows' },

  // ── neither sealed in the normal way nor plain ──
  { name: 'index-marker', at: setting('index_v2:'), special: 'carried', why: 'says which index key an owner\'s rows are under' },
  { name: 'contact-manifest', at: setting('contact_manifest:'), special: 'made-again', snapshot: true, why: 'a checksum over the contact book, with a key of the session' },
  { name: 'set-aside', at: { in: 'named', prefix: 'set_aside:' }, special: 'carried', why: 'old bytes that could not be opened, kept as they were' },
  { name: 'pending-visibility-damaged', at: setting('pending_visibility_damaged:'), special: 'carried', why: 'the same for the on or off of people who are still to come' },
  { name: 'owed-updates-aside', at: family('owed_updates_aside:'), special: 'carried', why: 'the same for the list of changes still to be sent' },
  { name: 'biometric', at: { in: 'database', name: 'svrnty-biometric', perOwner: false }, special: 'removed', why: 'wraps the password itself' },
  { name: 'notes-db', at: { in: 'database', name: 'svrnty-notes', perOwner: true }, special: 'own-key', why: 'the chats; their key comes from the identity\'s key record, not from the unlock password' },

  // ── not sealed ──
  { name: 'identities', at: store('identities'), plain: true, snapshot: true, why: 'the public half of each identity' },
  { name: 'key-integrity', at: setting('key_integrity:'), plain: true, why: 'what the last check of the keys said' },
  { name: 'contact-integrity', at: setting('contact_integrity:'), plain: true, why: 'what the last check of the book said' },
  { name: 'delivery-receipts-restored', at: setting('delivery_receipts_restored:'), plain: true, why: 'that a restore set the default' },
  { name: 'trust-line-resets', at: setting('trust_line_resets:'), plain: true, why: 'the last two resets; readable when the tables are not' },
  { name: 'ask-once-not-now', at: setting('ask_once_not_now:'), plain: true, why: 'that a question was put off' },
  { name: 'index-stall', at: setting('index_v2_stall:'), plain: true, why: 'how often the move to the owner\'s index key had to wait' },
  { name: 'active-fingerprint', at: device('active_fingerprint'), plain: true, why: 'which identity is open' },
  { name: 'key-salt', at: device('key_encryption_salt'), plain: true, why: 'the salt of the unlock password' },
  { name: 'key-epoch', at: device('key_epoch'), plain: true, why: 'the number of the current key' },
  { name: 'issued-grow-codes', at: device('issued_grow_codes'), plain: true, why: 'the old form of the codes given out: read, moved and cleared' },
  { name: 'issued-grow-notices-expired', at: device('issued_grow_notices_expired'), plain: true, why: 'one number for each owner' },
  { name: 'grow-gate-arrivals', at: device('grow_gate_arrivals'), plain: true, why: 'the old form of who waits: read, moved and cleared' },
] as const satisfies readonly StoredThing[];

export const STORED_THINGS: readonly StoredThing[] = TABLE;

/** The names of the entries marked `held`, as a type: whoever walks them has to have a line for each, or the code doesn't compile. */
export type HeldName = Extract<(typeof TABLE)[number], { readonly held: string }>['name'];
export type HeldThing = StoredThing & { readonly held: 'member' | 'row-local' };
/** The names of the entries whose rows are sealed under the unlock password. */
export type SealedName = Extract<(typeof TABLE)[number], { readonly lost: string }>['name'];
/** The entries that are sealed too, and are written new from other rows. */
export type MadeAgainName = Extract<(typeof TABLE)[number], { readonly special: 'made-again' }>['name'];

/** The entries a stored row belongs to, by its object store and its key (a settings row) or its store alone. Exactly one, or something is missing in the table. */
export function entriesOfRow(store: string, key: string): StoredThing[] {
  return STORED_THINGS.filter((t) => {
    if (store !== 'settings') return t.at.in === 'store' && t.at.store === store;
    return 'prefix' in t.at ? key.startsWith(t.at.prefix) : t.at.in === 'device' && t.at.key === key;
  });
}
