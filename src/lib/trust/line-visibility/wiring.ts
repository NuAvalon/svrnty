// Wiring: plugs the line-visibility library into the frozen interfaces on dev. Trust lines stay DARK until the bond
// store lands — createDarkBondsStub() lists nothing, so no halves are ever published; this module never invents one.
import { isLinked as defaultIsLinked } from '../../identity/client-store';
import { readKnowOrigin } from '../../contacts/contact-visibility';
import type { UpdateCarrier } from '../../carrier/update-carrier';
import { createLinePublisher } from './publisher';
import { createLineViewer } from './viewer';
import { createVisibilitySettings, type OwnerVisibilitySettings } from './settings';
import type {
  Bonds,
  ContactRelation,
  IsLinked,
  KnowEngine,
  KnowInputProvider,
  LitStampVerifier,
  PublisherStateStore,
} from './types';

export interface BookContactInput {
  fingerprint: string;
  metadata?: unknown;
  blocked?: boolean;
  removed?: boolean;
  mutualTrust?: boolean;
}

/** W1: a contact counts as known ONLY while the sealed pass store says the two-way link is live. Blocked, removed, or
 *  latched contacts are never known and never linked, so they cannot enter Know input or any publisher audience. */
export async function buildContactRelations(args: {
  myFp: string;
  bookContacts: BookContactInput[];
  isLinked: IsLinked;
  isLatched?: (owner: string, peer: string) => Promise<boolean>;
}): Promise<ContactRelation[]> {
  return Promise.all(args.bookContacts.map(async (contact) => {
    const fp = contact.fingerprint;
    let linked = false;
    if (!contact.blocked && !contact.removed) {
      try {
        linked = (await args.isLinked(args.myFp, fp)) === true && (await args.isLatched?.(args.myFp, fp)) !== true;
      } catch {
        linked = false; // a locked or unreadable store fails closed
      }
    }
    return {
      fp,
      knows: linked,
      linked,
      mutualTrust: linked && contact.mutualTrust === true,
      handAdded: readKnowOrigin(contact.metadata) === 'hand',
    };
  }));
}

/** Dark stub: no bond store exists yet, so no bond is ever lit and Trust lines stay dark. bumpE is tracked in memory
 *  only; never invent a real bond store here. */
export function createDarkBondsStub(): Bonds {
  const epochs = new Map<string, number>();
  return {
    async listLit() { return []; },
    async bumpE(peer: string) {
      const next = (epochs.get(peer) ?? 0) + 1;
      epochs.set(peer, next);
      return next;
    },
    onChange() { /* dark: no store, no changes */ },
  };
}

/** Dark stub: every stamp is invalid, so nothing passes the release gate until the real verifier lands. */
export function createDarkLitStampVerifier(): LitStampVerifier {
  return () => ({ valid: false });
}

/** Dark stub: Know comparisons never start while the engine is unwired; overlaps are simply never emitted. */
export function createDarkKnowEngineStub(deps?: {
  knowInputFor?: KnowInputProvider['knowInputFor'];
  isLinked?: (peer: string) => Promise<boolean>;
}): KnowEngine {
  void deps;
  return {
    async rerun() { return 'not-mutual'; },
    onOverlap() { /* dark: no engine, no overlaps */ },
    async nudge() { return 'not-eligible'; },
    async runState(_peer: string, _queued: boolean) { void _peer; void _queued; return 'none' as const; },
  };
}

/** Wires publisher + viewer over the real UpdateCarrier shape. getContacts is re-evaluated on every publish/viewer
 *  call straight from the book, so there is no stale cached snapshot: a fresh Block bites on the very next call. */
export function wireLineVisibility(args: {
  myFp: string;
  carrier: UpdateCarrier;
  getBookContacts: () => BookContactInput[] | Promise<BookContactInput[]>;
  isLinked?: IsLinked;
  isLatched?: (owner: string, peer: string) => Promise<boolean>;
  stateStore: PublisherStateStore;
  settings?: OwnerVisibilitySettings;
  knowEngine?: KnowEngine;
  bonds?: Bonds;
  verifyLitStamp?: LitStampVerifier;
  nowMs?: () => number;
  consentRecordedFor?: (peer: string) => boolean;
}) {
  const isLinked: IsLinked = args.isLinked ?? ((owner, peer) => defaultIsLinked(owner, peer));
  const settings = args.settings ?? createVisibilitySettings();
  const nowMs = args.nowMs ?? (() => Date.now());
  const getContacts = async (): Promise<ContactRelation[]> => buildContactRelations({
    myFp: args.myFp,
    bookContacts: await args.getBookContacts(),
    isLinked,
    ...(args.isLatched ? { isLatched: args.isLatched } : {}),
  });
  const publisher = createLinePublisher({
    myFp: args.myFp,
    carrier: args.carrier,
    bonds: args.bonds ?? createDarkBondsStub(),
    getContacts,
    settings,
    verifyLitStamp: args.verifyLitStamp ?? createDarkLitStampVerifier(),
    nowMs,
    isLinked,
    stateStore: args.stateStore,
    ...(args.consentRecordedFor ? { consentRecordedFor: args.consentRecordedFor } : {}),
  });
  const viewer = createLineViewer({
    myFp: args.myFp,
    carrier: args.carrier,
    getContacts,
    settings,
    knowEngine: args.knowEngine ?? createDarkKnowEngineStub(),
    verifyLitStamp: args.verifyLitStamp ?? createDarkLitStampVerifier(),
    nowMs,
    isLinked,
  });
  return { publisher, viewer, settings, refreshContacts: getContacts };
}
