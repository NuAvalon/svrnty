import { bytesToHex, randomBytes } from '@noble/hashes/utils.js';
import { sha256 } from '@noble/hashes/sha2.js';
import { bondRoles, classSlotFor, deriveBondLineKey, rolesForClass } from './slot-v2';
import { encodeFillerCell, encodeLineCells, decodeLineCell, type LineCellPayload } from './wire';
import type { OwnerVisibilitySettings } from './settings';
import type {
  Bonds,
  Carrier,
  CarrierIncoming,
  CarrierOutgoing,
  ContactRelation,
  IsLinked,
  LitBond,
  LitStampVerifier,
  LineSlotItem,
  PublisherStateStore,
} from './types';

const DAY_MS = 86_400_000;
const RELEASE_DELAY_MS = 14 * DAY_MS;

export type GetContacts = () => ContactRelation[] | Promise<ContactRelation[]>;

export interface LinePublisherArgs {
  myFp: string;
  carrier: Carrier;
  bonds: Bonds;
  getContacts: GetContacts;
  settings: OwnerVisibilitySettings;
  verifyLitStamp: LitStampVerifier;
  nowMs(): number;
  isLinked: IsLinked;
  trialInstantReleaseEnabled?: boolean;
  consentRecordedFor?: (peer: string) => boolean;
  stateStore?: PublisherStateStore;
}

export interface PublishOptions {
  breakKind?: boolean;
  forceFull?: boolean;
  eBumpsToPartners?: Map<string, number>;
  cutTarget?: string;
}

function sortedPair(fpA: string, fpB: string): [string, string] {
  return fpA < fpB ? [fpA, fpB] : [fpB, fpA];
}

/** Publishes class-wide line halves. Same-class viewers receive the same item set for every bond whose ends they
 *  are not; distinct hide rules make distinct sub-classes. Accepted limits: colluding viewers in one class can join
 *  their copies of that class key; a modified app can retain halves it already received; offline cuts are visible only
 *  after the partner next bumps e; e-bump timing says when a change happened, not who caused it; full sets go as one
 *  or more 'update' cells, every cell the identical LINE_CELL_BYTES length. Halves are authenticated only by the pair
 *  channel and are never signed. */
export function createLinePublisher(args: LinePublisherArgs) {
  const peerConfirmedTrustTrust = new Set<string>();
  const adoptedE = new Map<string, number>();
  const previousSlots = new Map<string, Map<string, LineSlotItem>>();
  const firstContactDone = new Set<string>();
  const cutPeers = new Set<string>();
  const pendingResync = new Set<string>();
  const fullEpochs = new Map<string, number>();
  // Opaque random per audience+epoch, never derived from the hide set: the wire must not leak who is hidden.
  const wireClassIds = new Map<string, string>();

  // One-time lazy hydration of the sealed control facts. previousSlots, firstContactDone, and wireClassIds are
  // deliberately NOT persisted: after a restart the next publish sends a fresh full set under a fresh random classId,
  // while cut peers stay cut, trust-trust confirmations survive, and adopted e values stay monotonic.
  let hydrated = false;
  let hydration: Promise<void> | null = null;
  function ensureHydrated(): Promise<void> {
    if (hydrated) return Promise.resolve();
    if (!hydration) {
      hydration = (async () => {
        if (!args.stateStore) {
          hydrated = true;
          return;
        }
        // Fail closed: an unreadable store rejects the whole operation rather than re-admitting a cut peer.
        const state = await args.stateStore.load();
        if (state) {
          for (const fp of state.cutPeers ?? []) cutPeers.add(fp);
          for (const fp of state.peerConfirmedTrustTrust ?? []) peerConfirmedTrustTrust.add(fp);
          for (const [peer, e] of Object.entries(state.adoptedE ?? {})) {
            adoptedE.set(peer, Math.max(adoptedE.get(peer) ?? 0, e));
          }
        }
        hydrated = true; // only after load() resolves cleanly; a failed load is never memoized
      })().finally(() => {
        hydration = null; // success is memoized via `hydrated`; failure means the next call retries load()
      });
    }
    return hydration;
  }

  async function persistState(): Promise<void> {
    if (!args.stateStore) return;
    if (!hydrated) throw new Error('Cannot persist publisher state before initial load succeeds');
    await args.stateStore.save({
      cutPeers: [...cutPeers].sort(),
      peerConfirmedTrustTrust: [...peerConfirmedTrustTrust].sort(),
      adoptedE: Object.fromEntries([...adoptedE.entries()].sort()),
    });
  }

  const eFor = (bond: LitBond) => Math.max(bond.e, adoptedE.get(bond.peer) ?? 0);

  async function isContactLinked(peer: string): Promise<boolean> {
    try {
      return (await args.isLinked(args.myFp, peer)) === true;
    } catch {
      return false; // a locked or unreadable pass store fails closed
    }
  }

  async function resolveLinked(fps: Iterable<string>): Promise<Map<string, boolean>> {
    const unique = [...new Set(fps)];
    const out = new Map<string, boolean>();
    await Promise.all(unique.map(async (fp) => out.set(fp, await isContactLinked(fp))));
    return out;
  }

  async function bumpLitBonds(except?: string): Promise<Map<string, number>> {
    const out = new Map<string, number>();
    for (const bond of await args.bonds.listLit()) {
      if (bond.peer === except) continue;
      const e = await args.bonds.bumpE(bond.peer);
      adoptedE.set(bond.peer, e);
      out.set(bond.peer, e);
    }
    return out;
  }

  function baseClass(contact: ContactRelation, trustedPeers: ReadonlySet<string>): 'T' | 'K' {
    return trustedPeers.has(contact.fp) ? 'T' : 'K';
  }

  function hiddenByViewer(lit: LitBond[]): Map<string, string[]> {
    const hidden = new Map<string, Set<string>>();
    for (const bond of lit) {
      for (const viewer of args.settings.hiddenFrom(bond.peer)) {
        const cur = hidden.get(viewer) ?? new Set<string>();
        cur.add(bond.peer);
        hidden.set(viewer, cur);
      }
    }
    return new Map([...hidden.entries()].map(([viewer, peers]) => [viewer, [...peers].sort()]));
  }

  function audienceKey(contact: ContactRelation, hidden: Map<string, string[]>, trustedPeers: ReadonlySet<string>): { key: string; targetClass: 'T' | 'K' } {
    const targetClass = baseClass(contact, trustedPeers);
    const sig = bytesToHex(sha256(new TextEncoder().encode(`${targetClass}|${(hidden.get(contact.fp) ?? []).join(',')}`)));
    return { key: `${targetClass}:${sig}`, targetClass };
  }

  function releaseAllows(bond: LitBond): boolean {
    const stamp = args.verifyLitStamp(bond.litStamp, args.myFp);
    if (!stamp.valid) return false;
    if (args.trialInstantReleaseEnabled && bond.trialOptIn) return true;
    return args.nowMs() >= stamp.litAtMs + RELEASE_DELAY_MS;
  }

  type TaggedItem = LineSlotItem & { bondPeer: string };

  function itemsForClass(
    targetClass: 'T' | 'K',
    lit: LitBond[],
    contactByFp: Map<string, ContactRelation>,
    linkedByFp: Map<string, boolean>,
  ): { items: TaggedItem[]; confirmPeers: Set<string> } {
    const items = new Map<string, TaggedItem>();
    const confirmPeers = new Set<string>();
    for (const bond of lit) {
      if (cutPeers.has(bond.peer) || bond.peer === args.myFp) continue;
      const relation = contactByFp.get(bond.peer);
      if (!relation || linkedByFp.get(bond.peer) !== true) continue; // fail closed when bond/contact/pass state disagree
      const level = args.settings.effectiveLevelFor({ ...relation, linked: true }, args.consentRecordedFor?.(bond.peer) === true);
      if (level === 'private') continue;
      if (level === 'trust-trust' && !peerConfirmedTrustTrust.has(bond.peer)) {
        confirmPeers.add(bond.peer);
        continue;
      }
      if (!releaseAllows(bond)) continue;
      const [fpLo, fpHi] = sortedPair(args.myFp, bond.peer);
      const e = eFor(bond);
      const kLine = deriveBondLineKey(bond.kAB, fpLo, fpHi, bond.g, e);
      const roles = bondRoles(kLine, fpLo, fpHi);
      const isPresenter = args.myFp === roles.presenter;
      for (const role of rolesForClass(isPresenter, level, targetClass)) {
        const slot = classSlotFor({ kAB: bond.kAB, myFp: args.myFp, peerFp: bond.peer, g: bond.g, e, role });
        items.set(bytesToHex(slot), { slot, litStamp: bond.litStamp, trialOptIn: bond.trialOptIn, bondPeer: bond.peer });
      }
    }
    return { items: [...items.values()], confirmPeers };
  }

  function cellPayload(
    base: Omit<LineCellPayload, 'v' | 'classId' | 'fullEpoch' | 'chunkIndex' | 'chunkCount'>,
    classId: string,
    fullEpoch: number,
  ): LineCellPayload {
    return { v: 2, classId, fullEpoch, chunkIndex: 0, chunkCount: 1, ...base };
  }

  async function publish(opts: PublishOptions = {}) {
    await ensureHydrated();
    const contacts = (await args.getContacts()).filter((c) => c.fp !== args.myFp);
    if (opts.cutTarget && opts.cutTarget !== args.myFp && !contacts.some((c) => c.fp === opts.cutTarget)) {
      contacts.push({ fp: opts.cutTarget, knows: false, mutualTrust: false, handAdded: false, linked: false });
    }
    const lit = await args.bonds.listLit();
    // Resolved fresh on every publish (never cached): a fresh Block takes effect on the very next publish.
    const linkedByFp = await resolveLinked(contacts.map((c) => c.fp));
    // Delivery state commits only after sendBatch succeeds; a failed send must not make the next publish skip a full set.
    const previousDraft = new Map(previousSlots);
    const firstContactDraft = new Set(firstContactDone);
    const pendingResyncDraft = new Set(pendingResync);
    const fullEpochDraft = new Map(fullEpochs);
    const wireClassIdsDraft = new Map(wireClassIds);
    const usedClassKeys = new Set<string>();
    const contactByFp = new Map(contacts.map((c) => [c.fp, c]));
    for (const peer of [...firstContactDraft]) {
      if (!contactByFp.has(peer)) {
        firstContactDraft.delete(peer);
        previousDraft.delete(peer);
        fullEpochDraft.delete(peer);
        pendingResyncDraft.delete(peer);
      }
    }
    const hidden = hiddenByViewer(lit);
    const trustedPeers = new Set(lit.map((bond) => bond.peer));
    const audienceByContact = new Map<string, { key: string; targetClass: 'T' | 'K' }>();
    const audiencePlans = new Map<string, { targetClass: 'T' | 'K'; contacts: ContactRelation[] }>();
    for (const contact of contacts) {
      if (!contact.knows || linkedByFp.get(contact.fp) !== true || args.settings.excluded(contact.fp) || cutPeers.has(contact.fp)) continue;
      const audience = audienceKey(contact, hidden, trustedPeers);
      audienceByContact.set(contact.fp, audience);
      const existing = audiencePlans.get(audience.key) ?? { targetClass: audience.targetClass, contacts: [] };
      existing.contacts.push(contact);
      audiencePlans.set(audience.key, existing);
    }

    const itemsByTargetClass = new Map<'T' | 'K', { items: TaggedItem[]; confirmPeers: Set<string> }>();
    for (const plan of audiencePlans.values()) {
      if (!itemsByTargetClass.has(plan.targetClass)) itemsByTargetClass.set(plan.targetClass, itemsForClass(plan.targetClass, lit, contactByFp, linkedByFp));
    }

    const outs: CarrierOutgoing[] = [];
    for (const contact of contacts) {
      const sendFiller = !contact.knows || linkedByFp.get(contact.fp) !== true || args.settings.excluded(contact.fp) || cutPeers.has(contact.fp);
      const common = { peer: contact.fp, feature: 'line' as const, ...(opts.breakKind === true ? { breakKind: true } : {}) };
      if (opts.cutTarget === contact.fp) {
        // Remove and block deliberately produce the same control body; neither carries a timestamp.
        const body = encodeLineCells(cellPayload({ kind: 'delta', cut: true }, '', 0))[0];
        outs.push({ ...common, kind: 'update', body });
        previousDraft.delete(contact.fp);
        firstContactDraft.delete(contact.fp);
        continue;
      }
      if (sendFiller) {
        outs.push({ ...common, kind: 'update', body: encodeFillerCell() });
        previousDraft.delete(contact.fp);
        firstContactDraft.delete(contact.fp);
        continue;
      }
      const audience = audienceByContact.get(contact.fp) ?? { key: '', targetClass: baseClass(contact, trustedPeers) };
      const classState = itemsByTargetClass.get(audience.targetClass) ?? { items: [], confirmPeers: new Set<string>() };
      const hiddenPeers = new Set(hidden.get(contact.fp) ?? []);
      const visibleItems = classState.items.filter((item) => item.bondPeer !== contact.fp && !hiddenPeers.has(item.bondPeer));
      const current = new Map(visibleItems.map((item) => [bytesToHex(item.slot), item]));
      const prior = previousDraft.get(contact.fp);
      const mustFull = opts.forceFull === true || !firstContactDraft.has(contact.fp) || pendingResyncDraft.has(contact.fp) || !prior;
      const epoch = (fullEpochDraft.get(contact.fp) ?? 0) + (mustFull ? 1 : 0);
      if (mustFull) fullEpochDraft.set(contact.fp, epoch);
      const currentEpoch = fullEpochDraft.get(contact.fp) ?? epoch;
      const eBumps = opts.eBumpsToPartners?.has(contact.fp)
        ? [{ peer: contact.fp, e: opts.eBumpsToPartners.get(contact.fp) as number }]
        : undefined;
      const levelConfirms = classState.confirmPeers.has(contact.fp)
        ? [{ peer: contact.fp, level: 'trust-trust' as const }]
        : undefined;
      // The epoch inside the key makes every full set mint a fresh opaque id; deltas in one epoch reuse it.
      const classKey = `${audience.key}:${currentEpoch}`;
      const classId = wireClassIdsDraft.get(classKey) ?? bytesToHex(randomBytes(16));
      wireClassIdsDraft.set(classKey, classId);
      usedClassKeys.add(classKey);
      let payloads: LineCellPayload[];
      if (mustFull) {
        payloads = [cellPayload({ kind: 'full-chunk', adds: visibleItems, ...(eBumps ? { eBumps } : {}), ...(levelConfirms ? { levelConfirms } : {}) }, classId, currentEpoch)];
        firstContactDraft.add(contact.fp);
        pendingResyncDraft.delete(contact.fp);
      } else {
        const adds: LineSlotItem[] = [];
        const removes: Uint8Array[] = [];
        for (const [key, item] of current) if (!prior.has(key)) adds.push(item);
        for (const [key, item] of prior) if (!current.has(key)) removes.push(item.slot);
        payloads = [cellPayload({ kind: 'delta', adds, removes, ...(eBumps ? { eBumps } : {}), ...(levelConfirms ? { levelConfirms } : {}) }, classId, currentEpoch)];
      }
      previousDraft.set(contact.fp, current);
      const kind = 'update' as const; // every line cell is an update cell; bulk shape is for Know batches only
      for (const payload of payloads) {
        for (const body of encodeLineCells(payload)) outs.push({ ...common, kind, body });
      }
    }
    const result = await args.carrier.sendBatch(outs);
    previousSlots.clear();
    for (const [peer, slots] of previousDraft) previousSlots.set(peer, slots);
    firstContactDone.clear();
    for (const peer of firstContactDraft) firstContactDone.add(peer);
    pendingResync.clear();
    for (const peer of pendingResyncDraft) pendingResync.add(peer);
    fullEpochs.clear();
    for (const [peer, epoch] of fullEpochDraft) fullEpochs.set(peer, epoch);
    // Only the keys this publish actually used survive the commit; every older epoch's id is pruned.
    wireClassIds.clear();
    for (const key of usedClassKeys) {
      const id = wireClassIdsDraft.get(key);
      if (id) wireClassIds.set(key, id);
    }
    return result;
  }

  async function publishAfterControl(msg: CarrierIncoming): Promise<void> {
    await ensureHydrated();
    if (msg.feature !== 'line') return;
    let cell: LineCellPayload;
    try {
      cell = decodeLineCell(msg.body);
    } catch {
      return;
    }
    let republish = false;
    let full = false;
    let mutated = false;
    let bumps: Map<string, number> | undefined;
    if (cell.cut && !cutPeers.has(msg.peer)) {
      cutPeers.add(msg.peer);
      mutated = true;
      firstContactDone.delete(msg.peer);
      previousSlots.delete(msg.peer);
      bumps = await bumpLitBonds(msg.peer);
      republish = true;
      full = true;
    }
    const hasEbumps = (cell.eBumps?.length ?? 0) > 0;
    const hasTrustTrustConfirm = cell.levelConfirms?.some((confirm) => confirm.level === 'trust-trust') === true;
    const controlBond = hasEbumps || hasTrustTrustConfirm
      ? (await args.bonds.listLit()).find((candidate) => candidate.peer === msg.peer)
      : undefined;
    if (hasEbumps && controlBond) {
      for (const bump of cell.eBumps ?? []) {
        // The pair channel already establishes which bond this control concerns.
        const local = Math.max(adoptedE.get(msg.peer) ?? 0, controlBond.e);
        if (bump.e > local) {
          adoptedE.set(msg.peer, bump.e);
          mutated = true;
          republish = true;
        }
      }
    }
    if (controlBond && hasTrustTrustConfirm) {
      if (!peerConfirmedTrustTrust.has(msg.peer)) {
        peerConfirmedTrustTrust.add(msg.peer);
        mutated = true;
        republish = true;
      }
    }
    if (cell.kind === 'resync-req') {
      pendingResync.add(msg.peer);
      republish = true;
      full = true;
    }
    if (mutated) await persistState();
    if (republish) await publish({ breakKind: cell.cut === true, forceFull: full, eBumpsToPartners: bumps });
  }

  return {
    publish,
    wireClassIdCount(): number {
      return wireClassIds.size;
    },
    async onBreak(peer: string) {
      void peer;
      await ensureHydrated();
      await publish({ breakKind: true });
    },
    async onRemoveOrBlock(peer: string) {
      await ensureHydrated();
      cutPeers.add(peer);
      firstContactDone.delete(peer);
      previousSlots.delete(peer);
      const bumps = await bumpLitBonds(peer);
      await persistState();
      await publish({ forceFull: true, breakKind: true, eBumpsToPartners: bumps, cutTarget: peer });
    },
    async onExcludePerson(fp: string) {
      await ensureHydrated();
      args.settings.setExcluded(fp, true);
      const bumps = await bumpLitBonds();
      await persistState();
      await publish({ forceFull: true, breakKind: true, eBumpsToPartners: bumps });
    },
    async onHideBond(bondPeer: string) {
      await ensureHydrated();
      const e = await args.bonds.bumpE(bondPeer);
      adoptedE.set(bondPeer, e);
      await persistState();
      await publish({ breakKind: true, eBumpsToPartners: new Map([[bondPeer, e]]) });
    },
    async onRaiseLevel(bondPeer: string) {
      await ensureHydrated();
      const e = await args.bonds.bumpE(bondPeer);
      adoptedE.set(bondPeer, e);
      await persistState();
      await publish({ breakKind: true, eBumpsToPartners: new Map([[bondPeer, e]]) });
    },
    handleIncomingControl(msg: CarrierIncoming) {
      return publishAfterControl(msg);
    },
  };
}
