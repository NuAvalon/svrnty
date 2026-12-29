import { bytesToHex, randomBytes } from '@noble/hashes/utils.js';
import { sha256 } from '@noble/hashes/sha2.js';
import { bondRoles, classSlotFor, deriveBondLineKey, rolesForClass } from './slot-v2';
import { encodeFillerCell, encodeLineCells, decodeLineCell, RESYNC_WINDOW_MS, type LineCellPayload } from './wire';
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
  cutTarget?: string;
  /** Hand over cells for this one contact only; everybody else's state stays as it is. */
  onlyTo?: string;
}

/** An epoch travels as 32 bits. The highest value means "spent": it is never used for a line. */
const EPOCH_SPENT = 0xffffffff;
/** How far above my own an epoch from a partner may be. Honest partners raise it one at a time; a number further away is ignored. */
const EPOCH_MAX_STEP = 2 ** 20;
/** After a publishDue that failed, the next one waits this long: a look every few seconds must not seal everybody's letters each time. */
const DUE_RETRY_MS = 60_000;
/** A partner's change goes to everybody at once. Only against an app running wild or a hostile one: past this many in a row from one partner,
 *  one in ten minutes goes, with everything that came until then merged into it. */
const BUMP_BURST = 30;
const BUMP_EVERY_MS = 10 * 60_000;

function sortedPair(fpA: string, fpB: string): [string, string] {
  return fpA < fpB ? [fpA, fpB] : [fpB, fpA];
}

/** Publishes class-wide line halves. Same-class viewers receive the same item set for every bond whose ends they
 *  are not; distinct hide rules make distinct sub-classes. Accepted limits: colluding viewers in one class can join
 *  their copies of that class key; a modified app can retain halves it already received; offline cuts are visible only
 *  after the partner next bumps e; e-bump timing says when a change happened, not who caused it; full sets go as one
 *  or more 'letter' cells, every cell the identical LINE_CELL_BYTES length. Halves are authenticated only by the pair
 *  channel and are never signed. */
export function createLinePublisher(args: LinePublisherArgs) {
  const peerConfirmedTrustTrust = new Set<string>();
  const adoptedE = new Map<string, number>();
  const adoptedG = new Map<string, number>(); // the bond (generation) that epoch belongs to: a new bond starts afresh
  const previousSlots = new Map<string, Map<string, LineSlotItem>>();
  const firstContactDone = new Set<string>();
  const cutPeers = new Set<string>();
  const cutOwed = new Set<string>();
  const pendingResync = new Set<string>();
  const resyncAnsweredAt = new Map<string, number>();
  // What a letter that came in still calls for: stored as a flag with the change itself, kept until its publish went through.
  let publishOwed = false;
  let owedBreak = false;
  let owedCount = 0;
  /** Bond partners who don't know my present epoch yet: stored, until a letter that carried it was recorded. */
  const epochUntold = new Set<string>();
  /** Above 0 while a bond store is being asked to count: a publish that ends meanwhile carried the old epoch and settles nothing. */
  let raising = 0;
  // WHEN the owed publish may go: 0 = at once, later = when a partner past the ceiling has their next one free. The publish going takes what is owed at its start
  // (goingFrom), so owedFrom then tells only of what came after it.
  let owedFrom = 0;
  let goingFrom = Infinity;
  // A partner's new epoch means a letter to every contact, and the relay's own limit is far too wide to guard them. Kept per partner: the time
  // until which their changes are used up (each adds BUMP_EVERY_MS). In memory only: a restart of this app isn't in a partner's hands.
  const bumpUsedUntil = new Map<string, number>();
  const bumpWaiting = new Set<string>();
  let dueFailedAt = -Infinity;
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
          for (const fp of state.cutOwed ?? []) cutOwed.add(fp);
          if (state.publishOwed === true) {
            publishOwed = owedBreak = true;
            owedFrom = state.publishOwedFrom ?? 0;
          }
          for (const fp of state.epochUntold ?? []) epochUntold.add(fp);
          for (const fp of state.peerConfirmedTrustTrust ?? []) peerConfirmedTrustTrust.add(fp);
          for (const [peer, e] of Object.entries(state.adoptedE ?? {})) {
            adoptedE.set(peer, Math.max(adoptedE.get(peer) ?? 0, e));
          }
          for (const [peer, g] of Object.entries(state.adoptedG ?? {})) adoptedG.set(peer, g);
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
      adoptedG: Object.fromEntries([...adoptedG.entries()].sort()),
      cutOwed: [...cutOwed].sort(),
      publishOwed,
      epochUntold: [...epochUntold].sort(),
      publishOwedFrom: Number.isFinite(Math.min(owedFrom, goingFrom)) ? Math.min(owedFrom, goingFrom) : 0,
    });
  }

  /** The highest epoch this phone has seen for this bond. One kept for an earlier bond with the same person doesn't count. */
  const eFor = (bond: LitBond) => Math.max(bond.e, bond.g > (adoptedG.get(bond.peer) ?? bond.g) ? 0 : adoptedE.get(bond.peer) ?? 0);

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

  /** My next epoch for one bond: above everything this phone has seen for it, not only above what the store counted, because the store isn't told
   *  about an epoch taken from the partner. An epoch used twice would make old line keys fit again. A store that throws for one bond stops
   *  nothing: the phone's own count is enough, and a Block has to go out whatever one bond does. */
  async function raiseEpoch(bond: LitBond): Promise<number> {
    const seen = eFor(bond);
    const counted = await args.bonds.bumpE(bond.peer).catch(() => 0);
    const e = Math.min(EPOCH_SPENT, Math.max(counted, seen + 1, eFor({ ...bond, e: 0 }) + 1)); // read again: one may have come in meanwhile
    adoptedE.set(bond.peer, e);
    adoptedG.set(bond.peer, Math.max(bond.g, adoptedG.get(bond.peer) ?? bond.g)); // a list read before a new bond must not bring the old one back
    return e;
  }

  /** The same for a bond named by its person, for the ones that aren't lit too. There the generation isn't known, so the highest number kept for
   *  the person counts: after a spent bond the new one can stay dark until its next raise, but no number is ever used twice. A list or a store
   *  that throws reaches the caller here: hiding and raising are not a Block. */
  async function raiseEpochOf(peer: string): Promise<number> {
    const bond = (await args.bonds.listLit()).find((candidate) => candidate.peer === peer);
    if (bond) return raiseEpoch(bond);
    const e = Math.min(EPOCH_SPENT, Math.max(await args.bonds.bumpE(peer), (adoptedE.get(peer) ?? 0) + 1));
    adoptedE.set(peer, e);
    return e;
  }

  /** The bond store has answered, or failed: what a publish took meanwhile is due again. Not before: a store that hangs must not make this phone
   *  write to everybody at every look. */
  function raised(): void {
    raising -= 1;
    if (raising === 0 && publishOwed) owedFrom = 0;
  }

  /** A new epoch for every lit bond but one. False if there was none. Who has to hear it is stored before the bond store counts: a stop in
   *  between must not leave a partner behind on the old number. */
  async function bumpLitBonds(except?: string): Promise<boolean> {
    const bonds = (await args.bonds.listLit()).filter((bond) => bond.peer !== except);
    if (bonds.length === 0) return false;
    raising += 1;
    try {
      for (const bond of bonds) epochUntold.add(bond.peer);
      await persistState();
      for (const bond of bonds) await raiseEpoch(bond);
    } finally {
      raised();
    }
    return true;
  }

  function baseClass(contact: ContactRelation): 'T' | 'K' {
    return contact.mutualTrust ? 'T' : 'K';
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

  function audienceKey(contact: ContactRelation, hidden: Map<string, string[]>): { key: string; targetClass: 'T' | 'K' } {
    const targetClass = baseClass(contact);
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
      if (e >= EPOCH_SPENT) continue; // it can't be renewed any more: this one line goes dark, everybody else's letter still goes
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

  // One publish at a time, in the order asked: each works on a copy of the delivery state and puts it back at its end, so two at once would
  // undo one another (a letter that comes in can call for one while the app is making another).
  // A LETTER'S HANDLER NEVER WAITS FOR A PUBLISH IT DIDN'T START: the carrier runs handlers one at a time, also from inside a publish's own
  // sendEach, so a handler waiting for that publish would stop both for good. It uses publishFromLetter.
  let lastPublish: Promise<unknown> = Promise.resolve();
  let going = 0;
  let followUp = false; // a publish to everybody that a letter left behind the one going, not started yet: one is enough for all of them
  function publish(opts: PublishOptions = {}) {
    going += 1;
    const mine = lastPublish.then(() => publishNow(opts)).finally(() => { going -= 1; });
    lastPublish = mine.catch(() => {});
    return mine;
  }

  /** With nothing going: publishes and waits, so a failure brings the letter again. With one going: leaves the publish to follow it and returns
   *  at once; if that one fails, what it was for is still owed (publishOwed, pendingResync) and the next publish of any kind makes it. */
  async function publishFromLetter(opts: PublishOptions = {}): Promise<void> {
    const wait = going === 0;
    if (!wait && !opts.onlyTo) {
      if (followUp) return;
      followUp = true;
    }
    const mine = publish(opts);
    if (wait) await mine;
    else mine.catch(() => {});
  }

  /** May the owed publish go now? Infinity: the one going has taken it. A time further off than one step means the clock was set back. */
  function owedIsDue(now: number): boolean {
    return publishOwed && owedFrom !== Infinity && (now >= owedFrom || owedFrom - now > BUMP_EVERY_MS);
  }

  /** When this partner's next change may go: 0 = at once. */
  function bumpFreeAt(peer: string, now: number): number {
    const until = bumpUsedUntil.get(peer) ?? 0;
    const free = until - (BUMP_BURST - 1) * BUMP_EVERY_MS;
    return free <= now || free - now > BUMP_EVERY_MS ? 0 : free; // further off than one step: the clock was set back
  }

  /** Counts one change of this partner that goes now. Never more than a full burst: the next one is at most one step away. */
  function countBump(peer: string, now: number): void {
    const full = now + BUMP_BURST * BUMP_EVERY_MS;
    const until = bumpUsedUntil.get(peer) ?? 0;
    bumpUsedUntil.set(peer, until > full ? now + BUMP_EVERY_MS : Math.min(full, Math.max(until, now) + BUMP_EVERY_MS));
  }

  async function publishNow(asked: PublishOptions) {
    if (!asked.onlyTo) followUp = false; // it takes what is owed now; what comes from here on needs another
    await ensureHydrated();
    // What letters still call for goes with the next publish to everybody, whoever asked for it.
    const owed = publishOwed && !asked.onlyTo ? owedCount : null;
    if (owed === null) return sendNow(asked, null);
    goingFrom = owedFrom;
    owedFrom = Infinity;
    for (const peer of bumpWaiting) countBump(peer, args.nowMs()); // served now
    bumpWaiting.clear();
    try {
      return await sendNow(asked, owed);
    } catch (e) {
      owedFrom = Math.min(owedFrom, goingFrom);
      throw e;
    } finally {
      goingFrom = Infinity;
    }
  }

  async function sendNow(asked: PublishOptions, owed: number | null) {
    const opts: PublishOptions = owed === null ? asked : {
      ...asked,
      breakKind: asked.breakKind === true || owedBreak,
      forceFull: asked.forceFull === true || owedBreak,
    };
    const contacts = (await args.getContacts()).filter((c) => c.fp !== args.myFp);
    // The cut goes to this publish's target and to every ended contact whose cut was not recorded yet.
    const cutTargets = new Set(opts.onlyTo ? [] : [...(opts.cutTarget ? [opts.cutTarget] : []), ...cutOwed]);
    cutTargets.delete(args.myFp);
    for (const fp of cutTargets) {
      if (!contacts.some((c) => c.fp === fp)) contacts.push({ fp, knows: false, mutualTrust: false, handAdded: false, linked: false });
    }
    const lit = await args.bonds.listLit();
    // Resolved fresh on every publish (never cached): a fresh Block takes effect on the very next publish.
    const linkedByFp = await resolveLinked(contacts.map((c) => c.fp));
    // An owed cut never goes to a person the book shows known and linked again (paired afresh); this publish's own target always gets it.
    for (const fp of [...cutTargets]) {
      if (fp !== opts.cutTarget && contacts.some((c) => c.fp === fp && c.knows) && linkedByFp.get(fp) === true) cutTargets.delete(fp);
    }
    // Delivery state commits only after sendBatch succeeds; a failed send must not make the next publish skip a full set.
    const previousDraft = new Map(previousSlots);
    const firstContactDraft = new Set(firstContactDone);
    const pendingAtStart = [...pendingResync];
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
    const audienceByContact = new Map<string, { key: string; targetClass: 'T' | 'K' }>();
    const audiencePlans = new Map<string, { targetClass: 'T' | 'K'; contacts: ContactRelation[] }>();
    for (const contact of contacts) {
      if (!contact.knows || linkedByFp.get(contact.fp) !== true || args.settings.excluded(contact.fp) || cutPeers.has(contact.fp)) continue;
      const audience = audienceKey(contact, hidden);
      audienceByContact.set(contact.fp, audience);
      const existing = audiencePlans.get(audience.key) ?? { targetClass: audience.targetClass, contacts: [] };
      existing.contacts.push(contact);
      audiencePlans.set(audience.key, existing);
    }

    const itemsByTargetClass = new Map<'T' | 'K', { items: TaggedItem[]; confirmPeers: Set<string> }>();
    for (const plan of audiencePlans.values()) {
      if (!itemsByTargetClass.has(plan.targetClass)) itemsByTargetClass.set(plan.targetClass, itemsForClass(plan.targetClass, lit, contactByFp, linkedByFp));
    }

    const epochOf = (fp: string) => {
      const bond = lit.find((candidate) => candidate.peer === fp);
      return Math.min(EPOCH_SPENT, bond ? eFor(bond) : adoptedE.get(fp) ?? 0); // a store may have counted past the last number
    };
    const told = new Map<string, number>();
    const outs: CarrierOutgoing[] = [];
    for (const contact of contacts) {
      if (opts.onlyTo && contact.fp !== opts.onlyTo) continue;
      const sendFiller = !contact.knows || linkedByFp.get(contact.fp) !== true || args.settings.excluded(contact.fp) || cutPeers.has(contact.fp);
      const common = { peer: contact.fp, feature: 'line' as const, ...(opts.breakKind === true ? { breakKind: true } : {}) };
      if (cutTargets.has(contact.fp)) {
        // Remove and block deliberately produce the same control body; neither carries a timestamp.
        const body = encodeLineCells(cellPayload({ kind: 'delta', cut: true }, '', 0))[0];
        outs.push({ ...common, kind: 'letter', cut: true, breakKind: true, body }); // a repeat by an ordinary publish keeps the 24-hour resend
        previousDraft.delete(contact.fp);
        firstContactDraft.delete(contact.fp);
        continue;
      }
      if (sendFiller) {
        outs.push({ ...common, kind: 'letter', body: encodeFillerCell() });
        previousDraft.delete(contact.fp);
        firstContactDraft.delete(contact.fp);
        continue;
      }
      const audience = audienceByContact.get(contact.fp) ?? { key: '', targetClass: baseClass(contact) };
      const classState = itemsByTargetClass.get(audience.targetClass) ?? { items: [], confirmPeers: new Set<string>() };
      const hiddenPeers = new Set(hidden.get(contact.fp) ?? []);
      const visibleItems = classState.items.filter((item) => item.bondPeer !== contact.fp && !hiddenPeers.has(item.bondPeer));
      const current = new Map(visibleItems.map((item) => [bytesToHex(item.slot), item]));
      const prior = previousDraft.get(contact.fp);
      const mustFull = opts.forceFull === true || opts.onlyTo === contact.fp || !firstContactDraft.has(contact.fp) || pendingResyncDraft.has(contact.fp) || !prior;
      const epoch = (fullEpochDraft.get(contact.fp) ?? 0) + (mustFull ? 1 : 0);
      if (mustFull) fullEpochDraft.set(contact.fp, epoch);
      const currentEpoch = fullEpochDraft.get(contact.fp) ?? epoch;
      const eBumps = epochUntold.has(contact.fp) ? [{ peer: contact.fp, e: epochOf(contact.fp) }] : undefined;
      if (eBumps) told.set(contact.fp, eBumps[0].e);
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
      const kind = 'letter' as const; // every line cell is a letter cell; bulk shape is for Know batches only
      for (const payload of payloads) {
        for (const body of encodeLineCells(payload)) outs.push({ ...common, kind, body });
      }
    }
    // One contact that can't be sent to is skipped and the others go. Only a contact whose every cell was recorded is marked
    // delivered; a skipped one keeps its old state and is owed a full set, so its next publish sends everything again.
    const result = await args.carrier.sendEach(outs);
    const skipped = new Set(result.filter((a) => !('seq' in a) && !('recorded' in a)).map((a) => a.peer));
    // A cut stays owed until it is recorded, or the carrier says the contact is ended (then no cut can go any more).
    let owedChanged = false;
    for (const fp of cutTargets) {
      const ended = result.some((a) => a.peer === fp && 'skipped' in a && a.skipped === 'ended');
      if (!skipped.has(fp) || ended) owedChanged = cutOwed.delete(fp) || owedChanged;
      else if (!cutOwed.has(fp)) { cutOwed.add(fp); owedChanged = true; }
    }
    // An epoch stays untold until a letter that carried it was recorded: a skipped partner, or one who got only the filler, hears it later. One
    // raised again meanwhile stays too. A partner who is cut is never told; one who is only missing from this read of the book is kept.
    for (const fp of [...epochUntold]) {
      const heard = raising === 0 && told.has(fp) && !skipped.has(fp) && told.get(fp) === epochOf(fp);
      if (heard || cutPeers.has(fp)) owedChanged = epochUntold.delete(fp) || owedChanged;
    }
    if (owedChanged) await persistState();
    for (const peer of skipped) {
      if (cutTargets.has(peer)) continue; // owed a cut, never a full set
      const slots = previousSlots.get(peer);
      if (slots) previousDraft.set(peer, slots);
      else previousDraft.delete(peer);
      if (firstContactDone.has(peer)) firstContactDraft.add(peer);
      else firstContactDraft.delete(peer);
      // The epoch is not set back: a full set the friend may hold in part must never be sent again under the same epoch and class id.
      pendingResyncDraft.add(peer);
    }
    previousSlots.clear();
    for (const [peer, slots] of previousDraft) previousSlots.set(peer, slots);
    firstContactDone.clear();
    for (const peer of firstContactDraft) firstContactDone.add(peer);
    // An ask that came while this publish was going stays: only what was owed at its start and is delivered now goes.
    for (const peer of pendingAtStart) if (!pendingResyncDraft.has(peer)) pendingResync.delete(peer);
    for (const peer of pendingResyncDraft) pendingResync.add(peer);
    fullEpochs.clear();
    for (const [peer, epoch] of fullEpochDraft) fullEpochs.set(peer, epoch);
    // Only the keys this publish actually used survive the commit; every older epoch's id is pruned. A publish to one contact prunes nothing:
    // the others' deltas still name their ids.
    if (!opts.onlyTo) wireClassIds.clear();
    for (const key of usedClassKeys) {
      const id = wireClassIdsDraft.get(key);
      if (id) wireClassIds.set(key, id);
    }
    // A letter that came meanwhile owes one more. While a bond store counts, nothing is settled and nothing repeated either (raised()).
    if (owed !== null && raising === 0 && owed === owedCount) {
      publishOwed = false;
      owedBreak = false;
      goingFrom = Infinity;
      await persistState().catch(() => {}); // the flag left in the store costs one full set too many after a restart, nothing else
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
    // Marked, stored, then published. If the store throws, the marks are taken back, so the letter that comes again finds the work still to do;
    // if the publish throws, it stays owed until a publish went through: the letter that comes again makes it, or any other publish does.
    // Every wait comes first; from the first mark to the count there is none, so a publish that ends meanwhile can't take a mark for done.
    const hasEbumps = (cell.eBumps?.length ?? 0) > 0;
    const hasTrustTrustConfirm = cell.levelConfirms?.some((confirm) => confirm.level === 'trust-trust') === true;
    const controlBond = hasEbumps || hasTrustTrustConfirm
      ? (await args.bonds.listLit()).find((candidate) => candidate.peer === msg.peer)
      : undefined;
    const newCut = cell.cut === true && !cutPeers.has(msg.peer);
    if (newCut) await bumpLitBonds(msg.peer); // may run twice, an epoch only ever grows
    const undo: Array<() => void> = [];
    let atOnce = false;
    let raised = false;
    if (newCut && !cutPeers.has(msg.peer)) {
      cutPeers.add(msg.peer);
      undo.push(() => cutPeers.delete(msg.peer));
      firstContactDone.delete(msg.peer);
      previousSlots.delete(msg.peer);
      owedBreak = true;
      atOnce = true;
    }
    if (hasEbumps && controlBond) {
      const before = adoptedE.get(msg.peer);
      const beforeG = adoptedG.get(msg.peer);
      // The pair channel already establishes which bond this control concerns.
      const local = eFor(controlBond);
      const e = Math.max(local, ...(cell.eBumps ?? []).map((bump) => bump.e).filter((n) => n <= local + EPOCH_MAX_STEP));
      if (e > local) {
        adoptedE.set(msg.peer, e);
        adoptedG.set(msg.peer, controlBond.g);
        raised = true;
        undo.push(() => {
          if (adoptedE.get(msg.peer) !== e) return; // raised since: an epoch never goes back
          if (before === undefined) adoptedE.delete(msg.peer); else adoptedE.set(msg.peer, before);
          if (beforeG === undefined) adoptedG.delete(msg.peer); else adoptedG.set(msg.peer, beforeG);
        });
      }
    }
    if (controlBond && hasTrustTrustConfirm && !peerConfirmedTrustTrust.has(msg.peer)) {
      peerConfirmedTrustTrust.add(msg.peer);
      atOnce = true;
      undo.push(() => peerConfirmedTrustTrust.delete(msg.peer));
    }
    if (undo.length > 0) {
      const was = publishOwed;
      const wasFrom = owedFrom;
      const now = args.nowMs();
      const from = atOnce ? 0 : bumpFreeAt(msg.peer, now);
      if (from > 0) {
        if (!bumpWaiting.has(msg.peer)) undo.push(() => bumpWaiting.delete(msg.peer));
        bumpWaiting.add(msg.peer);
      } else if (raised) {
        const until = bumpUsedUntil.get(msg.peer);
        countBump(msg.peer, now);
        undo.push(() => { if (until === undefined) bumpUsedUntil.delete(msg.peer); else bumpUsedUntil.set(msg.peer, until); });
      }
      owedFrom = was ? Math.min(owedFrom, from) : from;
      publishOwed = true;
      owedCount += 1;
      try {
        await persistState();
      } catch (e) {
        publishOwed = was;
        owedFrom = wasFrom;
        for (const back of undo) back();
        throw e;
      }
    }
    if (owedIsDue(args.nowMs())) await publishFromLetter(); // else it waits for publishDue, or for any other publish
    if (cell.kind === 'resync-req') await answerResync(msg.peer);
  }

  /** A full set for the one who asked, at most once per window, and never a cell for anybody else: an ask must not cost more than its asker's own
   *  letters. An ask inside the window is remembered; the next publish of any kind sends that contact its full set. Somebody blocked, removed
   *  or not linked gets nothing; an excluded contact gets the filler every publish gives them, so an ask doesn't tell them apart. */
  async function answerResync(peer: string): Promise<void> {
    if (cutPeers.has(peer) || !(await args.getContacts()).some((c) => c.fp === peer) || !(await isContactLinked(peer))) return;
    pendingResync.add(peer);
    const now = args.nowMs();
    const last = resyncAnsweredAt.get(peer);
    if (last !== undefined && now >= last && now - last < RESYNC_WINDOW_MS) return;
    resyncAnsweredAt.set(peer, now); // before the publish: asks that come while it waits its turn are the same ask
    try {
      await publishFromLetter({ onlyTo: peer });
    } catch (e) {
      resyncAnsweredAt.delete(peer);
      throw e;
    }
  }

  /** One of my own acts is owed like a partner's change, from its first store write until a publish went through: if that publish fails or the
   *  app stops, the next look makes it. Said again after the bonds were read: a publish going meanwhile may have settled the first. */
  async function oweMine(): Promise<void> {
    publishOwed = true;
    owedFrom = 0;
    owedCount += 1;
    await persistState();
  }

  /** One bond's new epoch: owed and to be told first, then counted, then stored. */
  async function raiseMine(peer: string): Promise<void> {
    raising += 1;
    try {
      epochUntold.add(peer);
      await oweMine();
      await raiseEpochOf(peer);
    } finally {
      raised();
    }
    await oweMine();
  }

  async function publishMine(opts: PublishOptions) {
    try {
      return await publish(opts);
    } catch (e) {
      owedBreak = true;
      throw e;
    }
  }

  return {
    publish,
    /** For the app's regular look (carrier-runtime's `due`): makes the publish that is owed once its time has come, also after a restart. With
     *  nothing owed it costs nothing. With a publish going it leaves it to the next look. */
    async publishDue(now: number): Promise<void> {
      await ensureHydrated();
      if (going > 0 || !owedIsDue(now) || (now >= dueFailedAt && now - dueFailedAt < DUE_RETRY_MS)) return;
      try {
        await publish();
      } catch (e) {
        dueFailedAt = now;
        throw e;
      }
    },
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
      cutOwed.add(peer); // stored before the send, so a stop before it is recorded still owes the cut
      firstContactDone.delete(peer);
      previousSlots.delete(peer);
      await oweMine(); // the marks first: if reading the bonds fails, a restart still knows that the cut is owed
      if (await bumpLitBonds(peer)) await oweMine();
      const answers = await publishMine({ forceFull: true, breakKind: true, cutTarget: peer });
      // Recorded only if every cell for that person was recorded; an ended contact gets no cut at all.
      const theirs = answers.filter((a) => a.peer === peer);
      return { cutRecorded: theirs.length > 0 && theirs.every((a) => 'seq' in a || 'recorded' in a) };
    },
    // The person was paired afresh after a Block: no old cut is owed to them and they are no longer marked cut. If the store
    // throws, the marks are put back, so nothing is half done.
    async onRePaired(peer: string) {
      await ensureHydrated();
      const wasCut = cutPeers.delete(peer);
      const wasOwed = cutOwed.delete(peer);
      if (!wasCut && !wasOwed) return;
      try {
        await persistState();
      } catch (e) {
        if (wasCut) cutPeers.add(peer);
        if (wasOwed) cutOwed.add(peer);
        throw e;
      }
    },
    async onExcludePerson(fp: string) {
      await ensureHydrated();
      args.settings.setExcluded(fp, true);
      await oweMine();
      if (await bumpLitBonds()) await oweMine();
      await publishMine({ forceFull: true, breakKind: true });
    },
    async onHideBond(bondPeer: string) {
      await ensureHydrated();
      await raiseMine(bondPeer);
      await publishMine({ breakKind: true });
    },
    async onRaiseLevel(bondPeer: string) {
      await ensureHydrated();
      await raiseMine(bondPeer);
      await publishMine({ breakKind: true });
    },
    handleIncomingControl(msg: CarrierIncoming) {
      return publishAfterControl(msg);
    },
  };
}
