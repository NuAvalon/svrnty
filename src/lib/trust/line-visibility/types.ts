export interface CarrierOutgoing {
  peer: string;
  kind: 'update' | 'letter' | 'bulk';
  feature: string;
  breakKind?: boolean;
  /** An update that ends the pair: the carrier sends it past a gap, and the receiver hands it over whatever its break counter. */
  cut?: boolean;
  body: Uint8Array;
}

/** One answer per item of sendEach, in order (the carrier's SendOutcome): numbered, already recorded, or skipped and why. */
export type SendOutcome = { peer: string; seq: bigint } | { peer: string; recorded: true } | { peer: string; skipped: string };

export interface CarrierIncoming {
  peer: string;
  /** The carrier's era for this contact: the order is (era, seq), and seq starts again in a new era. Missing reads as 0. */
  era?: number;
  seq: bigint;
  g: number;
  feature: string;
  body: Uint8Array;
}

/** Matches the frozen UpdateCarrier shape in src/lib/carrier/update-carrier.ts. */
export interface Carrier {
  send(out: CarrierOutgoing): Promise<{ seq: bigint }>;
  sendBatch(outs: CarrierOutgoing[]): Promise<{ peer: string; seq: bigint }[]>;
  sendEach(outs: CarrierOutgoing[]): Promise<SendOutcome[]>;
  onDeliver(feature: string, handler: (msg: CarrierIncoming) => Promise<void>): void;
}

export interface LitBond {
  peer: string;
  kAB: Uint8Array;
  g: number;
  e: number;
  litStamp: Uint8Array;
  trialOptIn: boolean;
}

export interface Bonds {
  listLit(): Promise<LitBond[]>;
  /** One more than this phone's own raises so far for that bond. It isn't told of the partner's epoch: the publisher adds that (raiseEpoch). */
  bumpE(peer: string): Promise<number>;
  onChange(handler: (peer: string) => Promise<void>): void;
}

export interface ContactRelation {
  fp: string;
  knows: boolean;
  mutualTrust: boolean;
  handAdded: boolean;
  linked: boolean;
}

export type VisibilityLevel = 'private' | 'know-trust' | 'trust-trust';

export interface VisibilitySettings {
  levelFor(peer: string): VisibilityLevel;
  excluded(fp: string): boolean;
  hiddenFrom(bondPeer: string): string[];
  groups(): { name: string; members: string[] }[];
}

export interface KnowInputProvider {
  knowInputFor(peer: string): Promise<{ kind: 'real'; contacts: string[] } | { kind: 'filler' }>;
}

export type KnowRunState = 'none' | 'queued' | 'running' | 'done';

export interface KnowEngine {
  rerun(peer: string): Promise<'started' | 'budget-spent' | 'not-mutual'>;
  onOverlap(handler: (peer: string, overlap: string[], kind?: 'full' | 'delta' | 'withdrawn') => Promise<void>): void;
  nudge(peer: string): Promise<'sent' | 'not-eligible'>;
  runState(peer: string, queued: boolean): Promise<KnowRunState>;
}

/** Store read over the sealed pass lists: true only while a live pass issued by owner exists, the peer's outbound
 *  row is present, and the peer is neither blocked nor removed. A locked or unreadable store reads as false. Always
 *  awaited fresh; never cached across publishes. */
export type IsLinked = (owner: string, peer: string) => Promise<boolean>;

export type LitStampVerifier = (stamp: Uint8Array, senderFp: string) => { valid: true; litAtMs: number } | { valid: false };

/** Sealed publisher state: the control facts that MUST survive an app restart. previousSlots, firstContactDone, and
 *  wireClassIds are deliberately absent, so a restart re-sends full sets under fresh random classIds. */
export interface PublisherPersistedState {
  cutPeers: string[];
  peerConfirmedTrustTrust: string[];
  adoptedE: Record<string, number>;
  /** The generation of the bond each of those epochs belongs to. Missing reads as the present bond. */
  adoptedG?: Record<string, number>;
  /** Ended contacts whose cut was not recorded yet: it is sent again, with the flag, until recorded or the contact is ended. Missing reads as none. */
  cutOwed?: string[];
  /** A change that came in is stored, but the publish it calls for has not gone through yet. Missing reads as false. */
  publishOwed?: boolean;
  /** When that publish may go (ms): when a partner past the ceiling has their next one free. Missing or 0 reads as at once. */
  publishOwedFrom?: number;
  /** Bond partners who have not been told this phone's present epoch yet. Missing reads as none. */
  epochUntold?: string[];
}

export interface PublisherStateStore {
  load(): Promise<PublisherPersistedState | null>;
  save(state: PublisherPersistedState): Promise<void>;
}

export interface DrawnLine {
  kind: 'trust' | 'know';
  endA: string;
  endB: string;
}

export interface LineSlotItem {
  slot: Uint8Array;
  litStamp: Uint8Array;
  trialOptIn: boolean;
}
