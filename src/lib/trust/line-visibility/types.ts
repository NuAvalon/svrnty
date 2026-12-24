export interface CarrierOutgoing {
  peer: string;
  kind: 'update' | 'bulk';
  feature: 'line';
  breakKind?: boolean;
  body: Uint8Array;
}

export interface CarrierIncoming {
  peer: string;
  seq: bigint;
  g: number;
  feature: 'line';
  body: Uint8Array;
}

export interface Carrier {
  send(out: CarrierOutgoing): Promise<{ seq: bigint }>;
  sendBatch(outs: CarrierOutgoing[]): Promise<{ peer: string; seq: bigint }[]>;
  onDeliver(feature: 'line', handler: (msg: CarrierIncoming) => Promise<void>): void;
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

export interface KnowEngine {
  rerun(peer: string): Promise<'started' | 'budget-spent' | 'not-mutual'>;
  onOverlap(handler: (peer: string, overlap: string[]) => Promise<void>): void;
}

/** Store read over the sealed pass lists: true only while a live pass issued by owner exists, the peer's outbound
 *  row is present, and the peer is neither blocked nor removed. A locked or unreadable store reads as false. */
export type IsLinked = (owner: string, peer: string) => boolean;

export type LitStampVerifier = (stamp: Uint8Array, senderFp: string) => { valid: true; litAtMs: number } | { valid: false };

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
