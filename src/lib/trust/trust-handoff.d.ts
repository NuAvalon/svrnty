export interface TrustMatch { peer: string; keyId: string; g: number; runId: Uint8Array /*32*/; shared: Uint8Array /*32, the matched value*/;
  role: 'initiator' | 'responder'; }
export interface Phase2Port {                // the confirm side; called by discovery
  holds(peer: string, g: number): Promise<boolean>;      // a confirm is under way or a bond stands at this g, or the peer is in doubt. A throw reads true.
  onMatch(m: TrustMatch): Promise<Uint8Array | null>;    // may be called more than once per run; the same run gives the same bytes; null = declined
  owed(): Promise<ReadonlyMap<string, Uint8Array /*81*/>>;   // every body not yet recorded, one per peer; added to the next all-contacts batch of any kind
  recorded(bodies: ReadonlyMap<string, Uint8Array /*81*/>): Promise<void>;   // these exact bodies are recorded by the carrier; safe to call twice
}
export interface DiscoveryPort {             // the discovery side; called by the confirm side and by the one writer of a grant
  release(peer: string): Promise<void>;                  // the hand-off is used or given up: discovery drops its whole run row for this peer
  fanOut(bodies?: ReadonlyMap<string, Uint8Array /*81*/>): Promise<void>;   // one all-contacts batch now; with bodies it goes first
}
export type TrustGate = (owner: string, peer: string) => Promise<boolean>;   // the one gate, used by both sides; false on any error
