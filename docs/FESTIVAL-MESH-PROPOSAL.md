# Temporary Festival Mesh — architectural proposal

Status: **proposal for Peter + Flint/Archie/Apollo/Hypatia review**  
Date: 2026-12-22

Festivals, protests, conferences, and disaster-response gatherings share one communications problem: many physically nearby people need to coordinate while infrastructure is absent, congested, surveilled, or untrusted. svrnty's local-radio work suggests a way to help without turning durable identity, location, or social graph into a public broadcast.

## 1. Temporary Event Mesh

An organizer or ad-hoc group creates a bounded **Event PSK** for a named occasion and time interval. Participants who deliberately join derive **ephemeral event aliases** from that event secret; these aliases are not their durable identity fingerprints and rotate over time. Devices use BLE (and later LoRa where hardware/profile review permits) for nearby discovery and store-and-forward of already-sealed envelopes. A message can therefore move device-to-device across the temporary mesh when no relay or cellular path exists.

A stranger who receives bytes through the mesh learns only the ephemeral event alias and sealed traffic shape required for forwarding. They do **not** learn a durable fingerprint, contact card, or social edge. When two people decide they want continuity after the event, either can explicitly choose **Persist connection**: they perform the verified SC01 signed-card exchange, check the verified fingerprint/card evidence, and only then save one another as contacts. The durable relationship begins at that verified exchange; it is not inferred from mesh proximity.

This preserves a clean separation:

- event mesh presence is temporary, explicit, and aliased;
- forwarding does not make someone a contact;
- durable identity is revealed only through a verified, user-initiated card exchange.

## 2. Privacy-gated “Share My Location”

Invariant **I-4 (`reachability-not-location`)** remains constitutional. A festival mesh must not become a passive location or presence system. The only acceptable location feature is a narrow, user-initiated exception:

- the owner explicitly chooses a person or event scope and taps **Share my location once**;
- the payload is a one-shot ephemeral pin, landmark, or rendezvous note chosen or confirmed by the owner;
- it is pairwise-sealed for the selected contact or Event-PSK-sealed for the event scope;
- it carries an explicit short expiry and is never persisted, published to the graph, deposited as durable relay state, or reused as presence;
- expiry deletion is fail-closed, and the UI never derives continuous tracking or “last seen” from it.

This is not passive presence, not background location, not a published availability field, and not a graph edge. It is a bounded rendezvous artifact. If the product cannot honor those limits, the honest answer is not to ship location sharing.

## 3. Already proven vs. requiring fleet review

**Proven on Android experimental hardware today:**

- explicit BLE hosting through a foreground service with a visible Stop control;
- rotating 8-byte experimental aliases across consecutive screen-off five-minute windows;
- hardware advertising-set cutoff at wall-clock boundaries even under Deep Doze scheduler drift;
- fail-closed schedule exhaustion and radio-off cleanup;
- manual nearby scanning/contact recognition using the current proof-of-concept projection;
- SC01 chunking/pull/reassembly of fleet-owned signed identity cards and fail-closed signature/tamper verification.

**Requires fleet crypto/protocol/product review before production use:**

- Event PSK issuance, membership, revocation, epoch handling, and abuse resistance;
- ephemeral event-alias derivation and unlinkability properties;
- stranger store-and-forward threat model, replay protection, rate limits, and metadata shaping;
- any LoRa profile/regulatory/power behavior;
- “Persist connection” UX as a reviewed contact-add flow;
- whether any one-shot location artifact can satisfy I-4 without creating a location side channel;
- copy and claim-honesty review for every user-facing statement about anonymity, delivery, location, and persistence.

The proposal is deliberately narrow: a temporary event mesh can help people rendezvous and exchange sealed bytes without making proximity permanent, identity public, or location ambient.
