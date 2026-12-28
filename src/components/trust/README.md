# Trust-phase visual map

Render-glass for CURSOR_QUEUE item 1: pending (one-way) trust must be unmistakable from mutual.

## What this is
`trustPhaseVisual()` is the **one** phase→paint map. Galaxy nodes, address-book chips, and the contact badge all read it. Trust phase is **read** from `livingEdgeStatus(edge).trust` (fleet, shipped). This folder does not recompute trust, does not touch `src/lib/trust/`, and does not change the seal.

## Map
| `livingEdgeStatus.trust` | bond-state | paint | label |
|---|---|---|---|
| `none` | `known` | dim outline, no fill | Known |
| `outbound` | `trust-sent` | same hex as mutual, no white core; its line to the center is white and **dashed** (solid white = mutual only) | Trusted (your own trust, one-way) |
| `inbound` | `trust-received` | never produced: `bondStateOf` folds it into `known` | Known (one-way trust is never shown; I-F, Peter #172742) |
| `mutual` | `mutual` | solid fill + **white core** (the only lit bond) | Mutual |
| blocked | `blocked` | muted / struck | Blocked |

**Since #593 (affirm wire removed) the `inbound` and `mutual` rows are not producible in-app:** `livingEdgeStatus` never returns `inbound` (pinned by `src/lib/trust/living-edge-no-inbound.test.ts`, Flint #888) and no longer returns `mutual` from a device bit (`trust-phase-visual.ts`, PSI #588 re-grounds it). So the sample galaxy has no white light and no "Mutual" label; every trusted contact reads **Trusted**. Do not write a spec from the `inbound` / `mutual` rows until #588 lands.

Verify (`ownerHasVerified`) is an ember **on** the bond — orthogonal, never a promotion to mutual/white.

Intro `connection === 'pending'` is a separate axis (`Pending intro`, gold short-dash). It does not reuse `trust-sent`.

## Files
- `trust-phase-visual.ts` — the map
- `trust-phase-visual.test.ts` — white IFF mutual, multi-channel pending≠mutual, verify overlay, intro≠trust-sent, consumer-import lock

Wired consumers: `TrustMap.tsx` (live SVG Galaxy), `TrustMapGalaxy.tsx` (canvas, same map), `MasterAddressBookList.tsx`, `ContactManagement.tsx` (badge / icon). `recordToContact` now forwards `trusted` / `mutual` / `verification` so the book can see reciprocity the way Galaxy already could.

## Not touched
`livingEdgeStatus`, `trust-recipe`, layout radii, seal generator, CODEOWNERS paths.

## Ask
1. Peter-sees-it gate (post-#593): Alan and Ada (samples) must both read **Trusted** at a glance, with **no white light** anywhere in the sample galaxy. Pinned by `e2e/trust-visual-one-way-honest.spec.ts`.
2. Fleet: optional CI step `tsx --test src/components/trust/trust-phase-visual.test.ts` (workflows are CODEOWNERS — not edited here).
