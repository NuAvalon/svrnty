/**
 * Owner card methods + lenses — local-only disclosure faces.
 *
 * One identity (one fingerprint, one QR/link, one seal). A lens is a PROFILE
 * you author for a face: display name, handle, note, and which of YOUR methods
 * that face shows — "work email as Peter" vs "festival Instagram as Archie".
 * Extra methods / per-lens names are NOT on the signed identity-exchange card
 * yet (fleet schema). Glass stores intent here; Grow/share still carry the
 * signed name+key. The card you SEE is the face; the key does not change.
 */

import { loadLocalMethods } from '@/components/identity/local-methods';
import { loadOwnerRow, type OwnerRowSpec, type OwnerRowState, type OwnerWrite, readOwnerRow, saveOwnerRow } from '@/lib/identity/owner-data';
import {
  emptyOwnerCard, parseOwnerCard, SET_ASIDE_RULES, type OwnerCardBag, type OwnerLens, type OwnerLensProfile, type OwnerMethod, type OwnerMethodKind,
} from '@/lib/identity/owner-data-rows';

export { emptyOwnerCard, parseOwnerCard };
export type { OwnerCardBag, OwnerLens, OwnerLensProfile, OwnerMethod, OwnerMethodKind };

/** Resolved card face for render — never a second key. */
export type OwnerLensFace = {
  lensId: string;
  lensName: string;
  isDefault: boolean;
  displayName: string;
  handle?: string;
  note?: string;
  methods: OwnerMethod[];
};

export const OWNER_METHOD_KINDS: Array<{ kind: OwnerMethodKind; label: string }> = [
  { kind: 'email', label: 'Email' },
  { kind: 'phone', label: 'Phone' },
  { kind: 'signal', label: 'Signal' },
  { kind: 'telegram', label: 'Telegram' },
  { kind: 'instagram', label: 'Instagram' },
  { kind: 'whatsapp', label: 'WhatsApp' },
  { kind: 'site', label: 'Site' },
  { kind: 'url', label: 'Link' },
  { kind: 'custom', label: 'Custom' },
];

function nid(prefix: string) {
  return `${prefix}-${Math.random().toString(36).slice(2, 10)}`;
}

/** Merge identity email + legacy signal/site bag into the owner card. */
export function hydrateOwnerCard(
  fingerprint: string,
  email?: string,
): OwnerCardBag {
  const stored = loadOwnerCardRaw(fingerprint);
  const legacy = loadLocalMethods(fingerprint);
  const bag = stored || emptyOwnerCard();

  const ensure = (kind: OwnerMethodKind, value: string | undefined, id: string) => {
    const v = (value || '').trim();
    if (!v) return;
    const existing = bag.methods.find((m) => m.id === id || (m.kind === kind && m.value === v));
    if (existing) {
      existing.value = v;
      return;
    }
    bag.methods.push({ id, kind, value: v });
  };

  ensure('email', email, 'm-email');
  ensure('signal', legacy.signal, 'm-signal');
  ensure('site', legacy.site, 'm-site');

  if (!bag.lenses.length) {
    bag.lenses = [{ id: 'lens-everyone', name: 'Everyone', methodIds: bag.methods.map((m) => m.id) }];
    bag.defaultLensId = bag.lenses[0].id;
  }
  const everyone = bag.lenses.find((l) => l.id === bag.defaultLensId) || bag.lenses[0];
  if (everyone) {
    const have = new Set(everyone.methodIds);
    for (const m of bag.methods) {
      if (!have.has(m.id)) everyone.methodIds.push(m.id);
    }
    if (!everyone.preferredMethodId && everyone.methodIds.length) {
      everyone.preferredMethodId = everyone.methodIds[0];
    }
  }
  return bag;
}

/** The card is held sealed at rest (client-store 'owner-card' row) and in memory only while unlocked (owner-data.ts). The old plaintext key is moved in, then removed. */
export const OWNER_CARD_ROW: OwnerRowSpec<OwnerCardBag> = {
  row: 'owner-card',
  ...SET_ASIDE_RULES['owner-card'],
};

/** The stored card, or null when none is held (locked, not loaded yet, or nothing saved). A copy: hydrate may change it freely. */
function loadOwnerCardRaw(fingerprint: string): OwnerCardBag | null {
  const r = readOwnerRow(OWNER_CARD_ROW, fingerprint);
  return r.state === 'ok' ? r.value : null;
}

/** A stored card that can't be opened here (damaged, or not proven to be this owner's). Locked and still loading are not this: those end by themselves. */
export function ownerCardClosed(state: OwnerRowState): boolean {
  return state === 'unreadable' || state === 'unverified';
}

/**
 * The card for a screen that shows it or gives a lens from it. A card that can't be opened is null, never the empty card with its one lens "Everyone":
 * a person given that lens would keep it when the real card opens again.
 */
export function openOwnerCard(fingerprint: string, email?: string): OwnerCardBag | null {
  return ownerCardClosed(readOwnerRow(OWNER_CARD_ROW, fingerprint).state) ? null : hydrateOwnerCard(fingerprint, email);
}

/**
 * The card for the sheet of a new person, loaded first. 'not-loaded' = a lock came while it loaded (the session may be open again since): no sheet may be drawn from
 * that, because the empty card would stand in for the real one.
 */
export async function loadCardForSheet(fingerprint: string, email?: string): Promise<OwnerCardBag | null | 'not-loaded'> {
  await loadOwnerRow(OWNER_CARD_ROW, fingerprint);
  return readOwnerRow(OWNER_CARD_ROW, fingerprint).state === 'not-loaded' ? 'not-loaded' : openOwnerCard(fingerprint, email);
}

/** Key-order-free form of a card, to tell whether two cards are the same. */
function cardKey(bag: OwnerCardBag): string {
  const sort = (v: unknown): unknown =>
    Array.isArray(v) ? v.map(sort) : v && typeof v === 'object' ? Object.fromEntries(Object.keys(v as object).sort().map((k) => [k, sort((v as Record<string, unknown>)[k])])) : v;
  return JSON.stringify(sort(bag));
}

/**
 * Replace the stored card with `bag`. The card is edited whole, so the replace is decided against the card this copy holds now: if the stored card has changed since
 * (another tab saved), the save is refused and this copy reloads, never written over the other change (M7). Refused while locked or not loaded (M1).
 * Resolves with how it ended: 'written' only when the sealed row holds this card, 'changed-elsewhere' only for the M7 refusal, 'not-written' for everything else (the caller says so).
 */
export function saveOwnerCard(fingerprint: string, bag: OwnerCardBag): Promise<OwnerWrite> {
  const base = readOwnerRow(OWNER_CARD_ROW, fingerprint);
  if (base.state !== 'ok') {
    saveOwnerRow(OWNER_CARD_ROW, fingerprint, () => null); // refused; starts the load when unlocked
    return Promise.resolve('not-written');
  }
  const baseKey = cardKey(base.value);
  const save = saveOwnerRow(OWNER_CARD_ROW, fingerprint, (held) => (cardKey(held) === baseKey ? bag : null));
  return save.accepted ? save.written : Promise.resolve(save.stale ? 'changed-elsewhere' : 'not-written');
}

export function addOwnerMethod(
  bag: OwnerCardBag,
  kind: OwnerMethodKind,
  value = '',
  label?: string,
): OwnerCardBag {
  const method: OwnerMethod = { id: nid('m'), kind, value, label };
  const methods = [...bag.methods, method];
  const lenses = bag.lenses.map((l) =>
    l.id === bag.defaultLensId ? { ...l, methodIds: [...l.methodIds, method.id] } : l,
  );
  return { ...bag, methods, lenses };
}

export function removeOwnerMethod(bag: OwnerCardBag, id: string): OwnerCardBag {
  return {
    ...bag,
    methods: bag.methods.filter((m) => m.id !== id),
    lenses: bag.lenses.map((l) => ({
      ...l,
      methodIds: l.methodIds.filter((x) => x !== id),
      preferredMethodId: l.preferredMethodId === id ? undefined : l.preferredMethodId,
    })),
  };
}

export function updateOwnerMethod(
  bag: OwnerCardBag,
  id: string,
  patch: Partial<OwnerMethod>,
): OwnerCardBag {
  return {
    ...bag,
    methods: bag.methods.map((m) => (m.id === id ? { ...m, ...patch, id } : m)),
  };
}

export function addOwnerLens(bag: OwnerCardBag, name: string): OwnerCardBag {
  const lens: OwnerLens = { id: nid('lens'), name: name.trim() || 'New lens', methodIds: [] };
  return { ...bag, lenses: [...bag.lenses, lens] };
}

export function removeOwnerLens(bag: OwnerCardBag, id: string): OwnerCardBag {
  if (bag.lenses.length <= 1) return bag;
  const lenses = bag.lenses.filter((l) => l.id !== id);
  const defaultLensId = bag.defaultLensId === id ? lenses[0]?.id : bag.defaultLensId;
  return { ...bag, lenses, defaultLensId };
}

export function patchOwnerLens(
  bag: OwnerCardBag,
  id: string,
  patch: Partial<OwnerLens>,
): OwnerCardBag {
  return {
    ...bag,
    lenses: bag.lenses.map((l) => (l.id === id ? { ...l, ...patch, id } : l)),
  };
}

export function toggleLensMethod(bag: OwnerCardBag, lensId: string, methodId: string): OwnerCardBag {
  return {
    ...bag,
    lenses: bag.lenses.map((l) => {
      if (l.id !== lensId) return l;
      const on = l.methodIds.includes(methodId);
      const methodIds = on ? l.methodIds.filter((x) => x !== methodId) : [...l.methodIds, methodId];
      const preferredMethodId =
        l.preferredMethodId && methodIds.includes(l.preferredMethodId)
          ? l.preferredMethodId
          : methodIds[0];
      return { ...l, methodIds, preferredMethodId };
    }),
  };
}

export function setLensPreferred(bag: OwnerCardBag, lensId: string, methodId: string): OwnerCardBag {
  return {
    ...bag,
    lenses: bag.lenses.map((l) => {
      if (l.id !== lensId) return l;
      if (!l.methodIds.includes(methodId)) return l;
      return { ...l, preferredMethodId: methodId };
    }),
  };
}

export function methodsForLens(bag: OwnerCardBag, lensId?: string): OwnerMethod[] {
  const lens = bag.lenses.find((l) => l.id === lensId) || bag.lenses.find((l) => l.id === bag.defaultLensId);
  if (!lens) return [];
  const byId = new Map(bag.methods.map((m) => [m.id, m]));
  return lens.methodIds.map((id) => byId.get(id)).filter((m): m is OwnerMethod => !!m && !!m.value.trim());
}

export function patchLensProfile(
  bag: OwnerCardBag,
  id: string,
  patch: Partial<OwnerLensProfile>,
): OwnerCardBag {
  return {
    ...bag,
    lenses: bag.lenses.map((l) => {
      if (l.id !== id) return l;
      const merged = { ...(l.profile || {}), ...patch };
      const profile: OwnerLensProfile = {};
      const displayName = (merged.displayName || '').trim();
      const handle = (merged.handle || '').trim();
      const note = (merged.note || '').trim();
      if (displayName) profile.displayName = displayName;
      if (handle) profile.handle = handle;
      if (note) profile.note = note;
      return { ...l, profile: Object.keys(profile).length ? profile : undefined };
    }),
  };
}

export function ownerLensFace(
  bag: OwnerCardBag,
  lensId: string | undefined,
  fallback: { displayName?: string; handle?: string } = {},
): OwnerLensFace {
  const lens =
    bag.lenses.find((l) => l.id === lensId) ||
    bag.lenses.find((l) => l.id === bag.defaultLensId) ||
    bag.lenses[0];
  const displayName =
    (lens?.profile?.displayName || '').trim() || (fallback.displayName || '').trim();
  const handle = (lens?.profile?.handle || '').trim() || (fallback.handle || '').trim() || undefined;
  const note = (lens?.profile?.note || '').trim() || undefined;
  return {
    lensId: lens?.id || '',
    lensName: lens?.name || 'Everyone',
    isDefault: !!lens && lens.id === bag.defaultLensId,
    displayName,
    handle,
    note,
    methods: lens ? methodsForLens(bag, lens.id) : [],
  };
}

export type CardFaceMethod = {
  id?: string;
  kind: OwnerMethodKind | string;
  label: string;
  value?: string;
};

/**
 * Methods to paint on YOUR card for a face.
 * Default lens keeps the classic email / Signal / site rows (even empty) so
 * Revise still has a home. Named lenses show only what that profile includes.
 */
export function cardMethodsForFace(
  bag: OwnerCardBag,
  face: OwnerLensFace,
  fallback: { email?: string; signal?: string; site?: string } = {},
): CardFaceMethod[] {
  const fromLens: CardFaceMethod[] = face.methods.map((m) => ({
    id: m.id,
    kind: m.kind,
    label: m.kind === 'custom' ? m.label || 'Custom' : methodKindLabel(m.kind),
    value: m.value,
  }));
  if (!face.isDefault) return fromLens;

  const haveKind = new Set(fromLens.map((m) => m.kind));
  const classic: Array<{ kind: 'email' | 'signal' | 'site'; value?: string }> = [
    { kind: 'email', value: fallback.email },
    { kind: 'signal', value: fallback.signal },
    { kind: 'site', value: fallback.site },
  ];
  const extras: CardFaceMethod[] = [];
  for (const row of classic) {
    if (haveKind.has(row.kind)) continue;
    extras.push({
      kind: row.kind,
      label: methodKindLabel(row.kind),
      value: row.value,
    });
  }
  const order = ['email', 'signal', 'site'];
  return [...extras, ...fromLens].sort((a, b) => {
    const ai = order.indexOf(String(a.kind));
    const bi = order.indexOf(String(b.kind));
    return (ai === -1 ? 50 : ai) - (bi === -1 ? 50 : bi);
  });
}

export function preferredMethod(bag: OwnerCardBag, lensId?: string): OwnerMethod | undefined {
  const lens = bag.lenses.find((l) => l.id === lensId) || bag.lenses.find((l) => l.id === bag.defaultLensId);
  if (!lens?.preferredMethodId) return methodsForLens(bag, lens?.id)[0];
  return bag.methods.find((m) => m.id === lens.preferredMethodId);
}

/** Match a lens by group name (owner-authored) — local intent, not a roster. */
export function lensForGroupName(bag: OwnerCardBag, groupName?: string | null): OwnerLens | undefined {
  const want = (groupName || '').trim().toLowerCase();
  if (!want) return bag.lenses.find((l) => l.id === bag.defaultLensId);
  return (
    bag.lenses.find((l) => l.name.trim().toLowerCase() === want) ||
    bag.lenses.find((l) => l.id === bag.defaultLensId)
  );
}

export function methodKindLabel(kind: OwnerMethodKind): string {
  return OWNER_METHOD_KINDS.find((k) => k.kind === kind)?.label || kind;
}
