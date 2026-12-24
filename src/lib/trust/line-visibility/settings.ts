import type { ContactRelation, VisibilityLevel, VisibilitySettings } from './types';

export interface OwnerVisibilitySettings extends VisibilitySettings {
  setKnowVisible(visible: boolean): void;
  isKnowVisible(): boolean;
  setDefaultTrustLevel(level: VisibilityLevel): void;
  getDefaultTrustLevel(): VisibilityLevel;
  setLevelFor(peer: string, level: VisibilityLevel): void;
  effectiveLevelFor(contact: ContactRelation, consentRecorded?: boolean): VisibilityLevel;
  setExcluded(fp: string, excluded: boolean): void;
  hideBondFromPerson(bondPeer: string, viewerFp: string): void;
  unhideBondFromPerson(bondPeer: string, viewerFp: string): void;
  hideBondFromGroup(bondPeer: string, groupName: string): void;
  unhideBondFromGroup(bondPeer: string, groupName: string): void;
  setGroup(name: string, members: string[]): void;
  deleteGroup(name: string): void;
  hideContactInKnowFromPerson(contactFp: string, viewerFp: string): void;
  hideContactInKnowFromGroup(contactFp: string, groupName: string): void;
  isContactHiddenInKnowFrom(contactFp: string, viewerFp: string): boolean;
}

const dedupe = (xs: Iterable<string>) => [...new Set(xs)].sort();

/** In-memory owner settings. The store is deliberately local-only; backup holders can derive line values while a backup
 *  is held, so persistence is a caller-side sealing decision. */
export function createVisibilitySettings(initial?: Partial<{
  knowVisible: boolean;
  defaultTrustLevel: VisibilityLevel;
  levels: Record<string, VisibilityLevel>;
  excluded: string[];
}>): OwnerVisibilitySettings {
  let knowVisible = initial?.knowVisible ?? true; // default: Know comparison is on
  let defaultTrustLevel = initial?.defaultTrustLevel ?? 'know-trust'; // default: one shared edge is enough
  const levels = new Map<string, VisibilityLevel>(Object.entries(initial?.levels ?? {}));
  const excludedPeople = new Set(initial?.excluded ?? []);
  const groupMembers = new Map<string, Set<string>>();
  const hiddenPeople = new Map<string, Set<string>>();
  const hiddenGroups = new Map<string, Set<string>>();
  const knowHiddenPeople = new Map<string, Set<string>>();
  const knowHiddenGroups = new Map<string, Set<string>>();
  const put = (m: Map<string, Set<string>>, k: string, v: string) => {
    const cur = m.get(k) ?? new Set<string>();
    cur.add(v);
    m.set(k, cur);
  };
  const del = (m: Map<string, Set<string>>, k: string, v: string) => {
    const cur = m.get(k);
    if (!cur) return;
    cur.delete(v);
    if (cur.size === 0) m.delete(k);
  };
  const expandGroups = (names: Iterable<string>) => {
    const out: string[] = [];
    for (const name of names) out.push(...(groupMembers.get(name) ?? []));
    return out;
  };

  return {
    setKnowVisible(visible) { knowVisible = visible === true; },
    isKnowVisible() { return knowVisible; },
    setDefaultTrustLevel(level) { defaultTrustLevel = level; },
    getDefaultTrustLevel() { return defaultTrustLevel; },
    setLevelFor(peer, level) { levels.set(peer, level); },
    levelFor(peer) { return levels.get(peer) ?? defaultTrustLevel; },
    effectiveLevelFor(contact, consentRecorded = false) {
      // Unlinked contacts are always private; hand-added contacts also need recorded consent.
      if (!contact.linked) return 'private';
      if (contact.handAdded && !consentRecorded) return 'private';
      return levels.get(contact.fp) ?? defaultTrustLevel;
    },
    setExcluded(fp, excluded) {
      if (excluded) excludedPeople.add(fp);
      else excludedPeople.delete(fp);
    },
    excluded(fp) { return excludedPeople.has(fp); },
    hideBondFromPerson(bondPeer, viewerFp) { put(hiddenPeople, bondPeer, viewerFp); },
    unhideBondFromPerson(bondPeer, viewerFp) { del(hiddenPeople, bondPeer, viewerFp); },
    hideBondFromGroup(bondPeer, groupName) { put(hiddenGroups, bondPeer, groupName); },
    unhideBondFromGroup(bondPeer, groupName) { del(hiddenGroups, bondPeer, groupName); },
    hiddenFrom(bondPeer) {
      return dedupe([
        ...(hiddenPeople.get(bondPeer) ?? []),
        ...expandGroups(hiddenGroups.get(bondPeer) ?? []),
      ]);
    },
    setGroup(name, members) { groupMembers.set(name, new Set(members)); },
    deleteGroup(name) {
      // Deleting a group must never silently un-hide: every member hidden through it becomes a direct hide first.
      const members = groupMembers.get(name);
      if (members) {
        const promote = (groups: Map<string, Set<string>>, direct: Map<string, Set<string>>) => {
          for (const [key, names] of groups) {
            if (!names.has(name)) continue;
            for (const member of members) put(direct, key, member);
            names.delete(name);
            if (names.size === 0) groups.delete(key);
          }
        };
        promote(hiddenGroups, hiddenPeople);
        promote(knowHiddenGroups, knowHiddenPeople);
      }
      groupMembers.delete(name);
    },
    groups() {
      return [...groupMembers.entries()].map(([name, members]) => ({ name, members: dedupe(members) }));
    },
    hideContactInKnowFromPerson(contactFp, viewerFp) { put(knowHiddenPeople, contactFp, viewerFp); },
    hideContactInKnowFromGroup(contactFp, groupName) { put(knowHiddenGroups, contactFp, groupName); },
    isContactHiddenInKnowFrom(contactFp, viewerFp) {
      if ((knowHiddenPeople.get(contactFp) ?? new Set()).has(viewerFp)) return true;
      for (const groupName of knowHiddenGroups.get(contactFp) ?? []) {
        if ((groupMembers.get(groupName) ?? new Set()).has(viewerFp)) return true;
      }
      return false;
    },
  };
}
