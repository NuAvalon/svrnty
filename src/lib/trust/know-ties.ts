// Each index stores the slot itself once per sender and place. A shared prefix
// or suffix may belong to several senders, so a hit must retain every candidate.
import { KNOW_SLOT_BYTES, knowLookupsFor, knowTieHolds } from './know-slot';
import { bindingKey as key, checkTable, checkTableFp } from './know-table';

const BIND = 16;
type Entry = { fp: string; bytes: Uint8Array; offset: number };
type Index = Map<string, Entry | Set<Entry>>;
type Table = { entries: Entry[]; peers: Set<string> };

function add(index: Index, k: string, entry: Entry) {
  const hit = index.get(k);
  if (!hit) index.set(k, entry);
  else if (hit instanceof Set) hit.add(entry);
  else index.set(k, new Set([hit, entry]));
}

function drop(index: Index, k: string, entry: Entry) {
  const hit = index.get(k);
  if (hit instanceof Set) {
    hit.delete(entry);
    if (hit.size === 0) index.delete(k);
  } else if (hit === entry) index.delete(k);
}

/** `changed` is called after a table was put in, replaced or taken out: the ties may be others now. */
export function createKnowTies(changed: () => void = () => {}) {
  const tables = new Map<string, Table>();
  const first: Index = new Map();
  const last: Index = new Map();
  const changes = new Map<string, number>();

  function removeTable(fp: string): void {
    if (takeOut(fp)) changed();
  }

  function takeOut(fp: string): boolean {
    checkTableFp(fp);
    changes.set(fp, changesOf(fp) + 1); // setTable comes through here too
    const old = tables.get(fp);
    if (!old) return false;
    for (const peer of old.peers) tables.get(peer)!.peers.delete(fp);
    for (const e of old.entries) {
      drop(first, key(e.bytes, e.offset), e);
      drop(last, key(e.bytes, e.offset + KNOW_SLOT_BYTES - BIND), e);
    }
    tables.delete(fp);
    return true;
  }

  // Whole-table replacement is the update boundary. To overwrite selected
  // places later, apply them to a private copy here before rebuilding its ties.
  function setTable(fp: string, table: Uint8Array): void {
    checkTableFp(fp);
    checkTable(table);
    const bytes = new Uint8Array(table); // Buffer.slice() could otherwise alias the caller.
    takeOut(fp);
    const entries: Entry[] = [];
    const peers = new Set<string>();
    const lookups = knowLookupsFor(fp);

    function confirm(slot: Uint8Array, candidate: Entry, lower: boolean) {
      const other = candidate.fp;
      if ((lower ? fp >= other : fp <= other) || peers.has(other)) return;
      const mate = candidate.bytes.subarray(candidate.offset, candidate.offset + KNOW_SLOT_BYTES);
      if (knowTieHolds(slot, fp, mate, other)) peers.add(other);
    }

    function probe(slot: Uint8Array, hit: Entry | Set<Entry> | undefined, lower: boolean) {
      if (hit instanceof Set) {
        for (const candidate of hit) confirm(slot, candidate, lower);
      } else if (hit) confirm(slot, hit, lower);
    }

    // Probe before publishing any of the new places. Two slots in this table
    // can never be each other's candidates. Only the changed table is scanned.
    for (let offset = 0; offset < bytes.length; offset += KNOW_SLOT_BYTES) {
      const slot = bytes.subarray(offset, offset + KNOW_SLOT_BYTES);
      const { asPresenter, asVoucher } = lookups(slot);
      probe(slot, first.get(key(asPresenter)), true);
      probe(slot, last.get(key(asVoucher)), false);
      entries.push({ fp, bytes, offset });
    }
    for (const e of entries) {
      add(first, key(bytes, e.offset), e);
      add(last, key(bytes, e.offset + KNOW_SLOT_BYTES - BIND), e);
    }
    tables.set(fp, { entries, peers });
    for (const peer of peers) tables.get(peer)!.peers.add(fp);
    changed();
  }

  // How often this person's table was put in or taken out here, also when there was none to take out. Somebody who reads a stored
  // table asks before the read and again after it: a different answer means that what was read may be old.
  function changesOf(fp: string): number {
    return changes.get(fp) ?? 0;
  }

  function tiesOf(fp: string): readonly string[] {
    checkTableFp(fp);
    return [...(tables.get(fp)?.peers ?? [])].sort();
  }

  function ties(): readonly [string, string][] {
    const result: [string, string][] = [];
    for (const fp of [...tables.keys()].sort()) {
      for (const peer of tiesOf(fp)) if (fp < peer) result.push([fp, peer]);
    }
    return result;
  }

  return { setTable, removeTable, ties, tiesOf, changesOf };
}
