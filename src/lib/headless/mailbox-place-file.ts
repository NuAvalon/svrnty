// src/lib/headless/mailbox-place-file.ts
// Where a headless poll stands in a mailbox that doesn't fit in one, kept from one process to the next. The walk (mailbox-walk.ts) has two places,
// so letters that stay can't keep the ones behind them from being read. In the browser they live in memory; here every poll is a new process.
//
// One small file per relay and mailbox in the agent dir, 0600, no backup. It holds the relay's letter ids and two counters, never anything from a letter.
//
// A wrong, old or missing place can't lose a letter: nothing is acked or dropped because of a place, and the slow lap goes from the start of the
// mailbox to `tail` whatever `tail` says. So every fault here ends in "start at the front", never in an error: the walk writes right behind its acks.
//
// What open() gives, field by field:
//   places     kept in the file: tail, lap, lapNo, lapFirst.
//   carried, misdated, passKey   belong to the blinded mailbox (v2), which a headless client doesn't read: always empty here. Places that carry any are not kept.
//   rest       always null. Its waits run on the clock of one process. Every saveRest, with a value or null, means the round was complete: the file goes.
//   undecided  new and empty in every round: only v2 letters are ever put in it.
import { closeSync, constants, fstatSync, openSync, readFileSync, unlinkSync } from 'node:fs';
import { join } from 'node:path';
import { bytesToHex } from '@noble/hashes/utils.js';
import { sha256 } from '@noble/hashes/sha2.js';
import { placeParam } from '@/lib/sync/consume-mailbox';
import type { WalkMemory, WalkPlaces } from '@/lib/sync/mailbox-walk';
import { writeFileAtomic } from './atomic-file';

/** Said once per poll and kind, without any id. A missing file is the normal case and is not said. */
export type PlaceFault = 'unreadable' | 'odd' | 'not written' | 'not removed';

const MAX_BYTES = 8192; // two ids of at most 200 characters, a relay's address, a mailbox id

export const mailboxPlaceFile = (relayBase: string, mailboxId: string): string =>
  `mailbox-place-${bytesToHex(sha256(new TextEncoder().encode(JSON.stringify([relayBase, mailboxId])))).slice(0, 32)}.json`;

/** The places in a file's text, or null when it isn't one of ours for this relay and mailbox. */
function parsePlaces(text: string, relayBase: string, mailboxId: string): WalkPlaces | null {
  let raw: unknown;
  try {
    raw = JSON.parse(text);
  } catch {
    return null;
  }
  if (raw === null || typeof raw !== 'object') return null;
  const { v, relay, mailbox, tail, lap, lapNo, lapFirst } = raw as Record<string, unknown>;
  if (v !== 1 || relay !== relayBase || mailbox !== mailboxId) return null;
  if (typeof tail !== 'string' || placeParam(tail) === null) return null; // the ids are the relay's: checked again before one goes into a request
  if (typeof lap !== 'string' || (lap !== '' && placeParam(lap) === null)) return null;
  if (typeof lapNo !== 'number' || !Number.isSafeInteger(lapNo) || lapNo < 1 || typeof lapFirst !== 'boolean') return null;
  return { tail, lap, lapNo, lapFirst, carried: new Map(), misdated: new Map(), passKey: '' };
}

export function fileWalkMemory(dir: string, relayBase: string, onFault: (fault: PlaceFault) => void = () => {}): WalkMemory {
  const said = new Set<PlaceFault>();
  const fault = (f: PlaceFault) => {
    if (said.has(f)) return;
    said.add(f);
    try {
      onFault(f);
    } catch {
      /* a report that fails must not end the poll */
    }
  };
  const read = (path: string, mailboxId: string): WalkPlaces | null => {
    let text: string;
    try {
      const fd = openSync(path, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK); // a link or a pipe is not our file, and must not hang the poll
      try {
        const st = fstatSync(fd);
        if (!st.isFile() || st.size > MAX_BYTES) {
          fault('odd');
          return null;
        }
        text = readFileSync(fd, 'utf8');
      } finally {
        closeSync(fd);
      }
    } catch (e) {
      if ((e as NodeJS.ErrnoException).code !== 'ENOENT') fault('unreadable');
      return null;
    }
    const places = parsePlaces(text, relayBase, mailboxId);
    if (!places) fault('odd');
    return places;
  };
  const remove = (path: string) => {
    try {
      unlinkSync(path);
    } catch (e) {
      if ((e as NodeJS.ErrnoException).code !== 'ENOENT') fault('not removed');
    }
  };
  return {
    open: (mailboxId) => {
      const path = join(dir, mailboxPlaceFile(relayBase, mailboxId));
      return {
        places: read(path, mailboxId),
        rest: null,
        undecided: new Set(),
        save: (p) => {
          if (!p || p.passKey !== '' || p.carried.size > 0 || p.misdated.size > 0) return remove(path);
          try {
            writeFileAtomic(path, JSON.stringify({ v: 1, relay: relayBase, mailbox: mailboxId, tail: p.tail, lap: p.lap, lapNo: p.lapNo, lapFirst: p.lapFirst }), { backup: false, durable: false }); // written after every page, and an old place loses nothing
          } catch {
            fault('not written');
          }
        },
        saveRest: () => remove(path),
      };
    },
  };
}
