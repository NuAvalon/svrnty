// src/lib/headless/mailbox-place-file.test.ts
// A headless poll keeps its place from one process to the next, so letters that stay can't keep the ones behind them from being read.
// Every poll here gets a new memory over the same folder: that is what a new process is. A letter costs one second, so a round takes 20.
// That the relay and not the depositor names a letter is pinned in envelope-id-relay-assigned.test.ts.
// Run: npx tsx --test src/lib/headless/mailbox-place-file.test.ts

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { copyFileSync, existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, statSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { NOTE_WIRE_TYPE } from '@/lib/messaging/domains';
import { deriveMailboxId } from '@/lib/relay/mailbox-auth';
import { POLL_PAGE_ROWS } from '@/lib/relay/mailbox-store';
import { consumeInboundContactUpdates, type ConsumeDeps } from '@/lib/sync/consume-mailbox';
import type { WalkMemory } from '@/lib/sync/mailbox-walk';
import { cliTestEnv } from './cli-test-env';
import { fileWalkMemory, mailboxPlaceFile, type PlaceFault } from './mailbox-place-file';

const RELAY = 'http://relay.test/api/relay';
const FP = 'F'.repeat(40);
const MBX = deriveMailboxId(FP);
const NOW = '2026-12-28T12:00:00.000Z';
type Env = { envelope_id: string; blob: string };
/** `s…` stays for a later try, `n…` is a note that opens, `h…` stays until `ready` is set. */
const letters = (kind: string, from: number, to: number): Env[] => Array.from({ length: to - from + 1 }, (_, i) => ({ envelope_id: `${kind}${from + i}`, blob: `${kind}${from + i}` }));

function world(box: Env[]) {
  const dir = mkdtempSync(join(tmpdir(), 'place-'));
  const w = {
    dir, box, ready: false, asked: [] as string[], notes: [] as string[], seen: [] as string[], faults: [] as PlaceFault[], cost: 1000,
    file: (relay = RELAY) => join(dir, mailboxPlaceFile(relay, MBX)),
    end: () => rmSync(dir, { recursive: true, force: true }),
    poll: async (over: { relay?: string; memory?: WalkMemory | null } = {}) => {
      let t = 0;
      const relay = over.relay ?? RELAY;
      const memory = over.memory === undefined ? fileWalkMemory(dir, relay, (f) => w.faults.push(f)) : over.memory;
      const fetchImpl = (async (url: string, init?: RequestInit) => {
        const u = new URL(String(url));
        if (u.pathname.endsWith('/queue')) {
          const after = u.searchParams.get('after') ?? '';
          w.asked.push(after);
          const at = w.box.findIndex((e) => e.envelope_id === after); // a place the relay doesn't hold = from the start
          return new Response(JSON.stringify(w.box.slice(at + 1, at + 1 + POLL_PAGE_ROWS)));
        }
        const ids = (JSON.parse(String(init?.body)) as { envelope_ids: string[] }).envelope_ids;
        w.box = w.box.filter((e) => !ids.includes(e.envelope_id));
        return new Response('{}');
      }) as unknown as typeof fetch;
      const deps: ConsumeDeps = {
        owner: { fingerprint: FP, publicKeyArmored: '', privateKeyArmored: 'not a key', passphrase: 'x' },
        decrypt: async () => null, store: { lookup: async () => null, persist: async () => {} }, relayBase: relay, now: () => NOW, fetchImpl,
        // Signing needs a key: the blinded road's signers stand in, on this mailbox. Every verdict is "accepted", so nothing of that road decides here.
        v2: { mailboxId: MBX, signPoll: async () => ({}), signAck: async () => ({}), verdictOf: () => ({ kind: 'accepted' }), takeCounts: () => ({}), attribution: { note: () => {}, settle: () => [] } },
        note: {
          verify: async (blob) => {
            t += w.cost;
            w.seen.push(blob);
            const opens = blob[0] === 'n' || (blob[0] === 'h' && w.ready);
            return opens ? ({ type: NOTE_WIRE_TYPE, note_id: blob, thread_id: 't', from_fingerprint: 'ab'.repeat(20), sent_at: NOW, body: 'x', participant_kind: 'human' } as never) : null;
          },
          accept: async (n) => {
            w.notes.push(n.note_id);
            return { note_id: n.note_id, thread_id: 't', from_fingerprint: 'ab'.repeat(20) } as never;
          },
        },
        lens: { verify: async (blob: string) => new TextEncoder().encode(blob), accept: async () => ({ held: true }) } as never,
        walk: { clock: () => t, ...(memory ? { memory } : {}) },
      };
      return consumeInboundContactUpdates(deps);
    },
  };
  return w;
}
const until = async (max: number, done: () => boolean, step: () => Promise<unknown>): Promise<number> => {
  for (let i = 1; i <= max; i++) {
    await step();
    if (done()) return i;
  }
  return -1;
};

test('T1 a pile that stays, a good letter behind it, a new process at every poll: it arrives; without the file it never does', async () => {
  const bare = world([...letters('s', 1, 300), ...letters('n', 1, 1)]);
  const w = world([...letters('s', 1, 300), ...letters('n', 1, 1)]);
  try {
    assert.equal(await until(60, () => bare.notes.length > 0, () => bare.poll({ memory: null })), -1, 'control: with no place kept the pile wins');
    const polls = await until(60, () => w.notes.length > 0, () => w.poll());
    assert.ok(polls > 1 && polls <= 31, `arrived in poll ${polls}`);
    assert.deepEqual(w.faults, []);
    assert.equal(w.box.length, 300, 'nothing that stays was acked');
  } finally {
    bare.end();
    w.end();
  }
});

test('T2 older letters that can be opened later get their turn, at the front of a pile and in the middle of it', async () => {
  const w = world([...letters('h', 1, 1), ...letters('s', 1, 150), ...letters('h', 2, 2), ...letters('s', 151, 300)]);
  try {
    const tail = () => (existsSync(w.file()) ? (JSON.parse(readFileSync(w.file(), 'utf8')) as { tail: string }).tail : '');
    assert.notEqual(await until(60, () => Number(tail().replace(/^s/, '')) > 200, () => w.poll()), -1, 'control: the new letters are read past both, only the lap can meet them again');
    assert.deepEqual(w.notes, []);
    w.ready = true;
    const polls = await until(80, () => w.notes.includes('h1') && w.notes.includes('h2'), () => w.poll());
    assert.notEqual(polls, -1);
  } finally {
    w.end();
  }
});

test('T3 five more letters that stay at every poll: a good letter behind the first pile and an old one in front of it both get through', async () => {
  const w = world([...letters('h', 1, 1), ...letters('s', 1, 200), ...letters('n', 1, 1)]);
  let next = 201;
  const step = async () => {
    await w.poll();
    w.box.push(...letters('s', next, next + 4));
    next += 5;
    if (next > 230) w.ready = true;
  };
  try {
    assert.notEqual(await until(200, () => w.notes.includes('n1') && w.notes.includes('h1'), step), -1);
  } finally {
    w.end();
  }
});

test('T4 a crash after the acks and before the write: the old place comes back, letters are seen again and none is skipped', async () => {
  const mixed = Array.from({ length: 150 }, (_, i) => [...letters('n', i, i), ...letters('s', i, i)]).flat();
  const w = world(mixed);
  const kept = join(w.dir, 'kept');
  try {
    let crashes = 0;
    const polls = await until(200, () => w.notes.length === 150, async () => {
      const had = existsSync(w.file());
      if (had) copyFileSync(w.file(), kept);
      await w.poll();
      if (had && crashes < 4) {
        copyFileSync(kept, w.file()); // as if this poll had died before its write
        // and the letter it stood on was acked by that poll
        const tail = (JSON.parse(readFileSync(kept, 'utf8')) as { tail: string }).tail;
        w.box = w.box.filter((e) => e.envelope_id !== tail);
        crashes++;
      }
    });
    assert.notEqual(polls, -1);
    assert.equal(crashes, 4, 'control: the crashes happened');
    assert.equal(new Set(w.notes).size, 150);
  } finally {
    w.end();
  }
});

test('T5 an odd file is said once, without an id, and the poll begins at the front; a missing one is not said', async () => {
  const good = { v: 1, relay: RELAY, mailbox: MBX, tail: 's9', lap: '', lapNo: 1, lapFirst: false };
  const text = (o: object) => (p: string) => writeFileSync(p, JSON.stringify({ ...good, ...o }));
  const cases: Array<[string, (p: string) => void, PlaceFault[], string]> = [
    ['control: a good file is used', text({}), [], 's9'],
    ['missing', () => {}, [], ''],
    ['empty', (p) => writeFileSync(p, ''), ['odd'], ''],
    ['cut off', (p) => writeFileSync(p, JSON.stringify(good).slice(0, 40)), ['odd'], ''],
    ['null', (p) => writeFileSync(p, 'null'), ['odd'], ''],
    ['another version', text({ v: 2 }), ['odd'], ''],
    ['another relay', text({ relay: 'http://other.test/api/relay' }), ['odd'], ''],
    ['another mailbox', text({ mailbox: 'mbx_other' }), ['odd'], ''],
    ['no tail', text({ tail: '' }), ['odd'], ''],
    ['a tail that can\'t go into a request', text({ tail: '\ud800' }), ['odd'], ''],
    ['a tail that is too long', text({ tail: 'x'.repeat(201) }), ['odd'], ''],
    ['a tail that is a number', text({ tail: 9 }), ['odd'], ''],
    ['a lap that can\'t go into a request', text({ lap: '\ud800', lapFirst: true }), ['odd'], ''],
    ['lap number 0', text({ lapNo: 0 }), ['odd'], ''],
    ['lap number 1.5', text({ lapNo: 1.5 }), ['odd'], ''],
    ['a turn that is a word', text({ lapFirst: 'false' }), ['odd'], ''],
    ['too big', (p) => writeFileSync(p, JSON.stringify(good) + ' '.repeat(9000)), ['odd'], ''],
    ['a pipe', (p) => { execFileSync('mkfifo', [p], { env: cliTestEnv() }); }, ['odd'], ''],
    ['a link', (p) => { writeFileSync(`${p}.real`, JSON.stringify(good)); symlinkSync(`${p}.real`, p); }, ['unreadable'], ''],
  ];
  for (const [name, make, faults, first] of cases) {
    const w = world([...letters('s', 1, 100)]);
    try {
      make(w.file());
      const s = await w.poll();
      assert.equal(w.asked[0], first, name);
      assert.deepEqual(w.faults, faults, name);
      assert.ok(s.polled > 0, name);
      const now = JSON.parse(readFileSync(w.file(), 'utf8')) as { tail: string };
      assert.match(now.tail, /^s\d+$/, `${name}: the poll left a good file`);
    } finally {
      w.end();
    }
  }
});

test('T6 two relays have two places, and neither moves the other', async () => {
  const w = world([...letters('s', 1, 100)]);
  try {
    await w.poll();
    const one = readFileSync(w.file(), 'utf8');
    w.asked.length = 0;
    await w.poll({ relay: 'http://two.test/api/relay' });
    assert.equal(w.asked[0], '', 'the second relay is read from its front');
    assert.equal(readFileSync(w.file(), 'utf8'), one);
    assert.equal(readdirSync(w.dir).length, 2);
    assert.deepEqual(w.faults, []);
  } finally {
    w.end();
  }
});

test('T7 a round that saw the whole mailbox leaves no file, also when letters stay', async () => {
  const w = world([...letters('s', 1, 60)]); // two pages: a place is written after the first
  w.cost = 1;
  let writes = 0;
  const memory = fileWalkMemory(w.dir, RELAY);
  const counting: WalkMemory = { open: (id) => { const o = memory.open(id); return { ...o, save: (p) => { o.save(p); if (existsSync(w.file())) writes++; } }; } };
  try {
    await w.poll({ memory: counting });
    assert.ok(writes > 0, 'control: a place was written on the way');
    assert.equal(w.box.length, 60);
    assert.deepEqual(readdirSync(w.dir), []);
    w.box = [...letters('s', 1, 100)];
    w.cost = 1000;
    await w.poll();
    assert.ok(existsSync(w.file()), 'control: a mailbox that doesn\'t fit');
    w.box = [];
    w.cost = 1;
    for (let i = 0; i < 3; i++) await w.poll();
    assert.deepEqual(readdirSync(w.dir), [], 'the mailbox emptied');
    assert.deepEqual(w.faults, []);
  } finally {
    w.end();
  }
});

test('T8 a valid file with a wrong place, the last letter of the mailbox: every letter before it is still read', async () => {
  const w = world([...letters('n', 1, 120), ...letters('s', 1, 1)]);
  try {
    writeFileSync(w.file(), JSON.stringify({ v: 1, relay: RELAY, mailbox: MBX, tail: 's1', lap: '', lapNo: 1, lapFirst: false }));
    assert.notEqual(await until(40, () => w.notes.length === 120, () => w.poll()), -1);
    assert.deepEqual(w.box.map((e) => e.envelope_id), ['s1']);
  } finally {
    w.end();
  }
});

test('T9 a write or a removal that fails is said once and ends nothing: the letters of the round are read and acked', async () => {
  const w = world([...letters('n', 1, 5), ...letters('s', 1, 200)]);
  try {
    mkdirSync(`${w.file()}.tmp.${process.pid}`); // the temp file can't be made
    await w.poll();
    assert.deepEqual(w.faults, ['not written']);
    assert.equal(w.notes.length, 5);
    assert.equal(w.box.length, 200);
    assert.equal(existsSync(w.file()), false);
  } finally {
    w.end();
  }
  const d = world([...letters('n', 1, 5)]);
  try {
    mkdirSync(d.file());
    await d.poll();
    assert.deepEqual(d.faults, ['odd', 'not removed']);
    assert.equal(d.box.length, 0);
  } finally {
    d.end();
  }
});

test('T10 the file: 0600, the relay\'s ids and counters, nothing else; a report that throws ends nothing', async () => {
  const w = world([...letters('s', 1, 100)]);
  try {
    await w.poll();
    assert.equal(statSync(w.file()).mode & 0o777, 0o600);
    const o = JSON.parse(readFileSync(w.file(), 'utf8')) as Record<string, unknown>;
    assert.deepEqual(Object.keys(o).sort(), ['lap', 'lapFirst', 'lapNo', 'mailbox', 'relay', 'tail', 'v']);
    assert.deepEqual([o.v, o.relay, o.mailbox], [1, RELAY, MBX]);
    writeFileSync(w.file(), 'odd');
    await w.poll({ memory: fileWalkMemory(w.dir, RELAY, () => { throw new Error('no report'); }) });
    assert.match(readFileSync(w.file(), 'utf8'), /"tail":"s/);
  } finally {
    w.end();
  }
});

test('T12 places that carry something of the blinded mailbox are not kept', async () => {
  const w = world([]);
  try {
    const plain = { tail: 'a', lap: '', lapNo: 1, lapFirst: false, carried: new Map(), misdated: new Map(), passKey: '' };
    const open = () => fileWalkMemory(w.dir, RELAY).open(MBX);
    for (const more of [{ passKey: 'k' }, { carried: new Map([['a', { id: 'a', bytes: 1, lap: 1 }]]) }, { misdated: new Map([['a', { passId: 'p', lap: 1 }]]) }]) {
      open().save(plain);
      assert.equal(open().places?.tail, 'a', 'control: plain places are kept');
      open().save({ ...plain, ...more });
      assert.deepEqual(readdirSync(w.dir), []);
    }
    assert.equal(open().rest, null);
    assert.equal(open().undecided.size, 0);
  } finally {
    w.end();
  }
});

test('T11 the agents\' poll command keeps its place in the agent\'s own folder and says a fault on stderr', () => {
  const comm = readFileSync(join(__dirname, '../../../scripts/devin-comm.ts'), 'utf8');
  assert.equal((comm.match(/\bmailboxPlaceDir: DIR,/g) ?? []).length, 1);
  assert.equal((comm.match(/\bonPlaceFault: sayPlaceFault,/g) ?? []).length, 1);
  assert.match(comm, /const sayPlaceFault = \(fault: PlaceFault\): void => console\.error\(/);
  const client = readFileSync(join(__dirname, 'headless-client.ts'), 'utf8');
  assert.match(client, /walk: opts\.mailboxPlaceDir \? \{ memory: fileWalkMemory\(opts\.mailboxPlaceDir, opts\.relayBase \?\? '\/api\/relay', opts\.onPlaceFault\) \} : undefined,/);
});
