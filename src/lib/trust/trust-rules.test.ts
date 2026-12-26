import assert from 'node:assert/strict';
import test from 'node:test';
import {
  checkedChanged, cut, isLit, receive, restored, takeBack, tap, type TrustResult, type TrustState,
} from './trust-rules';

type Field = NonNullable<TrustState['got']>;
const blank: TrustState = { g: 0, share: null, litWith: null, mine: null, theirs: null, got: null };
const share = new Uint8Array(32).fill(1);
const peer = new Uint8Array(32).fill(2);
const changed = new Uint8Array(32).fill(3);
const mine = new Uint8Array(16).fill(4);
const theirs = new Uint8Array(16).fill(5);
const field: Field = { g: 0, share: peer, half: new Uint8Array(32), own: null, echo: null };
const tapped = { ...blank, share };
const lit = { ...tapped, got: field, litWith: { share: peer, own: null } };
const fits = () => true;
const misses = () => false;

test('unchecked and repeated taps do nothing, a first checked tap sends', () => {
  for (const state of [blank, tapped, lit]) {
    assert.deepEqual(tap(state, changed, fits, false), { state, send: false, bond: 'none' });
  }
  assert.deepEqual(tap(lit, changed, fits, true), { state: lit, send: false, bond: 'none' });
  assert.deepEqual(tap(blank, share, fits, true), { state: tapped, send: true, bond: 'none' });
});

// Buffer.slice returns a view, so a Buffer shows whether the bytes were really copied.
for (const [name, make] of [
  ['a Uint8Array', (size: number, value: number) => new Uint8Array(size).fill(value)],
  ['a Buffer', (size: number, value: number) => Buffer.alloc(size, value)],
] as const) {
  test(`a tap and a restore keep their bytes when the caller wipes ${name}`, () => {
    const freshShare = make(32, 1);
    const afterTap = tap(blank, freshShare, misses, true).state;
    freshShare.fill(0);
    assert.deepEqual([...afterTap.share!], [...share]);
    const freshNumber = make(16, 4);
    const afterRestore = restored(lit, freshNumber).state;
    freshNumber.fill(0);
    assert.deepEqual([...afterRestore.mine!], [...mine]);
  });
}

for (const event of ['tap', 'new check']) {
  test(`a letter first lights on my ${event}, then a peer withdrawal and new tap break it`, () => {
    const first = event === 'tap';
    const waiting = receive(first ? blank : tapped, field, fits, first);
    assert.equal(waiting.bond, 'none');
    assert.equal(waiting.state.litWith, null);
    const result = first ? tap(waiting.state, share, fits, true) : checkedChanged(waiting.state, fits, true);
    assert.deepEqual(result, { state: lit, send: true, bond: 'new' });
    const dark = receive(result.state, { ...field, share: changed }, misses, true);
    assert.deepEqual(dark.state.litWith, lit.litWith);
    assert.equal(dark.bond, 'none');
    assert.equal(dark.send, false);
    const again = { ...field, share: changed };
    assert.deepEqual(receive(dark.state, again, fits, true), {
      state: { ...blank, g: 1, got: again }, send: true, bond: 'end',
    });
  });
}

test('a pause keeps the bond and a matching check or repeated letter does not replace it', () => {
  const result = receive(tapped, field, fits, true);
  assert.deepEqual(result, { state: lit, send: false, bond: 'new' });
  const paused = checkedChanged(lit, fits, false);
  assert.deepEqual(paused, { state: lit, send: true, bond: 'none' });
  assert.equal(isLit(paused.state, true, false), false);
  assert.deepEqual(checkedChanged(paused.state, fits, true), paused);
  assert.deepEqual(receive(lit, { ...field, share: peer.slice() }, fits, true), { state: lit, send: false, bond: 'none' });
  assert.equal(receive(lit, { ...field, share: changed }, fits, false).bond, 'end');
});

test('withdrawing a standing tap sends and only advances a tap that lit', () => {
  assert.deepEqual(takeBack({ ...tapped, g: 7 }), { state: { ...blank, g: 7 }, send: true, bond: 'none' });
  assert.deepEqual(takeBack(lit), { state: { ...blank, got: field, g: 1 }, send: true, bond: 'end' });
});

test('a cut clears the tap, light and received field but keeps the counter and restore numbers', () => {
  for (const state of [lit, tapped]) {
    assert.deepEqual(cut({ ...state, g: 9, mine, theirs }), {
      state: { ...blank, g: 9, mine, theirs }, send: false, bond: state.litWith ? 'end' : 'none',
    });
  }
});

test('only changed restore numbers need an echo and a changed peer number permits a new bond', () => {
  for (const bytes of [peer, changed]) {
    const fresh = { ...field, own: theirs, share: bytes };
    const result = receive(lit, fresh, fits, true);
    assert.deepEqual(result, {
      state: { ...lit, got: fresh, theirs, litWith: { share: bytes, own: theirs } },
      send: true, bond: 'new',
    });
    const repeated = receive(result.state, { ...fresh, own: theirs.slice() }, fits, true);
    assert.deepEqual(repeated, { state: result.state, send: false, bond: 'none' });
    assert.equal(receive(result.state, field, fits, true).send, true);
  }
});

test('restore loses got and takes the peer number before refusing a break without the echo', () => {
  const result = restored(lit, mine);
  const state = { ...lit, mine, got: null };
  assert.deepEqual(result, { state, send: true, bond: 'none' });
  const old = { ...field, g: 4, own: theirs };
  const seen = { ...state, theirs };
  for (const echo of [null, theirs]) {
    assert.deepEqual(receive(state, { ...old, echo }, () => assert.fail(), true),
      { state: seen, send: true, bond: 'none' });
  }
  assert.deepEqual(receive(seen, old, fits, true), { state: seen, send: false, bond: 'none' });
  const answer = { ...old, echo: mine.slice() };
  assert.deepEqual(receive(seen, answer, fits, true), {
    state: { ...blank, g: 4, mine, theirs, got: answer }, send: false, bond: 'end',
  });
});

test('higher counters clear taps before any comparison and respect the jump limit', () => {
  for (const [delta, step] of [[1, 1], [65_536, 65_536], [65_537, 1], [999_999, 1]]) {
    for (const state of [lit, tapped]) {
      const incoming = { ...field, g: 7 + delta };
      const calls: number[] = [];
      const result = receive({ ...state, g: 7 }, incoming, g => {
        calls.push(g);
        return g === incoming.g;
      }, true);
      assert.deepEqual(calls, []);
      assert.deepEqual(result, {
        state: { ...blank, g: 7 + step, got: incoming }, send: false, bond: state.litWith ? 'end' : 'none',
      });
    }
  }
});

test('lower counters update got without changing my counter, tap or bond', () => {
  const state = { ...lit, g: 1 };
  const lower = { ...field, share: changed };
  assert.deepEqual(receive(state, lower, fits, true), {
    state: { ...state, got: lower }, send: false, bond: 'none',
  });
});

test('both kinds of local break clear the tap at the counter limit', () => {
  const g = 0xffffffff;
  const state = { ...lit, g, got: { ...field, g } };
  const incoming = { ...field, g, share: changed };
  for (const result of [takeBack(state), receive(state, incoming, fits, true)]) {
    assert.equal(result.state.g, g);
    assert.equal(result.state.share, null);
    assert.equal(result.state.litWith, null);
    assert.equal(result.send, true);
    assert.equal(result.bond, 'end');
  }
});

test('lighting needs a tap, a check, a fitting current field and any required echo', () => {
  assert.ok(isLit(lit, true, true));
  assert.ok(isLit({ ...lit, mine, got: { ...field, echo: mine.slice() } }, true, true));
  for (const state of [tapped, { ...blank, got: field }, { ...lit, g: 1 }, { ...lit, mine },
    { ...lit, mine, got: { ...field, echo: theirs } }]) assert.equal(isLit(state, true, true), false);
  assert.equal(isLit(lit, false, true), false);
  assert.equal(isLit(lit, true, false), false);
});

test('every entry rejects missing or extra state fields and invalid shares', () => {
  const zero = new Uint8Array(32);
  const invalid: unknown[] = [null, { ...lit, extra: true }, { ...lit, share: null },
    { ...lit, litWith: { share } }, { ...lit, got: { ...field, extra: true } },
    { ...lit, mine: peer }, { ...lit, theirs: new Uint8Array(16) }];
  for (const key of Object.keys(lit)) {
    const rest: Record<string, unknown> = { ...lit };
    delete rest[key];
    invalid.push(rest);
  }
  for (const g of [-1, 0.5, 2 ** 32, NaN]) {
    invalid.push({ ...lit, g });
    assert.throws(() => receive(lit, { ...field, g }, fits, true));
  }
  for (const bad of [zero, mine, new Uint8Array(33), 'x'.repeat(32) as unknown as Uint8Array]) {
    invalid.push({ ...lit, share: bad }, { ...lit, litWith: { share: bad, own: null } },
      { ...lit, got: { ...field, share: bad } });
    assert.throws(() => tap(blank, bad, fits, true));
    assert.throws(() => receive(blank, { ...field, share: bad }, fits, true));
  }
  assert.throws(() => restored(lit, new Uint8Array(16)));
  for (const state of invalid as TrustState[]) {
    assert.throws(() => isLit(state, true, true));
    assert.throws(() => tap(state, share, fits, true));
    assert.throws(() => takeBack(state));
    assert.throws(() => receive(state, field, fits, true));
    assert.throws(() => checkedChanged(state, fits, true));
    assert.throws(() => cut(state));
    assert.throws(() => restored(state, mine));
  }
});

test('events leave their inputs unchanged', () => {
  const inputs = structuredClone({
    blank, lit: { ...lit, theirs: null }, incoming: { ...field, own: theirs }, share, mine,
  });
  const before = structuredClone(inputs);
  tap(inputs.blank, inputs.share, fits, true);
  takeBack(inputs.lit);
  checkedChanged(inputs.lit, fits, false);
  receive(inputs.lit, inputs.incoming, fits, true);
  restored(inputs.lit, inputs.mine);
  cut(inputs.lit);
  assert.deepEqual(inputs, before);
});

test('receive never checks a half without a standing tap', () => {
  const forbidden = () => assert.fail('compared without a tap');
  for (const incoming of [field, { ...field, g: 1 }, { ...field, own: theirs }]) {
    const result = receive(blank, incoming, forbidden, true);
    assert.deepEqual(result.state.got, incoming);
    assert.equal(result.send, incoming.own !== null);
  }
  receive(tapped, { ...field, g: 1 }, forbidden, true);
});

test('changing a check without a tap never compares the cached half', () => {
  const state = { ...blank, got: field };
  for (const checked of [false, true]) {
    const result = checkedChanged(state, () => assert.fail('compared without a tap'), checked);
    assert.deepEqual(result, { state, send: true, bond: 'none' });
  }
});

test('a standing tap checks the incoming half once at the current counter', () => {
  const calls: number[] = [];
  const result = receive({ ...tapped, g: 7 }, { ...field, g: 7 }, g => {
    calls.push(g);
    return true;
  }, true);
  assert.deepEqual(calls, [7]);
  assert.equal(result.bond, 'new');
});

test('take-back without a tap leaves the state alone and sends nothing', () => {
  const state = { ...blank, g: 9, got: field, mine, theirs };
  assert.deepEqual(takeBack(state), { state, send: false, bond: 'none' });
});

test('a correct echo after restore can relight the same bond without a new signal', () => {
  const state = restored(lit, mine).state;
  const result = receive(state, { ...field, echo: mine.slice() }, fits, true);
  assert.ok(isLit(result.state, true, true));
  assert.equal(result.bond, 'none');
  assert.deepEqual(result.state.litWith, lit.litWith);
});

// The delivery layer can skip an older letter but never hands one to receive
// twice or out of order. Unique byte strings identify the taps and restores.
// A marker stands in for a verified half so the model needs no cryptography.
const real = new Uint8Array(32).fill(1);
const filler = new Uint8Array(32);
const fitsField = (value: Field | null, g: number) => value?.g === g && value.half[0] === real[0];

function phone() {
  return {
    state: blank, checked: true, pending: [] as Field[],
    saved: null as { data: TrustState; checked: boolean } | null,
    taps: new Set<number>(), lastPeer: 0,
    lastOwn: 0, lastTap: 0,
    broke: false,
  };
}

function schedule(random: () => number, allowRestore: boolean) {
  const phones = [phone(), phone()];
  const bad = { never: false, alone: false, stale: false, wrong: false, quiet: false };
  let serial = 0;
  function fresh(size: number) {
    const bytes = new Uint8Array(size);
    bytes[0] = ++serial;
    return bytes;
  }

  function apply(i: number, result: TrustResult) {
    const p = phones[i];
    const other = phones[1 - i];
    if (p.state.litWith && !result.state.litWith) p.broke = true;
    const s = p.state = result.state;
    if (result.send) {
      other.pending.push({
        g: s.g, share: s.share ?? fresh(32), own: s.mine, echo: s.theirs,
        half: s.share && p.checked ? real : filler,
      });
    }
    const f = s.got;
    if (!f || !isLit(s, fitsField(f, s.g), p.checked)) return;
    const tapId = s.share?.[0] ?? 0;
    const peerId = f.share[0];
    const restoreId = f.own?.[0] ?? 0;
    if (!other.taps.has(s.g)) bad.never = true;
    if (p.broke && p.lastPeer === peerId) bad.alone = true;
    if (s.mine && f.echo?.[0] !== s.mine[0]) bad.stale = true;
    if (p.lastTap === tapId && p.lastPeer && p.lastPeer !== peerId && p.lastOwn === restoreId) bad.quiet = true;
    p.lastTap = tapId;
    p.lastPeer = peerId;
    p.lastOwn = restoreId;
    p.broke = false;
  }

  function deliver(i: number, index: number) {
    const p = phones[i];
    const incoming = p.pending[index];
    p.pending.splice(0, index + 1);
    apply(i, receive(p.state, incoming, g => fitsField(incoming, g), p.checked));
  }

  for (let step = 0; step < 22; step++) {
    const i = random() < 0.5 ? 0 : 1;
    const p = phones[i];
    const state = p.state;
    const check = (g: number) => fitsField(state.got, g);
    const action = random();
    if (action < 0.34) {
      if (state.share) apply(i, takeBack(state));
      else {
        if (p.checked) p.taps.add(state.g);
        apply(i, tap(state, fresh(32), check, p.checked));
      }
    } else if (action < 0.76 && p.pending.length) {
      deliver(i, Math.floor(random() * p.pending.length));
    } else if (action < 0.88) {
      p.checked = !p.checked;
      apply(i, checkedChanged(state, check, p.checked));
    } else if (action < 0.93) {
      p.saved = { data: { ...state, got: null }, checked: p.checked };
    } else if (action < 0.99 && allowRestore && p.saved) {
      p.checked = p.saved.checked;
      p.broke = false;
      p.lastTap = 0;
      p.lastPeer = p.saved.data.litWith?.share[0] ?? 0;
      apply(i, restored(p.saved.data, fresh(16)));
    } else if (action >= 0.99) {
      // Both phones move to a new key. No old envelope can open, and no
      // snapshot of the previous connection belongs to the new pair.
      for (const j of [0, 1]) {
        const old = phones[j];
        phones[j] = { ...phone(), state: cut(old.state).state, checked: old.checked };
      }
    }
  }

  for (let round = 0; round < 12 && phones.some(p => p.pending.length); round++) {
    for (const i of [0, 1]) while (phones[i].pending.length) deliver(i, 0);
  }
  assert.ok(phones.every(p => !p.pending.length), 'echoes did not stop');
  const lights = phones.map(p => isLit(p.state, fitsField(p.state.got, p.state.g), p.checked));
  bad.wrong = lights[0] !== lights[1] || (!lights[0] && phones.every(p => p.state.share && p.checked));
  return bad;
}

test('40,000 two-phone schedules have no violations', t => {
  let seed = 0x63e5a971;
  function random() {
    seed ^= seed << 13;
    seed ^= seed >>> 17;
    seed ^= seed << 5;
    return (seed >>> 0) / 2 ** 32;
  }
  const counts = { never: 0, alone: 0, stale: 0, wrong: 0, quiet: 0 };
  const names = Object.keys(counts) as (keyof typeof counts)[];
  for (let run = 0; run < 40_000; run++) {
    const bad = schedule(random, run % 2 === 0);
    for (const name of names) if (bad[name]) counts[name]++;
  }
  t.diagnostic(JSON.stringify(counts));
  assert.deepEqual(counts, { never: 0, alone: 0, stale: 0, wrong: 0, quiet: 0 });
});
