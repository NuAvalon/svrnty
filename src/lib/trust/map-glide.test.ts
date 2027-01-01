// The stars glide: only between two pictures that were on the screen, never for what is gone, and always to the exact place.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createMapGlide, MAP_GLIDE_MOST, MAP_GLIDE_MS, MAP_GLIDE_SLOW_MS, MAP_GLIDE_RETURN_MS, type GlideElement } from './map-glide';
import { KNOW_PAIRS_MAX_GAP_MS } from './know-pairs';

class El implements GlideElement {
  at: Record<string, string> = {}; style = { translate: '' }; writes = 0;
  setAttribute(n: string, v: string) { this.at[n] = v; this.writes++; }
  removeAttribute(n: string) { delete this.at[n]; this.writes++; }
  num(n: string) { return Number(this.at[n]); }
}
function world() {
  const w = { now: 10_000, hidden: false, still: false, frames: [] as Array<() => void> };
  const glide = createMapGlide({
    now: () => w.now, hidden: () => w.hidden, still: () => w.still,
    frame: (fn) => { w.frames.push(fn); return () => { w.frames = w.frames.filter((f) => f !== fn); }; },
  });
  /** The next picture of the screen, `ms` later. */
  const tick = (ms: number) => { w.now += ms; w.frames.splice(0).forEach((f) => f()); };
  /** What React does for a star and for a line from A to B: it writes the end place, then tells it. */
  const line = new El(); const star = new El(); const label = new El();
  let out: Array<() => void> = [];
  const draw = (a: [number, number], b: [number, number], session = 's') => {
    out.forEach((f) => f());
    Object.assign(line.at, { x1: String(a[0]), y1: String(a[1]), x2: String(b[0]), y2: String(b[1]) });
    out = [
      glide.add(line, { kind: 'line', a: 'A', b: 'B', x1: a[0], y1: a[1], x2: b[0], y2: b[1] }),
      glide.add(star, { kind: 'star', id: 'A' }),
      glide.add(label, { kind: 'label', id: 'A', sx: 2, sy: 3 }),
    ];
    glide.place([{ id: 'A', x: a[0], y: a[1] }, { id: 'B', x: b[0], y: b[1] }], session);
  };
  const atEnd = (a: [number, number], b: [number, number]) => {
    assert.deepEqual(line.at, { x1: String(a[0]), y1: String(a[1]), x2: String(b[0]), y2: String(b[1]) });
    assert.deepEqual(star.at, {});
    assert.equal(label.style.translate, '');
    assert.equal(w.frames.length, 0, 'and no frame is asked for any more');
  };
  return { w, glide, tick, draw, line, star, label, atEnd };
}

test('the first picture is placed at once; the next one starts where the eye was and ends exactly at the place', () => {
  const { w, tick, draw, line, star, label, atEnd } = world();
  draw([0, 0], [100, 0]);
  atEnd([0, 0], [100, 0]);
  draw([40, 20], [100, 0]);
  assert.equal(line.num('x1'), 0, 'before the first paint the line is back at the old place');
  assert.equal(line.num('y1'), 0);
  assert.equal(line.num('x2'), 100);
  assert.equal(star.at.transform, 'translate(-40 -20)');
  assert.equal(label.style.translate, '-80px -60px');
  let last = 0;
  for (let t = 0; t < MAP_GLIDE_MS - 20; t += 20) { tick(20); assert.ok(line.num('x1') > last && line.num('x1') < 40); last = line.num('x1'); }
  tick(20);
  atEnd([40, 20], [100, 0]);
  const n = line.writes; w.now += 5_000;
  draw([40, 20], [100, 0]);
  assert.equal(line.writes, n, 'nobody moved: nothing is written');
});

test('a new place in the middle of a movement: it goes on from where the star is, without a jump', () => {
  const { tick, draw, line, atEnd } = world();
  draw([0, 0], [100, 0]); draw([80, 0], [100, 0]);
  tick(MAP_GLIDE_SLOW_MS);
  const seen = line.num('x1');
  assert.ok(seen > 0 && seen < 80);
  draw([-50, 0], [100, 0]);
  assert.ok(Math.abs(line.num('x1') - seen) < 1e-9);
  for (let t = 0; t < MAP_GLIDE_MS - 30; t += 90) tick(90);
  tick(77); // a frame that comes after the end
  atEnd([-50, 0], [100, 0]);
});

test('T8: a change while the app is hidden, or found before and drawn just after the return, is no movement', () => {
  assert.ok(MAP_GLIDE_RETURN_MS >= KNOW_PAIRS_MAX_GAP_MS, 'a change may wait that long to be drawn');
  const { w, glide, tick, draw, line, atEnd } = world();
  draw([0, 0], [100, 0]);
  w.hidden = true; glide.hiddenChanged();
  w.now += 60_000; // long after it was hidden
  draw([40, 0], [100, 0]);
  atEnd([40, 0], [100, 0]);
  w.now += 60_000; w.hidden = false; glide.hiddenChanged();
  atEnd([40, 0], [100, 0]);
  w.now += KNOW_PAIRS_MAX_GAP_MS - 1;
  draw([70, 0], [100, 0]);
  atEnd([70, 0], [100, 0]);
  w.now += 2;
  draw([10, 0], [100, 0]);
  assert.equal(line.num('x1'), 70, 'later changes glide again');
  tick(50);
  w.hidden = true; glide.hiddenChanged();
  atEnd([10, 0], [100, 0]);
});

test('another session, owner or world, and a map that was closed: placed at once', () => {
  const { glide, draw, atEnd } = world();
  draw([0, 0], [100, 0], 'one'); draw([40, 0], [100, 0], 'two');
  atEnd([40, 0], [100, 0]);
  glide.end();
  draw([0, 0], [100, 0], 'two');
  atEnd([0, 0], [100, 0]);
});

test('less movement asked for: placed at once', () => {
  const { w, draw, atEnd } = world();
  w.still = true;
  draw([0, 0], [100, 0]); draw([40, 0], [100, 0]);
  atEnd([40, 0], [100, 0]);
});

test('T9: what is taken away gets no frame, also in the middle of a movement; a star that comes back is new', () => {
  const { w, glide, tick } = world();
  const gone = new El(); const stays = new El();
  const end = glide.add(gone, { kind: 'line', a: 'A', b: 'B', x1: 0, y1: 0, x2: 9, y2: 9 });
  glide.add(stays, { kind: 'star', id: 'A' });
  glide.place([{ id: 'A', x: 0, y: 0 }, { id: 'B', x: 9, y: 9 }], 's');
  glide.place([{ id: 'A', x: 50, y: 0 }, { id: 'B', x: 9, y: 50 }], 's');
  tick(40);
  const n = gone.writes; assert.ok(n > 0);
  end(); // B was blocked: React took the line away in the same commit
  glide.place([{ id: 'A', x: 90, y: 0 }], 's');
  tick(40); tick(400);
  assert.equal(gone.writes, n);
  assert.deepEqual(stays.at, {});
  const back = new El(); glide.add(back, { kind: 'star', id: 'B' });
  glide.place([{ id: 'A', x: 90, y: 0 }, { id: 'B', x: 300, y: 0 }], 's');
  assert.equal(back.writes, 0, 'its old place is not remembered');
  assert.equal(w.frames.length, 0);
});

test('a line that is new while its stars move begins at the stars', () => {
  const { glide } = world();
  glide.place([{ id: 'A', x: 0, y: 0 }, { id: 'B', x: 10, y: 0 }], 's');
  const l = new El(); glide.add(l, { kind: 'line', a: 'A', b: 'B', x1: 60, y1: 0, x2: 10, y2: 0 });
  glide.place([{ id: 'A', x: 60, y: 0 }, { id: 'B', x: 10, y: 0 }], 's');
  assert.equal(l.num('x1'), 0);
});

test('a picture with too much to paint again is placed at once; only what would move counts', () => {
  const big = (lines: number, still: number) => {
    const { w, glide } = world();
    const all = Array.from({ length: lines }, () => { const l = new El(); glide.add(l, { kind: 'line', a: 'A', b: 'B', x1: 50, y1: 0, x2: 9, y2: 9 }); return l; });
    for (let i = 0; i < still; i++) glide.add(new El(), { kind: 'line', a: 'B', b: 'C', x1: 9, y1: 9, x2: 0, y2: 0 });
    const rest = [{ id: 'B', x: 9, y: 9 }, { id: 'C', x: 0, y: 0 }];
    glide.place([{ id: 'A', x: 0, y: 0 }, ...rest], 's'); glide.place([{ id: 'A', x: 50, y: 0 }, ...rest], 's');
    return { writes: all.reduce((s, l) => s + l.writes, 0), frames: w.frames.length };
  };
  assert.ok(big(MAP_GLIDE_MOST, 1_000).writes > 0);
  assert.deepEqual(big(MAP_GLIDE_MOST + 1, 0), { writes: 0, frames: 0 });
});

test('a device that can not keep up: the first slow frame puts everything at its place', () => {
  const { tick, draw, line, atEnd } = world();
  draw([0, 0], [100, 0]); draw([80, 0], [100, 0]);
  tick(20);
  assert.ok(line.num('x1') < 80);
  tick(MAP_GLIDE_SLOW_MS + 1);
  atEnd([80, 0], [100, 0]);
});

test('two rows of one person: nothing moves while nobody was moved', () => {
  const { w, glide } = world();
  const el = new El(); glide.add(el, { kind: 'star', id: 'A' });
  for (let i = 0; i < 3; i++) glide.place([{ id: 'A', x: 0, y: 0 }, { id: 'A', x: 70, y: 0 }], 's');
  assert.equal(el.writes, 0);
  assert.equal(w.frames.length, 0);
});

test('a star taken away in the middle of a movement is not kept in memory', async () => {
  (await import('node:v8')).setFlagsFromString('--expose-gc');
  const gc: () => void = (await import('node:vm')).runInNewContext('gc');
  const { glide, tick } = world();
  const held = (during: boolean) => {
    const el = new El(); const out = glide.add(el, { kind: 'star', id: 'A' });
    glide.place([{ id: 'A', x: 0, y: 0 }, { id: 'B', x: 9, y: 9 }], 's'); glide.place([{ id: 'A', x: 50, y: 0 }, { id: 'B', x: 9, y: 9 }], 's');
    if (during) tick(40); else for (let i = 0; i < 9; i++) tick(40);
    out();
    return new WeakRef(el);
  };
  for (const during of [false, true]) {
    const ref = held(during);
    glide.place([{ id: 'B', x: 9, y: 9 }], 's');
    for (let i = 0; i < 9; i++) tick(40);
    await new Promise((r) => setTimeout(r, 0)); gc();
    assert.equal(ref.deref(), undefined, during ? 'taken away while it moved' : 'control: taken away at rest');
  }
  assert.equal(typeof glide.place, 'function', 'the glide itself is still in use');
});
