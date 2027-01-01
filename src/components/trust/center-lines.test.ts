// The line from each person to me at the center: always there, visible, and it reads as Trust or as Know from MY mark alone.
import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { centerLinePaint, INTRO_LINE, KNOW_LINE, LINE_SETTLED, TRUST_TO_CENTER_LINE, TRUST_VISUAL_WHITE_SPOKE, trustPhaseVisual, visualForEdge, type LinePaint } from './trust-phase-visual';
import { livingEdgeStatus } from '@/lib/trust/living-edge-status';
import { isDecayed, type TrustEdge } from '@/lib/trust/types';

const edge = (over: Record<string, unknown> = {}): TrustEdge => ({
  id: 'e1', peer_fingerprint: 'ab'.repeat(32), peer_public_key: 'cd'.repeat(32), peer_name: 'Ada', trusted: false,
  last_interaction: new Date().toISOString(), decay_days: 730, trust_history: [], ...over,
} as unknown as TrustEdge);
const line = (over: Record<string, unknown> = {}, o: { blocked?: boolean; verified?: boolean } = {}): LinePaint => centerLinePaint(visualForEdge(edge(over), o));
/** Trusted, and not in touch for four years: past the two years after which the star says "trust quiet". */
const QUIET = { trusted: true, last_interaction: new Date(Date.now() - 4 * 365 * 86_400_000).toISOString() };
const strength = (l: LinePaint) => l.opacity * LINE_SETTLED;
const MAP = readFileSync(new URL('../TrustMap.tsx', import.meta.url), 'utf8');

describe('the line to the center', () => {
  it('C1 Know: exactly the line between two people who know each other', () => {
    assert.deepEqual({ ...line(), dash: undefined }, { ...KNOW_LINE, dash: undefined });
    assert.equal(line().dash, undefined);
  });
  it('C2 Trust, by my own mark: clearly stronger than Know, white and dashed (pending)', () => {
    const t = line({ trusted: true });
    assert.deepEqual(t, TRUST_TO_CENTER_LINE);
    assert.ok(strength(t) >= 1.5 * strength(line()), 'stronger');
    assert.ok(t.width >= 1.5 * line().width, 'thicker');
    assert.equal(t.stroke, TRUST_VISUAL_WHITE_SPOKE);
    assert.ok(t.dash, 'dashed: a solid white line would say that they trust me too');
    assert.ok(Number(t.dash.split(' ')[1]) - t.width >= 2 * t.width, 'the round line ends leave a clear gap');
  });
  it('C3 nobody on the map gets a line too faint to see', () => {
    for (const l of [line(), line({ trusted: true }), line({}, { verified: true }), line({ connection_status: 'pending' }), line(QUIET)]) {
      assert.ok(strength(l) >= 0.5, JSON.stringify(l));
      assert.ok(l.width >= KNOW_LINE.width, JSON.stringify(l));
      assert.ok(!/rgba\(/.test(l.stroke), 'no second opacity hidden in the color');
    }
  });
  it('C4 what a contact says about trusting me changes nothing', () => {
    const plain = line();
    for (const m of [{ they_trust_me: true }, { reciprocal: true, they_trust_me: true }, { they_trust: ['ef'.repeat(32)] }]) assert.deepEqual(line({ mutual: m }), plain);
    assert.deepEqual(line({ trusted: true, mutual: { reciprocal: true, they_trust_me: true } }), TRUST_TO_CENTER_LINE);
  });
  it('C7 only my own mark makes the Trust line: no other field on the contact does, for the line or for the star', () => {
    const own = visualForEdge(edge({ trusted: true }));
    assert.equal(own.bondState, 'trust-sent', 'control: my mark');
    assert.deepEqual(centerLinePaint(own), TRUST_TO_CENTER_LINE);
    const others: Record<string, unknown>[] = [
      { metadata: { trust_outbound: true } },
      { metadata: { trust_probe: 'pending' } },
      { metadata: { trust_probe: 'reciprocal' } },
      { trusted_since: new Date().toISOString() },
      { they_trust: ['ab'.repeat(32)] },
      { peer_discoverable_as_trusted: true },
    ];
    for (const over of others) {
      const v = visualForEdge(edge(over));
      assert.equal(v.bondState, 'known', JSON.stringify(over));
      const l = centerLinePaint(v);
      assert.deepEqual([l.opacity, l.width], [KNOW_LINE.opacity, KNOW_LINE.width], JSON.stringify(over));
    }
  });

  it('C5 how long ago we were in touch changes nothing; a pending introduction is dashed, at Know strength', () => {
    assert.ok(isDecayed(edge(QUIET)), 'the case is real');
    assert.deepEqual(line(QUIET), TRUST_TO_CENTER_LINE);
    const pending = line({ connection_status: 'pending' });
    assert.deepEqual([pending.opacity, pending.width], [KNOW_LINE.opacity, KNOW_LINE.width]);
    assert.ok(pending.dash);
    assert.equal(line().dash, undefined);
  });
  it('C9 a solid white line is for mutual trust alone', () => {
    const e = edge({ trusted: true });
    const mutual = centerLinePaint(trustPhaseVisual({ status: { ...livingEdgeStatus(e), trust: 'mutual' } }));
    assert.deepEqual([mutual.stroke, mutual.dash], [TRUST_VISUAL_WHITE_SPOKE, undefined], 'control: mutual is solid white');
    for (const over of [{}, { trusted: true }, { trusted: true, mutual: { reciprocal: true, they_trust_me: true } }, { connection_status: 'pending' }, QUIET]) {
      const l = line(over);
      assert.ok(l.stroke !== TRUST_VISUAL_WHITE_SPOKE || l.dash, JSON.stringify(over));
    }
    // Their trust in me, should anything ever produce it: exactly the line of somebody I know.
    assert.deepEqual(centerLinePaint(trustPhaseVisual({ status: { ...livingEdgeStatus(edge()), trust: 'inbound' } })), line());
  });
  it('C6 the map draws both Know lines and the center line from this paint, with no number of its own', () => {
    const code = MAP.replace(/\s+/g, ' ');
    assert.match(code, /const line = centerLinePaint\(visual\);/);
    assert.match(code, /stroke=\{line\.stroke\} strokeOpacity=\{line\.opacity\} strokeWidth=\{line\.width\} strokeDasharray=\{line\.dash\}/);
    assert.match(code, /strokeOpacity=\{trust \? 0\.92 : KNOW_LINE\.opacity\} strokeWidth=\{trust \? 2\.05 : KNOW_LINE\.width\}/);
    assert.equal(code.split("['--tm-o' as string]: LINE_SETTLED").length - 1, 3);
  });
  it('C8 a pending introduction: the same dashed line to me and to the person who made it, and a dashed hexagon', () => {
    const intro = { pending_intro: { introduced_by: 'Bea', introduced_by_fp: 'ef'.repeat(32), context: '' } };
    assert.deepEqual(line(intro), INTRO_LINE);
    assert.ok(INTRO_LINE.dash && strength(INTRO_LINE) >= 0.5);
    const v = visualForEdge(edge(intro));
    assert.equal(v.shape, 'dashed-hollow');
    assert.ok(v.svgDasharray);
    const chord = MAP.replace(/\s+/g, ' ').match(/<GlideLine a=\{[^}]*\} b=\{[^}]*\} key=\{`intro-\$\{c\.id\}`\}.*?<\/GlideLine>/)?.[0] ?? '';
    assert.match(chord, /className="tm-edge"/); // it doesn't pulse: a pulse takes the line below what can be seen
    assert.match(chord, /stroke=\{INTRO_LINE\.stroke\} strokeOpacity=\{INTRO_LINE\.opacity\} strokeWidth=\{INTRO_LINE\.width\} strokeDasharray=\{INTRO_LINE\.dash\}/);
  });
});
