// While a row of the book doesn't open, its person is unknown (the fingerprint is inside the seal): it could be a blocked person's blocked row. So:
// (1) EVERY write the two book screens can start checks first that the whole book opens (assertBookOpens), and refuses otherwise;
// (2) the trust map draws NO lines meanwhile: a blocked person's readable twin would otherwise draw again, because the block lives on the row that doesn't open.
// These read the source: a new write added to a screen without the check, or a new line source on the map without the switch, turns this red.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { witnessedPeerChords } from '@/lib/trust/peer-trust-chords';
import type { TrustEdge } from '@/lib/trust/types';
import { computeTrustLayout } from '@/lib/trust/trust-map-layout';

const src = (p: string) => readFileSync(join(process.cwd(), p), 'utf8');
const WRITES = ['addContact', 'addContactByHand', 'addContactFromFile', 'updateContact', 'unblockPerson', 'ownerVerifyContact', 'removeContactWithLatch',
  'setContactBlocked', 'applyTrustTransition', 'applyTrustAction', 'setContactVisibility', 'backfillContactBeaconKey', 'replaceContactBeaconKey'];
const GUARD = /assertBookOpens\(|bookRefused\(/;
const HANDLER = /(const \w+ = (useCallback\(\s*)?async\b|on\w+=\{async\b|void \(async \(\) => \{|=\s*async \()/;

const indent = (s: string) => s.length - s.trimStart().length;
/** A helper defined INSIDE a handler, which checks the book at its own top before calling the helper. Each entry names the helper and that outer handler;
 * a nested helper not listed here must check the book itself. */
const NESTED: Record<string, string> = { backfillSigner: 'handleImportExchange' };

/** True if `lines[from..to]` holds the check OUTSIDE every handler nested in it (a sibling handler's check is not this handler's). */
function guardedWithin(lines: string[], from: number, to: number): boolean {
  let skipAt = -1;
  for (let k = from; k <= to; k += 1) {
    const l = lines[k];
    if (skipAt >= 0) { if (l.trim() && indent(l) <= skipAt) skipAt = -1; else continue; }
    if (k > from && k < to && HANDLER.test(l)) { skipAt = indent(l); continue; }
    if (GUARD.test(l)) return true;
  }
  return false;
}

/** Every awaited write in `file` must have the check inside its INNERMOST enclosing handler (or, for a listed nested helper, in that helper's outer handler
 * before the helper). Returns the writes that don't. */
function unguardedIn(lines: string[], file: string): string[] {
  const bad: string[] = [];
  lines.forEach((line, i) => {
    const m = line.match(new RegExp(`(?:await|=>) (${WRITES.join('|')})\\(`));
    if (!m || /^\s*(\/\/|\*)/.test(line)) return;
    let j = i;
    if (!(HANDLER.test(line) && line.search(HANDLER) < (m.index ?? 0))) {
      for (j = i - 1; j >= 0; j -= 1) if (HANDLER.test(lines[j]) && indent(lines[j]) < indent(line)) break;
    }
    if (j < 0) { bad.push(`${file}:${i + 1} ${m[1]} (no handler)`); return; }
    let ok = guardedWithin(lines, j, i);
    const helper = lines[j].match(/const (\w+) = (?:useCallback\(\s*)?async\b/)?.[1];
    if (!ok && helper && NESTED[helper]) {
      const outer = lines.slice(0, j).map((l, k) => [l, k] as const).reverse().find(([l]) => new RegExp(`const ${NESTED[helper]} = (?:useCallback\\(\\s*)?async\\b`).test(l));
      ok = !!outer && indent(outer[0]) < indent(lines[j]) && guardedWithin(lines, outer[1], j);
    }
    if (!ok) bad.push(`${file}:${i + 1} ${m[1]}`);
  });
  return bad;
}
const unguarded = (file: string) => unguardedIn(src(file).split('\n'), file);

test('every write the contacts screen starts is checked: the whole book must open first', () => {
  assert.deepEqual(unguarded('src/components/ContactManagement.tsx'), []);
});

test('every write Home starts from the trust map is checked, and the map\'s own confirmed action too', () => {
  const page = src('app/page.tsx');
  const a = page.indexOf('<TrustMap'), b = page.indexOf('/>', page.indexOf('onUpdateContact=', a));
  assert.ok(a > 0 && b > a, 'control: the TrustMap block was found');
  const block = page.slice(a, b);
  const handlers = block.split(/\n\s+on\w+=\{async /).slice(1);
  assert.ok(handlers.length >= 7, `control: ${handlers.length} async handlers found`);
  for (const h of handlers) if (new RegExp(`(${WRITES.join('|')})\\(`).test(h)) assert.match(h.slice(0, 400), GUARD, 'a Home handler writes without the check: ' + h.slice(0, 80));
  assert.match(page, /onAssignGroup=\{async[\s\S]{0,400}assertBookOpens\(/, 'the group write from the map is checked');
  assert.deepEqual(unguarded('src/components/TrustMap.tsx'), []);
});

test('the visibility switch checks the whole book before it writes', () => {
  assert.deepEqual(unguarded('src/components/contacts/ContactVisibilityControl.tsx'), []);
  assert.match(src('src/components/contacts/ContactVisibilityControl.tsx'), /assertBookOpens\(ownerFp\);[^\n]*\n[^\n]*setContactVisibility\(/);
});

test('the check is real: a screen with the check removed is found (the scan is not vacuous)', () => {
  const lines = ['  const handleX = async () => {', '    try {', '      await updateContact(id, patch);', '    } catch {}', '  };'];
  const bad: string[] = [];
  lines.forEach((line, i) => {
    if (!/await updateContact\(/.test(line)) return;
    let j = i; while (j > 0 && !HANDLER.test(lines[j])) j -= 1;
    if (!GUARD.test(lines.slice(j, i + 1).join('\n'))) bad.push(String(i));
  });
  assert.deepEqual(bad, ['2']);
});

test('the map draws NO lines while a row does not open: every line source on it is switched off', () => {
  const map = src('src/components/TrustMap.tsx');
  for (const call of map.matchAll(/(witnessedPeerChords|latticeChords|trustLineChords|witnessedPeerTrustChords|witnessedPeerKnowChords)\(/g)) {
    const before = map.slice(Math.max(0, (call.index ?? 0) - 40), call.index);
    if (/import|^\s*\/\//.test(before.split('\n').pop() ?? '')) continue;
    assert.match(before, /linesWithheld \? \[\] : \(?$/, `a line source not switched off: ${call[1]} at ${call.index}`);
  }
  assert.match(map, /computeTrustLayout\([^)]*\{[^}]*noBonds: linesWithheld/, 'the layout draws no bonds either');
  assert.match(map, /linesWithheld && \(\s*<p role="status" data-testid="trust-map-lines-withheld"[^>]*>\{LINES_HIDDEN_LINE\}/);
  assert.match(src('app/page.tsx'), /linesWithheld=\{bookUnreadable\}/, 'Home passes the switch');
});

test('why the map must withhold: with a blocked row gone from the list, its readable twin DOES draw a line', () => {
  const CAROL = 'c'.repeat(64), DAVE = 'd'.repeat(64);
  const mkEdge = (self: string, other: string, blocked = false) => ({
    peer_fingerprint: self, trusted: true, blocked, mutual: { reciprocal: true, they_trust_me: true }, open_visibility: true,
    they_trust: [other], disclosed_circle: [other], peer_mutual: [{ peer_fingerprint: other }],
    metadata: { blocked, they_trust: [other], disclosed_circle: [other], share_settings: { open_visibility: true } },
  });
  const twinRows = [mkEdge(CAROL, DAVE), mkEdge(DAVE, CAROL, true), mkEdge(DAVE, CAROL)]; // Dave blocked on one row, a readable twin on another
  assert.equal(witnessedPeerChords(twinRows as unknown as TrustEdge[]).length, 0, 'with the blocked row read, Dave draws no line');
  const blockedRowUnreadable = [mkEdge(CAROL, DAVE), mkEdge(DAVE, CAROL)]; // the blocked row did not open: only the twin is in the list
  assert.equal(witnessedPeerChords(blockedRowUnreadable as unknown as TrustEdge[]).length, 1, 'without it, the twin draws one: so the map must draw none');
});

test('the shared mappers turn the book refusal into the owner\'s refusal line (paste import, protecting writes), never other words', async () => {
  const { UnreadableContactRows } = await import('@/lib/identity/client-store');
  const { plainPasteFailureMessage } = await import('@/lib/contacts/contact-io-errors');
  const { describeSafetyWriteFailure } = await import('@/lib/contacts/safety-write');
  const { UNREADABLE_REFUSAL_LINE } = await import('@/components/contact-management-copy');
  assert.equal(plainPasteFailureMessage(new UnreadableContactRows()), UNREADABLE_REFUSAL_LINE);
  assert.equal(describeSafetyWriteFailure(new UnreadableContactRows(), 'Sharing setting'), UNREADABLE_REFUSAL_LINE);
  assert.equal(describeSafetyWriteFailure(new Error('other'), 'Block'), null, 'control: any other error still falls through');
});

test('noBonds: while lines are withheld the layout pulls nobody toward anyone (positions as if no one vouched for anyone)', () => {
  const CAROL = 'c'.repeat(64), DAVE = 'd'.repeat(64);
  const vouch = (self: string, other: string) => ({
    id: self, peer_fingerprint: self, peer_name: self.slice(0, 4), trusted: true, blocked: false, tags: [],
    mutual: { reciprocal: true, they_trust_me: true }, open_visibility: true,
    they_trust: [other], disclosed_circle: [other], peer_mutual: [{ peer_fingerprint: other }],
    metadata: { blocked: false, they_trust: [other], disclosed_circle: [other], share_settings: { open_visibility: true } },
  });
  const strip = (e: ReturnType<typeof vouch>) => ({ ...e, they_trust: [], disclosed_circle: [], peer_mutual: [], metadata: { ...e.metadata, they_trust: [], disclosed_circle: [] } });
  const withBond = [vouch(CAROL, DAVE), vouch(DAVE, CAROL)] as unknown as TrustEdge[];
  const without = [strip(vouch(CAROL, DAVE)), strip(vouch(DAVE, CAROL))] as unknown as TrustEdge[];
  assert.ok(witnessedPeerChords(withBond).length > 0, 'control: Carol and Dave vouch for each other');
  assert.equal(witnessedPeerChords(without).length, 0, 'control: stripped, nobody vouches');
  const pos = (l: ReturnType<typeof computeTrustLayout>) => l.nodes.map((nd) => [Math.round(nd.x * 1000), Math.round(nd.y * 1000)]);
  const O = 'a'.repeat(64);
  assert.notDeepEqual(pos(computeTrustLayout(O, 'me', withBond)), pos(computeTrustLayout(O, 'me', without)), 'control: the bond moves people on the map');
  assert.deepEqual(pos(computeTrustLayout(O, 'me', withBond, { noBonds: true })), pos(computeTrustLayout(O, 'me', without)), 'noBonds: laid out as if no one vouched');
});
