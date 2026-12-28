// While a row of the book doesn't open, the map shows people and no line between them: a blocked person's readable twin must not reappear joined
// to anyone. This DRAWS the real map, so a line from a source nobody listed is seen too.
import 'fake-indexeddb/auto';
import { test } from 'node:test';
import assert from 'node:assert/strict';
import React from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import { TrustMap } from './TrustMap';

const fp = (h: string) => h.repeat(32);
const person = (h: string, name: string, over: Record<string, unknown> = {}) => ({
  id: `row-${h}`, peer_fingerprint: fp(h), peer_public_key: `key-${h}`, peer_name: name, trusted: false, tags: ['club'], metadata: { tags: ['club'] },
  last_interaction: new Date().toISOString(), decay_days: 730, trust_history: [], ...over,
});
const bea = person('ef', 'Bea');
const ben = person('ab', 'Ben', { connection_status: 'pending', pending_intro: { introduced_by: 'Bea', introduced_by_fp: fp('ef'), context: '' } });
const draw = (linesWithheld: boolean) => {
  const html = renderToStaticMarkup(React.createElement(TrustMap as never, { ownerFingerprint: fp('11'), ownerName: 'Vera', contacts: [bea, ben], linesWithheld } as never));
  const map = html.match(/<svg[^>]*data-testid="trust-map-svg"[\s\S]*?<\/svg>/)?.[0] ?? ''; // the drawing alone: the buttons' icons have lines too
  const n = (id: string) => html.split(`data-testid="${id}"`).length - 1;
  return { people: n('trust-node'), group: n('trust-cluster-edge'), intro: n('trust-intro-edge'), notice: n('trust-map-lines-withheld'), lines: map.split('<line').length - 1, toMe: n('trust-edge') };
};

test('W1 control, the book opens: the group line and the line to the introducer are drawn, and no notice', () => {
  const r = draw(false);
  assert.equal(r.people, 2);
  assert.ok(r.group >= 1);
  assert.equal(r.intro, 1);
  assert.ok(r.lines >= r.toMe + 2, 'the count below sees lines between people');
  assert.equal(r.notice, 0);
});
test('W2 a row does not open: the notice, both people, and no line between them, from any source', () => {
  const r = draw(true);
  assert.equal(r.notice, 1);
  assert.equal(r.people, 2);
  assert.equal(r.group, 0);
  assert.equal(r.intro, 0);
  assert.equal(r.toMe, 2);
  assert.equal(r.lines, r.toMe, 'every line left goes to the center');
});
