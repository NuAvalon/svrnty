// Run: npx tsx --test src/lib/sync/cloud/webdav-propfind.test.ts
/* eslint-disable @typescript-eslint/no-explicit-any -- test doubles and deliberately wrong inputs */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { performance } from 'node:perf_hooks';
import { WebDAVAdapter } from './webdav';
import { CLOUD_LISTING_MAX_BYTES } from './size-limits';

const parse = (xml: string) => ((new WebDAVAdapter() as any).parsePropfindResponse(xml) as Array<{ name: string; lastModified: string }>);
const entry = (name: string, date = 'Tue, 27 Dec 2026 10:00:00 GMT') => `<d:response><d:href>/svrnty/${name}</d:href><d:getcontentlength>10</d:getcontentlength><d:getlastmodified>${date}</d:getlastmodified><d:getcontenttype>application/octet-stream</d:getcontenttype></d:response>`;

test('one broken %-code entry and one broken-date entry do not hide the other backups in the listing', () => {
  const xml = [
    entry('good-one.svrnty'),
    '<d:response><d:href>/svrnty/broken-%zz.svrnty</d:href><d:getcontentlength>10</d:getcontentlength></d:response>',
    entry('broken-date.svrnty', 'not a date'),
    entry('good-two.svrnty'),
  ].join('');
  const files = parse(xml);
  assert.deepEqual(files.map((f) => f.name), ['good-one.svrnty', 'broken-date.svrnty', 'good-two.svrnty']);
  assert.equal(files[1].lastModified, '', 'the broken date is inert metadata, not a poisoned listing');
});

test('a listing exactly at the cap, full of openings without an end, is scanned in one pass and returns quickly', () => {
  const piece = '<d:response>';
  const xml = piece.repeat(Math.ceil(CLOUD_LISTING_MAX_BYTES / piece.length)).slice(0, CLOUD_LISTING_MAX_BYTES);
  assert.equal(xml.length, CLOUD_LISTING_MAX_BYTES);
  const started = performance.now();
  const files = parse(xml);
  const elapsed = performance.now() - started;
  assert.deepEqual(files, []);
  assert.ok(elapsed < 250, `one-pass scan took ${elapsed.toFixed(1)}ms`);
});

test('one 256 KiB entry full of href openings with no end is scanned forward once and does not hide the next backup', () => {
  const hrefOpenings = '<d:href>'.repeat(32768);
  assert.equal(hrefOpenings.length, 256 * 1024);
  const xml = `<d:response>${hrefOpenings}</d:response>${entry('still-here.svrnty')}`;
  const started = performance.now();
  const files = parse(xml);
  const elapsed = performance.now() - started;
  assert.deepEqual(files.map((f) => f.name), ['still-here.svrnty']);
  assert.ok(elapsed < 250, `forward-only href scan took ${elapsed.toFixed(1)}ms`);
});

test('twelve capital dotted-I letters in one display name do not shift later cuts or hide the two backups after it', () => {
  const shiftedName = `${'İ'.repeat(12)}-owner.svrnty`;
  const xml = [entry(shiftedName), entry('after-one.svrnty'), entry('after-two.svrnty')].join('');
  assert.deepEqual(parse(xml).map((f) => f.name), [shiftedName, 'after-one.svrnty', 'after-two.svrnty']);
});
