// Run: npx tsx --test src/lib/sync/cloud/within.test.ts
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { FileTooLarge, FILE_TOO_LARGE_MESSAGE, openWithin, parseJsonWithin, readJsonWithin, readWithin, ResponseBodyMissing } from './within';

const bytes = (n: number, fill = 1): Uint8Array => new Uint8Array(n).fill(fill);
const textBytes = (s: string): Uint8Array => new TextEncoder().encode(s);

function mockFile(size: number, read: () => Promise<ArrayBuffer>) {
  return { size, arrayBuffer: read };
}

function streamedResponse(chunks: Uint8Array[], headers: Record<string, string> = {}, onCancel?: () => void): Response {
  let at = 0;
  const stream = new ReadableStream<Uint8Array>({
    pull(controller) {
      if (at >= chunks.length) controller.close();
      else controller.enqueue(chunks[at++]);
    },
    cancel() { onCancel?.(); },
  });
  return new Response(stream, { headers });
}

test('openWithin: one byte too many is refused by size before the read method is called; exactly the limit opens', async () => {
  let reads = 0;
  const tooBig = mockFile(6, async () => { reads++; return new ArrayBuffer(6); });
  await assert.rejects(openWithin(tooBig, 5), (err: unknown) => err instanceof FileTooLarge && (err as Error).message === FILE_TOO_LARGE_MESSAGE);
  assert.equal(reads, 0, 'not one byte was read');

  const exact = mockFile(5, async () => new ArrayBuffer(5));
  assert.equal((await openWithin(exact, 5)).byteLength, 5);
});

test('readWithin: a Content-Length one byte over the limit refuses at once, cancels the body without waiting, and never reads it', async () => {
  let touched = 0;
  let cancelled = 0;
  const response = {
    headers: new Headers({ 'content-length': '6' }),
    body: {
      cancel: () => { cancelled++; return new Promise(() => { }); },
      getReader: () => { touched++; throw new Error('body was read'); },
    },
  } as unknown as Response;
  await assert.rejects(readWithin(response, 5), (err: unknown) => err instanceof FileTooLarge);
  assert.equal(touched, 0);
  assert.equal(cancelled, 1);
});

test('readWithin: no Content-Length still counts the body, stops at the first piece over the limit, cancels the stream, and hands nothing on', async () => {
  let cancelled = 0;
  const response = streamedResponse([bytes(3), bytes(3), bytes(3)], {}, () => { cancelled++; });
  await assert.rejects(readWithin(response, 5), (err: unknown) => err instanceof FileTooLarge);
  assert.equal(cancelled, 1);
});

test('readWithin: a too-low Content-Length is not trusted; the packed/larger body is still counted and stopped', async () => {
  let cancelled = 0;
  const response = streamedResponse([bytes(4), bytes(4)], { 'content-length': '2' }, () => { cancelled++; });
  await assert.rejects(readWithin(response, 5), (err: unknown) => err instanceof FileTooLarge);
  assert.equal(cancelled, 1);
});

test('readWithin: exactly the limit opens and preserves the bytes in order', async () => {
  const response = streamedResponse([textBytes('ab'), textBytes('cde')]);
  const out = new TextDecoder().decode(await readWithin(response, 5));
  assert.equal(out, 'abcde');
});

test('parseJsonWithin: deep-input RangeError and ordinary SyntaxError both become the ordinary unreadable-response outcome', () => {
  const realParse = JSON.parse;
  JSON.parse = (() => { throw new RangeError('Maximum call stack size exceeded'); }) as typeof JSON.parse;
  try {
    assert.throws(() => parseJsonWithin('[[[', 'Token exchange failed: unreadable response'), (err: unknown) => err instanceof Error && !(err instanceof RangeError) && err.message === 'Token exchange failed: unreadable response');
  } finally {
    JSON.parse = realParse;
  }
  assert.throws(() => parseJsonWithin('not json', 'Failed to list files: unreadable response'), /Failed to list files: unreadable response/);
});

test('readJsonWithin: FileTooLarge passes through unchanged instead of becoming a parse/read failure', async () => {
  const response = streamedResponse([bytes(4)], { 'content-length': '4' });
  await assert.rejects(readJsonWithin(response, 3, 'ordinary'), (err: unknown) => err instanceof FileTooLarge && (err as Error).message === FILE_TOO_LARGE_MESSAGE);
});


test('readWithin: a streaming refusal does not wait for a cancel that never settles', async () => {
  let cancelCalls = 0;
  let readCalls = 0;
  const reader = {
    read: async () => {
      readCalls++;
      return { done: false, value: bytes(6) };
    },
    cancel: () => { cancelCalls++; return new Promise<void>(() => { }); },
    releaseLock: () => { },
  };
  const response = {
    headers: new Headers(),
    body: { getReader: () => reader },
  } as unknown as Response;
  const rejection = assert.rejects(readWithin(response, 5), (err: unknown) => err instanceof FileTooLarge);
  const outcome = await Promise.race([
    rejection.then(() => 'rejected'),
    new Promise((resolve) => setTimeout(() => resolve('still waiting'), 50)),
  ]);
  assert.equal(outcome, 'rejected');
  assert.equal(cancelCalls, 1);
  assert.equal(readCalls, 1);
});

test('readWithin: no body is a failure, never an empty successful buffer', async () => {
  await assert.rejects(readWithin(new Response(null), 5), (err: unknown) => err instanceof ResponseBodyMissing);
  await assert.rejects(
    readWithin(new Response(null), 5, { missingBodyMessage: 'Failed to download file: unreadable response' }),
    (err: unknown) => err instanceof Error && !(err instanceof ResponseBodyMissing) && err.message === 'Failed to download file: unreadable response',
  );
});

test('readJsonWithin: no body and valid JSON null both become the ordinary unreadable-answer failure', async () => {
  await assert.rejects(
    readJsonWithin(new Response(null), 64, 'Failed to list files: unreadable response'),
    (err: unknown) => err instanceof Error && err.message === 'Failed to list files: unreadable response',
  );
  await assert.rejects(
    readJsonWithin(new Response('null'), 64, 'Failed to list files: unreadable response'),
    (err: unknown) => err instanceof Error && err.message === 'Failed to list files: unreadable response',
  );
});
