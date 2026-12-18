import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readShared } from '../src/pwa/share.ts';

// Invented values only.
test('a shared link and message fill the form fields', () => {
  assert.deepEqual(readShared('?title=Bank&text=Your%20card%20is%20stopped&url=https%3A%2F%2Finvented.example%2Fx'),
    { url: 'https://invented.example/x', text: 'Bank\nYour card is stopped' });
});

test('a title equal to the text is not repeated', () => {
  assert.deepEqual(readShared('?title=Hello&text=Hello'), { url: '', text: 'Hello' });
});

test('no share parameters means no shared input', () => {
  assert.equal(readShared(''), null);
  assert.equal(readShared('?lang=ar'), null);
  assert.equal(readShared('?text=%20%20'), null);
});

test('shared values are cut to the form limits', () => {
  const long = 'a'.repeat(6000);
  const shared = readShared(`?text=${long}&url=https://invented.example/${long}`);
  assert.equal(shared?.text.length, 5000);
  assert.equal(shared?.url.length, 2048);
});
