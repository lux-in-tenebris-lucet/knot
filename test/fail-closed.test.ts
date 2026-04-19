import { describe, test, expect } from 'vitest';
import { Knot, StrictModeViolationError, InvalidEnvelopeError, DecryptionFailedError } from '../src/index.js';

const MK = 'fail-closed-test-key-32-bytes-xyz';

describe('fail-closed behavior', () => {
  test('strict mode rejects plaintext input on decrypt', async () => {
    const knot = new Knot({ key: MK });
    await expect(knot.decrypt('t', 'not-an-envelope')).rejects.toThrow(StrictModeViolationError);
  });

  test('strict mode rejects non-envelope-prefixed base64', async () => {
    const knot = new Knot({ key: MK });
    await expect(knot.decrypt('t', 'k2.somethingelse')).rejects.toThrow(StrictModeViolationError);
  });

  test('malformed envelope body throws InvalidEnvelopeError', async () => {
    const knot = new Knot({ key: MK });
    await expect(knot.decrypt('t', 'k1.notvalidbase64!!!')).rejects.toThrow();
  });

  test('truncated envelope throws InvalidEnvelopeError', async () => {
    const knot = new Knot({ key: MK });
    const sealed = await knot.encrypt('t', 'hello');
    const truncated = sealed.substring(0, sealed.length - 20);
    await expect(knot.decrypt('t', truncated)).rejects.toThrow(InvalidEnvelopeError);
  });

  test('tampered ciphertext byte fails decryption', async () => {
    const knot = new Knot({ key: MK });
    const sealed = await knot.encrypt('t', 'this is a secret');
    const lastChar = sealed[sealed.length - 1]!;
    const replacement = lastChar === 'A' ? 'B' : 'A';
    const tampered = sealed.substring(0, sealed.length - 1) + replacement;
    await expect(knot.decrypt('t', tampered)).rejects.toThrow();
  });

  test('strict mode is the default', async () => {
    const knot = new Knot({ key: MK });
    await expect(knot.decrypt('t', 'plaintext leak')).rejects.toThrow(StrictModeViolationError);
  });

  test('unknown key id fails cleanly', async () => {
    const knot1 = new Knot({ keys: [{ id: 'a', key: MK }] });
    const sealed = await knot1.encrypt('t', 'x');

    const knot2 = new Knot({ keys: [{ id: 'b', key: 'b-master-key-32-bytes-abcdefghij' }] });
    await expect(knot2.decrypt('t', sealed)).rejects.toThrow();
  });
});
