import { describe, test, expect } from 'vitest';
import { Knot, DecryptionFailedError } from '../src/index.js';

const MK = 'aad-test-master-key-32-bytes-abcd';

describe('aad binding (core)', () => {
  test('encrypt+decrypt with matching aad round-trips', async () => {
    const knot = new Knot({ key: MK });
    const sealed = await knot.encrypt('t', 'x', { aad: 'email' });
    const plain  = await knot.decrypt('t', sealed, { aad: 'email' });
    expect(plain).toBe('x');
  });

  test('decrypt without aad fails when encrypted with aad', async () => {
    const knot = new Knot({ key: MK });
    const sealed = await knot.encrypt('t', 'x', { aad: 'email' });
    await expect(knot.decrypt('t', sealed)).rejects.toThrow(DecryptionFailedError);
  });

  test('decrypt with different aad fails', async () => {
    const knot = new Knot({ key: MK });
    const sealed = await knot.encrypt('t', 'x', { aad: 'email' });
    await expect(knot.decrypt('t', sealed, { aad: 'apiKey' })).rejects.toThrow(
      DecryptionFailedError
    );
  });

  test('decrypt with aad fails when encrypted without aad', async () => {
    const knot = new Knot({ key: MK });
    const sealed = await knot.encrypt('t', 'x');
    await expect(knot.decrypt('t', sealed, { aad: 'email' })).rejects.toThrow(
      DecryptionFailedError
    );
  });

  test('aad prevents field-swap attack within the same tenant', async () => {
    const knot = new Knot({ key: MK });
    const emailCiphertext = await knot.encrypt('t', 'user@example.com', { aad: 'email' });
    // Attacker with DB write access copies email ciphertext into apiKey column.
    // On read, app expects aad="apiKey" — decrypt must fail.
    await expect(knot.decrypt('t', emailCiphertext, { aad: 'apiKey' })).rejects.toThrow();
  });

  test('rewrap preserves aad binding (does not change data AAD)', async () => {
    const dual = new Knot({
      keys: [
        { id: 'v1', key: MK },
        { id: 'v2', key: 'aad-test-master-rotation-32-byt!' },
      ],
      currentKeyId: 'v2',
    });
    const v1 = new Knot({ keys: [{ id: 'v1', key: MK }] });
    const sealed = await v1.encrypt('t', 'secret', { aad: 'email' });
    const rewrapped = await dual.rewrap('t', sealed);
    const plain = await dual.decrypt('t', rewrapped, { aad: 'email' });
    expect(plain).toBe('secret');
  });
});
