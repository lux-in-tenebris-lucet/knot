import { describe, test, expect } from 'vitest';
import fc from 'fast-check';
import { Knot } from '../src/index.js';

const MK = 'test-master-key-32-bytes-abcdefg!'; // 32 bytes

describe('Knot round-trip', () => {
  test('encrypt then decrypt recovers plaintext', async () => {
    const knot = new Knot({ key: MK });
    const sealed = await knot.encrypt('tenant-abc', 'sk_live_1234567890');
    expect(sealed.startsWith('k1.')).toBe(true);
    const plain = await knot.decrypt('tenant-abc', sealed);
    expect(plain).toBe('sk_live_1234567890');
  });

  test('encrypt emits different ciphertext each call (random DEK + nonce)', async () => {
    const knot = new Knot({ key: MK });
    const a = await knot.encrypt('t', 'same-plaintext');
    const b = await knot.encrypt('t', 'same-plaintext');
    expect(a).not.toBe(b);
  });

  test('wrong tenantId on decrypt fails', async () => {
    const knot = new Knot({ key: MK });
    const sealed = await knot.encrypt('alice', 'secret');
    await expect(knot.decrypt('bob', sealed)).rejects.toThrow();
  });

  test('wrong master key on decrypt fails', async () => {
    const a = new Knot({ key: MK });
    const sealed = await a.encrypt('t', 'secret');
    const b = new Knot({ key: 'different-master-32-bytes-xxxxxx' });
    await expect(b.decrypt('t', sealed)).rejects.toThrow();
  });

  test('empty string plaintext round-trips', async () => {
    const knot = new Knot({ key: MK });
    const sealed = await knot.encrypt('t', '');
    const plain = await knot.decrypt('t', sealed);
    expect(plain).toBe('');
  });

  test('binary plaintext via decryptBytes', async () => {
    const knot = new Knot({ key: MK });
    const input = new Uint8Array([0, 1, 2, 254, 255]);
    const sealed = await knot.encrypt('t', input);
    const out = await knot.decryptBytes('t', sealed);
    expect([...out]).toEqual([...input]);
  });

  test('rejects empty tenantId', async () => {
    const knot = new Knot({ key: MK });
    await expect(knot.encrypt('', 'x')).rejects.toThrow(TypeError);
  });

  test('property: round-trip for arbitrary tenant + plaintext', async () => {
    const knot = new Knot({ key: MK });
    await fc.assert(
      fc.asyncProperty(
        fc.string({ minLength: 1, maxLength: 64 }),
        fc.string({ minLength: 0, maxLength: 1024 }),
        async (tenant, plain) => {
          const sealed = await knot.encrypt(tenant, plain);
          const back = await knot.decrypt(tenant, sealed);
          return back === plain;
        }
      ),
      { numRuns: 50 }
    );
  });

  test('fromEnv reads MASTER_KEY', () => {
    const prev = process.env['MASTER_KEY'];
    process.env['MASTER_KEY'] = MK;
    try {
      const knot = Knot.fromEnv();
      expect(knot.currentKeyId).toBe('primary');
    } finally {
      if (prev === undefined) delete process.env['MASTER_KEY'];
      else process.env['MASTER_KEY'] = prev;
    }
  });

  test('fromEnv throws when env var missing', () => {
    const prev = process.env['MASTER_KEY_NONEXISTENT'];
    delete process.env['MASTER_KEY_NONEXISTENT'];
    expect(() => Knot.fromEnv('MASTER_KEY_NONEXISTENT')).toThrow();
    if (prev !== undefined) process.env['MASTER_KEY_NONEXISTENT'] = prev;
  });
});
