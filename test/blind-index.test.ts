import { describe, test, expect } from 'vitest';
import { BlindIndex } from '../src/index.js';

const MK = 'blind-index-test-master-32-bytes!';

describe('BlindIndex', () => {
  test('same (tenant, field, value) → same output', async () => {
    const bi = new BlindIndex({ key: MK });
    const a = await bi.compute('alice', 'email', 'user@example.com');
    const b = await bi.compute('alice', 'email', 'user@example.com');
    expect(a).toBe(b);
  });

  test('different tenants produce different outputs for same value', async () => {
    const bi = new BlindIndex({ key: MK });
    const a = await bi.compute('alice', 'email', 'user@example.com');
    const b = await bi.compute('bob', 'email', 'user@example.com');
    expect(a).not.toBe(b);
  });

  test('different fields produce different outputs for same value', async () => {
    const bi = new BlindIndex({ key: MK });
    const a = await bi.compute('t', 'email', 'same');
    const b = await bi.compute('t', 'username', 'same');
    expect(a).not.toBe(b);
  });

  test('different master keys produce different outputs', async () => {
    const a = new BlindIndex({ key: MK });
    const b = new BlindIndex({ key: 'blind-index-different-master-32!' });
    const va = await a.compute('t', 'f', 'v');
    const vb = await b.compute('t', 'f', 'v');
    expect(va).not.toBe(vb);
  });

  test('output length matches outputBytes option', async () => {
    const bi = new BlindIndex({ key: MK, outputBytes: 8 });
    const v = await bi.compute('t', 'f', 'hello');
    // 8 bytes → 11 chars of base64url (unpadded)
    expect(v.length).toBe(11);
  });
});
