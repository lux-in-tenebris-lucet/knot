import { describe, test, expect } from 'vitest';
import { Knot } from '../src/index.js';

const OLD = 'rotation-old-master-32-bytes-abc!';
const NEW = 'rotation-new-master-32-bytes-xyz!';

describe('master-key rotation', () => {
  test('envelope encrypted with old key can be decrypted by Knot holding both', async () => {
    const encryptor = new Knot({ keys: [{ id: 'v1', key: OLD }] });
    const sealed = await encryptor.encrypt('t', 'legacy-secret');

    const dual = new Knot({
      keys: [
        { id: 'v1', key: OLD },
        { id: 'v2', key: NEW },
      ],
      currentKeyId: 'v2',
    });

    const plain = await dual.decrypt('t', sealed);
    expect(plain).toBe('legacy-secret');
  });

  test('new encryptions use currentKeyId', async () => {
    const dual = new Knot({
      keys: [
        { id: 'v1', key: OLD },
        { id: 'v2', key: NEW },
      ],
      currentKeyId: 'v2',
    });
    const sealed = await dual.encrypt('t', 'fresh');
    expect(sealed).toContain('k1.');
    const onlyNew = new Knot({ keys: [{ id: 'v2', key: NEW }] });
    const back = await onlyNew.decrypt('t', sealed);
    expect(back).toBe('fresh');
  });

  test('rewrap migrates ciphertext to new key without decrypting plaintext outside', async () => {
    const dual = new Knot({
      keys: [
        { id: 'v1', key: OLD },
        { id: 'v2', key: NEW },
      ],
      currentKeyId: 'v2',
    });

    const encV1 = new Knot({ keys: [{ id: 'v1', key: OLD }] });
    const sealedV1 = await encV1.encrypt('t', 'rewrap-me');

    const sealedV2 = await dual.rewrap('t', sealedV1);
    expect(sealedV2).not.toBe(sealedV1);

    const onlyNew = new Knot({ keys: [{ id: 'v2', key: NEW }] });
    const plain = await onlyNew.decrypt('t', sealedV2);
    expect(plain).toBe('rewrap-me');
  });

  test('rewrap is idempotent when already at current', async () => {
    const dual = new Knot({
      keys: [
        { id: 'v1', key: OLD },
        { id: 'v2', key: NEW },
      ],
      currentKeyId: 'v2',
    });
    const sealed = await dual.encrypt('t', 'x');
    const rewrapped = await dual.rewrap('t', sealed);
    expect(rewrapped).toBe(sealed);
  });

  test('rewrap fails if old keyId not registered', async () => {
    const encV1 = new Knot({ keys: [{ id: 'v1', key: OLD }] });
    const sealedV1 = await encV1.encrypt('t', 'x');

    const newOnly = new Knot({ keys: [{ id: 'v2', key: NEW }] });
    await expect(newOnly.rewrap('t', sealedV1, 'v2')).rejects.toThrow();
  });
});
