import { describe, test, expect, vi } from 'vitest';
import { Knot } from '../../src/index.js';
import { UnknownKeyIdError } from '../../src/errors.js';
import { AwsKmsMasterKeyProvider } from '../../src/kms/aws-kms.js';

const MASTER_KEY_BYTES = new TextEncoder().encode('aws-kms-test-master-key-32-bytes');
const FAKE_BLOB_V1 = Buffer.from('fake-ciphertext-blob-v1').toString('base64');
const FAKE_BLOB_V2 = Buffer.from('fake-ciphertext-blob-v2').toString('base64');

describe('AwsKmsMasterKeyProvider', () => {
  test('listKeyIds / getCurrentKeyId reflect configured versions', async () => {
    const provider = new AwsKmsMasterKeyProvider({
      keys: [
        { id: 'v1', ciphertextBlob: FAKE_BLOB_V1 },
        { id: 'v2', ciphertextBlob: FAKE_BLOB_V2 },
      ],
      currentKeyId: 'v2',
      decrypt: vi.fn(),
    });
    expect(await provider.listKeyIds()).toEqual(['v1', 'v2']);
    expect(await provider.getCurrentKeyId()).toBe('v2');
  });

  test('getKeyMaterial calls the injected decrypt function with the decoded blob', async () => {
    const decrypt = vi.fn(async () => MASTER_KEY_BYTES);
    const provider = new AwsKmsMasterKeyProvider({
      keys: [{ id: 'v1', ciphertextBlob: FAKE_BLOB_V1, keyId: 'arn:aws:kms:...', encryptionContext: { tenant: 'x' } }],
      currentKeyId: 'v1',
      decrypt,
    });

    const material = await provider.getKeyMaterial('v1');
    expect(material).toBe(MASTER_KEY_BYTES);
    expect(decrypt).toHaveBeenCalledTimes(1);
    const call = decrypt.mock.calls[0]![0];
    expect(new TextDecoder().decode(call.ciphertextBlob)).toBe('fake-ciphertext-blob-v1');
    expect(call.keyId).toBe('arn:aws:kms:...');
    expect(call.encryptionContext).toEqual({ tenant: 'x' });
  });

  test('caches resolved key material — decrypt is called at most once per key id', async () => {
    const decrypt = vi.fn(async () => MASTER_KEY_BYTES);
    const provider = new AwsKmsMasterKeyProvider({
      keys: [{ id: 'v1', ciphertextBlob: FAKE_BLOB_V1 }],
      currentKeyId: 'v1',
      decrypt,
    });

    await provider.getKeyMaterial('v1');
    await provider.getKeyMaterial('v1');
    await provider.getKeyMaterial('v1');
    expect(decrypt).toHaveBeenCalledTimes(1);
  });

  test('accepts raw Uint8Array ciphertext blobs (no base64 decoding)', async () => {
    const rawBlob = new Uint8Array([1, 2, 3, 4]);
    const decrypt = vi.fn(async () => MASTER_KEY_BYTES);
    const provider = new AwsKmsMasterKeyProvider({
      keys: [{ id: 'v1', ciphertextBlob: rawBlob }],
      currentKeyId: 'v1',
      decrypt,
    });

    await provider.getKeyMaterial('v1');
    expect(decrypt.mock.calls[0]![0].ciphertextBlob).toBe(rawBlob);
  });

  test('getKeyMaterial throws UnknownKeyIdError for an unconfigured id', async () => {
    const provider = new AwsKmsMasterKeyProvider({
      keys: [{ id: 'v1', ciphertextBlob: FAKE_BLOB_V1 }],
      currentKeyId: 'v1',
      decrypt: vi.fn(),
    });
    await expect(provider.getKeyMaterial('v2')).rejects.toThrow(UnknownKeyIdError);
  });

  test('constructor rejects empty keys / unknown currentKeyId', () => {
    expect(() => new AwsKmsMasterKeyProvider({ keys: [], currentKeyId: 'v1' })).toThrow();
    expect(
      () => new AwsKmsMasterKeyProvider({ keys: [{ id: 'v1', ciphertextBlob: FAKE_BLOB_V1 }], currentKeyId: 'v2' })
    ).toThrow();
  });

  test('without an injected `decrypt` and without the SDK installed, fails with an actionable install message', async () => {
    const provider = new AwsKmsMasterKeyProvider({
      keys: [{ id: 'v1', ciphertextBlob: FAKE_BLOB_V1 }],
      currentKeyId: 'v1',
    });
    await expect(provider.getKeyMaterial('v1')).rejects.toThrow(/@aws-sdk\/client-kms/);
  });

  test('end-to-end: Knot.fromProvider builds a working Knot from a mocked KMS decrypt', async () => {
    const decrypt = vi.fn(async () => MASTER_KEY_BYTES);
    const provider = new AwsKmsMasterKeyProvider({
      keys: [{ id: 'v1', ciphertextBlob: FAKE_BLOB_V1 }],
      currentKeyId: 'v1',
      decrypt,
    });

    const knot = await Knot.fromProvider(provider);
    const sealed = await knot.encrypt('tenant-a', 'kms-backed-secret');
    expect(await knot.decrypt('tenant-a', sealed)).toBe('kms-backed-secret');
  });
});
