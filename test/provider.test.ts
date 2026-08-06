import { describe, test, expect } from 'vitest';
import { Knot } from '../src/index.js';
import { StaticMasterKeyProvider, EnvMasterKeyProvider } from '../src/provider.js';
import { UnknownKeyIdError, InvalidMasterKeyError, StrictModeViolationError, InvalidEnvelopeError } from '../src/errors.js';

const V1 = 'provider-test-master-key-v1-32-b!';
const V2 = 'provider-test-master-key-v2-32-b!';

describe('StaticMasterKeyProvider', () => {
  test('single key: listKeyIds/getCurrentKeyId/getKeyMaterial', async () => {
    const provider = new StaticMasterKeyProvider({ key: V1 });
    expect(await provider.listKeyIds()).toEqual(['primary']);
    expect(await provider.getCurrentKeyId()).toBe('primary');
    expect(await provider.getKeyMaterial('primary')).toBe(V1);
  });

  test('multi key: preserves ids and honors currentKeyId', async () => {
    const provider = new StaticMasterKeyProvider({
      keys: [
        { id: 'v1', key: V1 },
        { id: 'v2', key: V2 },
      ],
      currentKeyId: 'v2',
    });
    expect(await provider.listKeyIds()).toEqual(['v1', 'v2']);
    expect(await provider.getCurrentKeyId()).toBe('v2');
    expect(await provider.getKeyMaterial('v1')).toBe(V1);
    expect(await provider.getKeyMaterial('v2')).toBe(V2);
  });

  test('defaults currentKeyId to the first key when omitted', async () => {
    const provider = new StaticMasterKeyProvider({ keys: [{ id: 'v1', key: V1 }] });
    expect(await provider.getCurrentKeyId()).toBe('v1');
  });

  test('rejects empty keys array', () => {
    expect(() => new StaticMasterKeyProvider({ keys: [] })).toThrow(InvalidMasterKeyError);
  });

  test('rejects unknown currentKeyId', () => {
    expect(
      () => new StaticMasterKeyProvider({ keys: [{ id: 'v1', key: V1 }], currentKeyId: 'nope' })
    ).toThrow(InvalidMasterKeyError);
  });

  test('getKeyMaterial throws UnknownKeyIdError for unregistered id', async () => {
    const provider = new StaticMasterKeyProvider({ key: V1 });
    await expect(provider.getKeyMaterial('nope')).rejects.toThrow(UnknownKeyIdError);
  });
});

describe('EnvMasterKeyProvider', () => {
  test('single() reads MASTER_KEY by default', async () => {
    process.env.MASTER_KEY = V1;
    try {
      const provider = EnvMasterKeyProvider.single();
      expect(await provider.listKeyIds()).toEqual(['primary']);
      expect(await provider.getCurrentKeyId()).toBe('primary');
      expect(await provider.getKeyMaterial('primary')).toBe(V1);
    } finally {
      delete process.env.MASTER_KEY;
    }
  });

  test('multi key: one env var per rotation version', async () => {
    process.env.KNOT_V1 = V1;
    process.env.KNOT_V2 = V2;
    try {
      const provider = new EnvMasterKeyProvider({
        keys: { v1: 'KNOT_V1', v2: 'KNOT_V2' },
        currentKeyId: 'v2',
      });
      expect(await provider.listKeyIds()).toEqual(['v1', 'v2']);
      expect(await provider.getCurrentKeyId()).toBe('v2');
      expect(await provider.getKeyMaterial('v1')).toBe(V1);
      expect(await provider.getKeyMaterial('v2')).toBe(V2);
    } finally {
      delete process.env.KNOT_V1;
      delete process.env.KNOT_V2;
    }
  });

  test('rejects unknown currentKeyId at construction', () => {
    expect(
      () => new EnvMasterKeyProvider({ keys: { v1: 'KNOT_V1' }, currentKeyId: 'v2' })
    ).toThrow(InvalidMasterKeyError);
  });

  test('getKeyMaterial throws when env var is unset', async () => {
    delete process.env.KNOT_MISSING;
    const provider = new EnvMasterKeyProvider({ keys: { v1: 'KNOT_MISSING' }, currentKeyId: 'v1' });
    await expect(provider.getKeyMaterial('v1')).rejects.toThrow(InvalidMasterKeyError);
  });

  test('getKeyMaterial throws UnknownKeyIdError for unregistered id', async () => {
    const provider = new EnvMasterKeyProvider({ keys: { v1: 'KNOT_V1' }, currentKeyId: 'v1' });
    await expect(provider.getKeyMaterial('v2')).rejects.toThrow(UnknownKeyIdError);
  });
});

describe('Knot.fromProvider', () => {
  test('builds a working Knot from a static provider', async () => {
    const provider = new StaticMasterKeyProvider({ key: V1 });
    const knot = await Knot.fromProvider(provider);
    const sealed = await knot.encrypt('tenant-a', 'secret');
    expect(await knot.decrypt('tenant-a', sealed)).toBe('secret');
  });

  test('resolves every key id up front, so old envelopes decrypt after rotation', async () => {
    const encryptor = await Knot.fromProvider(new StaticMasterKeyProvider({ keys: [{ id: 'v1', key: V1 }] }));
    const sealed = await encryptor.encrypt('tenant-a', 'legacy');

    const rotated = await Knot.fromProvider(
      new StaticMasterKeyProvider({
        keys: [
          { id: 'v1', key: V1 },
          { id: 'v2', key: V2 },
        ],
        currentKeyId: 'v2',
      })
    );

    expect(await rotated.decrypt('tenant-a', sealed)).toBe('legacy');
    const fresh = await rotated.encrypt('tenant-a', 'new');
    expect(fresh).not.toBe(sealed);
  });

  test('propagates strict option to the constructed Knot', async () => {
    const provider = new StaticMasterKeyProvider({ key: V1 });

    const strictDefault = await Knot.fromProvider(provider);
    await expect(strictDefault.decrypt('t', 'not-an-envelope')).rejects.toThrow(StrictModeViolationError);

    const lenient = await Knot.fromProvider(provider, { strict: false });
    // Non-strict skips the StrictModeViolationError check, but the input is
    // still not a parseable envelope — same as `new Knot({ key, strict:
    // false })` would behave.
    await expect(lenient.decrypt('t', 'not-an-envelope')).rejects.toThrow(InvalidEnvelopeError);
  });

  test('works with EnvMasterKeyProvider end-to-end', async () => {
    process.env.MASTER_KEY = V1;
    try {
      const knot = await Knot.fromProvider(EnvMasterKeyProvider.single());
      const sealed = await knot.encrypt('t', 'via-env-provider');
      expect(await knot.decrypt('t', sealed)).toBe('via-env-provider');
    } finally {
      delete process.env.MASTER_KEY;
    }
  });
});
