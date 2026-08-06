import { describe, test, expect, vi } from 'vitest';
import { Knot } from '../../src/index.js';
import { UnknownKeyIdError } from '../../src/errors.js';
import { VaultMasterKeyProvider } from '../../src/kms/vault.js';

const MASTER_KEY = 'vault-test-master-key-32-bytes!!';

function jsonResponse(status: number, body: unknown): Response {
  return new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json' } });
}

/** A fake Vault KV v2 mount holding one secret with two versions. */
function fakeVaultFetch(): typeof fetch {
  const versions: Record<string, { key: string }> = {
    '1': { key: 'vault-old-master-key-32-bytes!!!' },
    '2': { key: MASTER_KEY },
  };

  return vi.fn(async (input: RequestInfo | URL) => {
    const url = new URL(String(input));

    if (url.pathname === '/v1/secret/metadata/knot/master-key') {
      return jsonResponse(200, {
        data: {
          current_version: 2,
          versions: {
            '1': { destroyed: false },
            '2': { destroyed: false },
          },
        },
      });
    }

    if (url.pathname === '/v1/secret/data/knot/master-key') {
      const version = url.searchParams.get('version');
      const entry = version ? versions[version] : undefined;
      if (!entry) return jsonResponse(404, { errors: [] });
      return jsonResponse(200, { data: { data: entry } });
    }

    return jsonResponse(404, { errors: ['not found'] });
  }) as unknown as typeof fetch;
}

describe('VaultMasterKeyProvider (KV v2)', () => {
  test('listKeyIds reflects non-destroyed KV v2 versions', async () => {
    const provider = new VaultMasterKeyProvider({
      address: 'https://vault.example.com:8200',
      token: 'test-token',
      path: 'knot/master-key',
      fetch: fakeVaultFetch(),
    });
    expect(await provider.listKeyIds()).toEqual(['1', '2']);
  });

  test('getCurrentKeyId defaults to KV v2 current_version', async () => {
    const provider = new VaultMasterKeyProvider({
      address: 'https://vault.example.com:8200',
      token: 'test-token',
      path: 'knot/master-key',
      fetch: fakeVaultFetch(),
    });
    expect(await provider.getCurrentKeyId()).toBe('2');
  });

  test('currentKeyId option overrides KV v2 current_version', async () => {
    const provider = new VaultMasterKeyProvider({
      address: 'https://vault.example.com:8200',
      token: 'test-token',
      path: 'knot/master-key',
      currentKeyId: '1',
      fetch: fakeVaultFetch(),
    });
    expect(await provider.getCurrentKeyId()).toBe('1');
  });

  test('getKeyMaterial reads the requested version and field', async () => {
    const provider = new VaultMasterKeyProvider({
      address: 'https://vault.example.com:8200',
      token: 'test-token',
      path: 'knot/master-key',
      fetch: fakeVaultFetch(),
    });
    expect(await provider.getKeyMaterial('2')).toBe(MASTER_KEY);
  });

  test('getKeyMaterial sends the Vault token header', async () => {
    const fetchFn = fakeVaultFetch();
    const provider = new VaultMasterKeyProvider({
      address: 'https://vault.example.com:8200',
      token: 'test-token',
      path: 'knot/master-key',
      fetch: fetchFn,
    });
    await provider.getKeyMaterial('2');
    const call = (fetchFn as unknown as ReturnType<typeof vi.fn>).mock.calls.at(-1)!;
    const init = call[1] as RequestInit;
    expect((init.headers as Record<string, string>)['X-Vault-Token']).toBe('test-token');
  });

  test('getKeyMaterial throws UnknownKeyIdError on a 404 (missing version)', async () => {
    const provider = new VaultMasterKeyProvider({
      address: 'https://vault.example.com:8200',
      token: 'test-token',
      path: 'knot/master-key',
      fetch: fakeVaultFetch(),
    });
    await expect(provider.getKeyMaterial('99')).rejects.toThrow(UnknownKeyIdError);
  });

  test('trims a trailing slash on the Vault address', async () => {
    const provider = new VaultMasterKeyProvider({
      address: 'https://vault.example.com:8200/',
      token: 'test-token',
      path: 'knot/master-key',
      fetch: fakeVaultFetch(),
    });
    expect(await provider.getKeyMaterial('2')).toBe(MASTER_KEY);
  });

  test('end-to-end: Knot.fromProvider builds a working Knot from a mocked Vault KV v2', async () => {
    const provider = new VaultMasterKeyProvider({
      address: 'https://vault.example.com:8200',
      token: 'test-token',
      path: 'knot/master-key',
      fetch: fakeVaultFetch(),
    });
    const knot = await Knot.fromProvider(provider);
    const sealed = await knot.encrypt('tenant-a', 'vault-backed-secret');
    expect(await knot.decrypt('tenant-a', sealed)).toBe('vault-backed-secret');
  });
});
