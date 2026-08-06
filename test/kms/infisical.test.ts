import { describe, test, expect, vi } from 'vitest';
import { Knot } from '../../src/index.js';
import { UnknownKeyIdError } from '../../src/errors.js';
import { InfisicalMasterKeyProvider } from '../../src/kms/infisical.js';

const MASTER_KEY = 'infisical-test-master-key-32-by!';

function jsonResponse(status: number, body: unknown): Response {
  return new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json' } });
}

function fakeInfisicalFetch(secrets: Record<string, string>): typeof fetch {
  return vi.fn(async (input: RequestInfo | URL) => {
    const url = new URL(String(input));
    const match = url.pathname.match(/^\/api\/v3\/secrets\/raw\/(.+)$/);
    const name = match ? decodeURIComponent(match[1]!) : undefined;
    const value = name ? secrets[name] : undefined;
    if (value === undefined) return jsonResponse(404, { message: 'not found' });
    return jsonResponse(200, { secret: { secretValue: value } });
  }) as unknown as typeof fetch;
}

describe('InfisicalMasterKeyProvider', () => {
  test('listKeyIds / getCurrentKeyId reflect the configured key map', async () => {
    const provider = new InfisicalMasterKeyProvider({
      token: 'test-token',
      projectId: 'proj-1',
      environment: 'prod',
      keys: { v1: 'MASTER_KEY_V1', v2: 'MASTER_KEY_V2' },
      currentKeyId: 'v2',
      fetch: fakeInfisicalFetch({ MASTER_KEY_V1: 'x', MASTER_KEY_V2: MASTER_KEY }),
    });
    expect(await provider.listKeyIds()).toEqual(['v1', 'v2']);
    expect(await provider.getCurrentKeyId()).toBe('v2');
  });

  test('getKeyMaterial fetches the secret mapped to the key id', async () => {
    const provider = new InfisicalMasterKeyProvider({
      token: 'test-token',
      projectId: 'proj-1',
      environment: 'prod',
      keys: { v1: 'MASTER_KEY_V1' },
      currentKeyId: 'v1',
      fetch: fakeInfisicalFetch({ MASTER_KEY_V1: MASTER_KEY }),
    });
    expect(await provider.getKeyMaterial('v1')).toBe(MASTER_KEY);
  });

  test('sends project/environment/secretPath as query params and a bearer token', async () => {
    const fetchFn = fakeInfisicalFetch({ MASTER_KEY_V1: MASTER_KEY });
    const provider = new InfisicalMasterKeyProvider({
      token: 'test-token',
      projectId: 'proj-1',
      environment: 'prod',
      secretPath: '/knot',
      keys: { v1: 'MASTER_KEY_V1' },
      currentKeyId: 'v1',
      fetch: fetchFn,
    });
    await provider.getKeyMaterial('v1');

    const call = (fetchFn as unknown as ReturnType<typeof vi.fn>).mock.calls[0]!;
    const url = new URL(String(call[0]));
    expect(url.searchParams.get('workspaceId')).toBe('proj-1');
    expect(url.searchParams.get('environment')).toBe('prod');
    expect(url.searchParams.get('secretPath')).toBe('/knot');
    const init = call[1] as RequestInit;
    expect((init.headers as Record<string, string>)['Authorization']).toBe('Bearer test-token');
  });

  test('getKeyMaterial throws UnknownKeyIdError for a key id with no mapping', async () => {
    const provider = new InfisicalMasterKeyProvider({
      token: 'test-token',
      projectId: 'proj-1',
      environment: 'prod',
      keys: { v1: 'MASTER_KEY_V1' },
      currentKeyId: 'v1',
      fetch: fakeInfisicalFetch({ MASTER_KEY_V1: MASTER_KEY }),
    });
    await expect(provider.getKeyMaterial('v2')).rejects.toThrow(UnknownKeyIdError);
  });

  test('getKeyMaterial throws UnknownKeyIdError when Infisical 404s the secret', async () => {
    const provider = new InfisicalMasterKeyProvider({
      token: 'test-token',
      projectId: 'proj-1',
      environment: 'prod',
      keys: { v1: 'MASTER_KEY_V1' },
      currentKeyId: 'v1',
      fetch: fakeInfisicalFetch({}),
    });
    await expect(provider.getKeyMaterial('v1')).rejects.toThrow(UnknownKeyIdError);
  });

  test('constructor rejects empty keys / unknown currentKeyId', () => {
    expect(
      () =>
        new InfisicalMasterKeyProvider({
          token: 't',
          projectId: 'p',
          environment: 'e',
          keys: {},
          currentKeyId: 'v1',
        })
    ).toThrow();
    expect(
      () =>
        new InfisicalMasterKeyProvider({
          token: 't',
          projectId: 'p',
          environment: 'e',
          keys: { v1: 'MASTER_KEY_V1' },
          currentKeyId: 'v2',
        })
    ).toThrow();
  });

  test('end-to-end: Knot.fromProvider builds a working Knot from a mocked Infisical API', async () => {
    const provider = new InfisicalMasterKeyProvider({
      token: 'test-token',
      projectId: 'proj-1',
      environment: 'prod',
      keys: { v1: 'MASTER_KEY_V1' },
      currentKeyId: 'v1',
      fetch: fakeInfisicalFetch({ MASTER_KEY_V1: MASTER_KEY }),
    });
    const knot = await Knot.fromProvider(provider);
    const sealed = await knot.encrypt('tenant-a', 'infisical-backed-secret');
    expect(await knot.decrypt('tenant-a', sealed)).toBe('infisical-backed-secret');
  });
});
