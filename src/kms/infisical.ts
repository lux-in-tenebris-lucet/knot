import type { MasterKeyProvider } from '../provider.js';
import { UnknownKeyIdError } from '../errors.js';

type FetchLike = typeof fetch;

export interface InfisicalMasterKeyProviderOptions {
  /** Infisical instance base URL. Default: `"https://app.infisical.com"`. */
  siteUrl?: string;
  /** Access token (from a machine identity / universal auth login). */
  token: string;
  projectId: string;
  environment: string;
  /** Secret path within the environment. Default: `"/"`. */
  secretPath?: string;
  /** Map of Knot key id -> Infisical secret name holding that version's key material. */
  keys: Record<string, string>;
  currentKeyId: string;
  /** Override `fetch` (for tests, or non-global fetch runtimes). */
  fetch?: FetchLike;
}

/**
 * Master key provider backed by Infisical.
 *
 * Rotation isn't modeled via Infisical's own secret-version history (not
 * all plans/self-hosted setups expose it uniformly) — instead, following
 * the same pattern as `EnvMasterKeyProvider`, each Knot key id maps to its
 * own distinct secret name (e.g. `MASTER_KEY_V1`, `MASTER_KEY_V2`). Rotate
 * by adding a new secret and pointing `currentKeyId` at it; old secrets
 * stay around so old envelopes keep decrypting.
 *
 * Infisical only ever holds the master key — per-tenant derivation and
 * AES-GCM sealing still happen locally, identically to the env-var
 * deployment mode.
 *
 * ```ts
 * import { Knot } from 'knot-tenant-encryption';
 * import { InfisicalMasterKeyProvider } from 'knot-tenant-encryption/kms';
 *
 * const provider = new InfisicalMasterKeyProvider({
 *   token: process.env.INFISICAL_TOKEN!,
 *   projectId: process.env.INFISICAL_PROJECT_ID!,
 *   environment: 'prod',
 *   keys: { v1: 'MASTER_KEY_V1' },
 *   currentKeyId: 'v1',
 * });
 * const knot = await Knot.fromProvider(provider);
 * ```
 *
 * Pure `fetch` — no Infisical SDK required.
 */
export class InfisicalMasterKeyProvider implements MasterKeyProvider {
  readonly #opts: InfisicalMasterKeyProviderOptions;

  constructor(opts: InfisicalMasterKeyProviderOptions) {
    if (Object.keys(opts.keys).length === 0) {
      throw new Error('InfisicalMasterKeyProvider: `keys` must be non-empty');
    }
    if (!(opts.currentKeyId in opts.keys)) {
      throw new Error(`InfisicalMasterKeyProvider: currentKeyId "${opts.currentKeyId}" not found in keys`);
    }
    this.#opts = opts;
  }

  async listKeyIds(): Promise<string[]> {
    return Object.keys(this.#opts.keys);
  }

  async getCurrentKeyId(): Promise<string> {
    return this.#opts.currentKeyId;
  }

  async getKeyMaterial(keyId: string): Promise<string> {
    const secretName = this.#opts.keys[keyId];
    if (secretName === undefined) throw new UnknownKeyIdError(keyId);

    const base = this.#opts.siteUrl ?? 'https://app.infisical.com';
    const url = new URL(`${trimTrailingSlash(base)}/api/v3/secrets/raw/${encodeURIComponent(secretName)}`);
    url.searchParams.set('workspaceId', this.#opts.projectId);
    url.searchParams.set('environment', this.#opts.environment);
    url.searchParams.set('secretPath', this.#opts.secretPath ?? '/');

    const f = this.#opts.fetch ?? globalThis.fetch;
    if (!f) {
      throw new Error('InfisicalMasterKeyProvider: no global `fetch` available; pass `fetch` explicitly');
    }

    const res = await f(url.toString(), { headers: { Authorization: `Bearer ${this.#opts.token}` } });
    if (res.status === 404) throw new UnknownKeyIdError(keyId);
    if (!res.ok) {
      throw new Error(`Infisical: fetching secret "${secretName}" failed: ${res.status} ${await res.text()}`);
    }

    const body = (await res.json()) as { secret?: { secretValue?: unknown } };
    const value = body.secret?.secretValue;
    if (typeof value !== 'string') {
      throw new Error(`Infisical: secret "${secretName}" has no string "secretValue"`);
    }
    return value;
  }
}

function trimTrailingSlash(s: string): string {
  return s.endsWith('/') ? s.slice(0, -1) : s;
}
