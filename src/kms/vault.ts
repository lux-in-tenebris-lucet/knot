import type { MasterKeyProvider } from '../provider.js';
import { UnknownKeyIdError } from '../errors.js';

type FetchLike = typeof fetch;

export interface VaultMasterKeyProviderOptions {
  /** Vault server address, e.g. `https://vault.example.com:8200`. */
  address: string;
  /** Vault token used to authenticate requests. */
  token: string;
  /** KV v2 secrets engine mount path. Default: `"secret"`. */
  mount?: string;
  /** Path within the mount holding the master key secret, e.g. `"knot/master-key"`. */
  path: string;
  /** Field within the secret payload holding the raw key material. Default: `"key"`. */
  field?: string;
  /**
   * Pin the key id used for new encryptions instead of trusting KV v2's
   * `current_version`. Useful if you want to stage a new version before
   * cutting over to it.
   */
  currentKeyId?: string;
  /** Override `fetch` (for tests, or non-global fetch runtimes). */
  fetch?: FetchLike;
}

interface VaultMetadata {
  current_version: number;
  versions: Record<string, { destroyed?: boolean; deletion_time?: string }>;
}

/**
 * Master key provider backed by HashiCorp Vault's KV v2 secrets engine.
 *
 * Each write to the secret path (`vault kv put secret/knot/master-key
 * key=...`) creates a new KV v2 version. Knot's rotation model maps
 * directly onto that: the version number becomes the key id, so old
 * versions stay readable (and thus old envelopes stay decryptable) for as
 * long as KV v2 retains them.
 *
 * As with the AWS KMS provider, Vault only ever holds the *master* key —
 * per-tenant derivation and AES-GCM sealing happen locally, identically to
 * the env-var deployment mode.
 *
 * ```ts
 * import { Knot } from 'knot-tenant-encryption';
 * import { VaultMasterKeyProvider } from 'knot-tenant-encryption/kms';
 *
 * const provider = new VaultMasterKeyProvider({
 *   address: process.env.VAULT_ADDR!,
 *   token: process.env.VAULT_TOKEN!,
 *   path: 'knot/master-key',
 * });
 * const knot = await Knot.fromProvider(provider);
 * ```
 *
 * Pure `fetch` — no Vault SDK required.
 */
export class VaultMasterKeyProvider implements MasterKeyProvider {
  readonly #opts: VaultMasterKeyProviderOptions;

  constructor(opts: VaultMasterKeyProviderOptions) {
    this.#opts = opts;
  }

  async listKeyIds(): Promise<string[]> {
    const meta = await this.#metadata();
    return Object.entries(meta.versions)
      .filter(([, v]) => !v.destroyed)
      .map(([version]) => version);
  }

  async getCurrentKeyId(): Promise<string> {
    if (this.#opts.currentKeyId) return this.#opts.currentKeyId;
    const meta = await this.#metadata();
    return String(meta.current_version);
  }

  async getKeyMaterial(keyId: string): Promise<string> {
    const mount = this.#opts.mount ?? 'secret';
    const field = this.#opts.field ?? 'key';
    const url = `${trimTrailingSlash(this.#opts.address)}/v1/${mount}/data/${this.#opts.path}?version=${encodeURIComponent(keyId)}`;

    const res = await this.#fetch(url, { headers: { 'X-Vault-Token': this.#opts.token } });
    if (res.status === 404) throw new UnknownKeyIdError(keyId);
    if (!res.ok) {
      throw new Error(`Vault: reading secret "${this.#opts.path}" version ${keyId} failed: ${res.status} ${await res.text()}`);
    }

    const body = (await res.json()) as { data?: { data?: Record<string, unknown> } };
    const value = body.data?.data?.[field];
    if (typeof value !== 'string') {
      throw new Error(`Vault: secret "${this.#opts.path}" version ${keyId} has no string field "${field}"`);
    }
    return value;
  }

  async #metadata(): Promise<VaultMetadata> {
    const mount = this.#opts.mount ?? 'secret';
    const url = `${trimTrailingSlash(this.#opts.address)}/v1/${mount}/metadata/${this.#opts.path}`;

    const res = await this.#fetch(url, { headers: { 'X-Vault-Token': this.#opts.token } });
    if (!res.ok) {
      throw new Error(`Vault: reading metadata for "${this.#opts.path}" failed: ${res.status} ${await res.text()}`);
    }

    const body = (await res.json()) as { data?: VaultMetadata };
    if (!body.data) {
      throw new Error(`Vault: metadata response for "${this.#opts.path}" had no "data"`);
    }
    return body.data;
  }

  #fetch(url: string, init: RequestInit): ReturnType<FetchLike> {
    const f = this.#opts.fetch ?? globalThis.fetch;
    if (!f) {
      throw new Error('VaultMasterKeyProvider: no global `fetch` available; pass `fetch` explicitly');
    }
    return f(url, init);
  }
}

function trimTrailingSlash(s: string): string {
  return s.endsWith('/') ? s.slice(0, -1) : s;
}
