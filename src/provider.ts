import { InvalidMasterKeyError, UnknownKeyIdError } from './errors.js';

/**
 * A single rotation-versioned master key: an id (matching the envelope's
 * `keyId`) plus the raw key material in any form `Knot` already accepts
 * (UTF-8 string, hex, base64url, or raw bytes).
 */
export interface MasterKeyVersion {
  id: string;
  key: string | Uint8Array;
}

/**
 * Pluggable source of master key material, designed around the same
 * multi-key rotation model `Knot({ keys, currentKeyId })` already uses.
 *
 * Every method is async so a provider can call out to a network service
 * (AWS KMS, Vault, Infisical, ...) instead of reading a local env var.
 * `Knot` never talks to a provider directly on the hot path — see
 * `Knot.fromProvider()`, which resolves everything once up front and then
 * behaves exactly like a statically-configured `Knot`. Per-tenant key
 * derivation (HKDF) always happens locally, regardless of where the master
 * key itself came from.
 */
export interface MasterKeyProvider {
  /**
   * List every key id this provider currently knows about (active and
   * still-decryptable-but-retired), without fetching key material. Used to
   * build the full decrypt set and for rotation tooling/diagnostics.
   */
  listKeyIds(): Promise<string[]>;

  /** The key id that should be used to encrypt new data. */
  getCurrentKeyId(): Promise<string>;

  /**
   * Resolve the raw key material for one key id. Called once per id by
   * `Knot.fromProvider()`; providers that hit a network service should
   * consider caching internally if the material is re-requested.
   */
  getKeyMaterial(keyId: string): Promise<string | Uint8Array>;
}

/**
 * The default provider: master keys supplied directly in code (already
 * parsed/held by the caller). This is what `new Knot({ key })` /
 * `new Knot({ keys, currentKeyId })` do internally — wrapping them as a
 * provider lets you pass static config anywhere a `MasterKeyProvider` is
 * expected (e.g. mixing one static legacy key with a KMS-backed current
 * one via a custom provider).
 */
export class StaticMasterKeyProvider implements MasterKeyProvider {
  readonly #keys: Map<string, string | Uint8Array>;
  readonly #currentKeyId: string;

  constructor(opts: { key: string | Uint8Array } | { keys: MasterKeyVersion[]; currentKeyId?: string }) {
    const keys = new Map<string, string | Uint8Array>();
    let currentKeyId: string;

    if ('keys' in opts) {
      if (opts.keys.length === 0) {
        throw new InvalidMasterKeyError('`keys` must be non-empty');
      }
      for (const { id, key } of opts.keys) {
        keys.set(id, key);
      }
      currentKeyId = opts.currentKeyId ?? opts.keys[0]!.id;
      if (!keys.has(currentKeyId)) {
        throw new InvalidMasterKeyError(`currentKeyId "${currentKeyId}" not found in keys`);
      }
    } else {
      keys.set('primary', opts.key);
      currentKeyId = 'primary';
    }

    this.#keys = keys;
    this.#currentKeyId = currentKeyId;
  }

  async listKeyIds(): Promise<string[]> {
    return [...this.#keys.keys()];
  }

  async getCurrentKeyId(): Promise<string> {
    return this.#currentKeyId;
  }

  async getKeyMaterial(keyId: string): Promise<string | Uint8Array> {
    const key = this.#keys.get(keyId);
    if (key === undefined) throw new UnknownKeyIdError(keyId);
    return key;
  }
}

export interface EnvMasterKeyProviderOptions {
  /** Map of key id -> environment variable name holding that version's key material. */
  keys: Record<string, string>;
  currentKeyId: string;
}

/**
 * The other default provider: master keys read from environment variables,
 * generalized to support rotation (one env var per key version). This is
 * what `Knot.fromEnv()` uses for the single-key case.
 */
export class EnvMasterKeyProvider implements MasterKeyProvider {
  readonly #opts: EnvMasterKeyProviderOptions;

  constructor(opts: EnvMasterKeyProviderOptions) {
    if (Object.keys(opts.keys).length === 0) {
      throw new InvalidMasterKeyError('`keys` must be non-empty');
    }
    if (!(opts.currentKeyId in opts.keys)) {
      throw new InvalidMasterKeyError(`currentKeyId "${opts.currentKeyId}" not found in keys`);
    }
    this.#opts = opts;
  }

  /** Single-env-var convenience, equivalent to `Knot.fromEnv(envVar)`. */
  static single(envVar = 'MASTER_KEY', keyId = 'primary'): EnvMasterKeyProvider {
    return new EnvMasterKeyProvider({ keys: { [keyId]: envVar }, currentKeyId: keyId });
  }

  async listKeyIds(): Promise<string[]> {
    return Object.keys(this.#opts.keys);
  }

  async getCurrentKeyId(): Promise<string> {
    return this.#opts.currentKeyId;
  }

  async getKeyMaterial(keyId: string): Promise<string> {
    const envVar = this.#opts.keys[keyId];
    if (envVar === undefined) throw new UnknownKeyIdError(keyId);
    const value = globalThis.process?.env?.[envVar];
    if (!value) {
      throw new InvalidMasterKeyError(
        `Environment variable "${envVar}" (for key id "${keyId}") is not set. ` +
          `Generate a key with: npx knot generate-key`
      );
    }
    return value;
  }
}
