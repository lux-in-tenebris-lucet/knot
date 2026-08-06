import type { MasterKeyProvider } from '../provider.js';
import { UnknownKeyIdError } from '../errors.js';

export interface AwsKmsKeyVersion {
  /** Knot key id (matches the envelope's `keyId` / rotation id, e.g. `"v2"`). */
  id: string;
  /**
   * The KMS-encrypted master key, as returned by `kms:Encrypt` (or
   * `kms:GenerateDataKey`'s `CiphertextBlob`) — base64 string or raw bytes.
   * Generate one with `npx knot generate-key`, then encrypt it once with
   * your CMK and store only the ciphertext (in config, env, wherever) —
   * the plaintext key never needs to be stored.
   */
  ciphertextBlob: string | Uint8Array;
  /** Optional CMK id/ARN, if your key policy requires pinning it on Decrypt. */
  keyId?: string;
  /** Encryption context, if the blob was encrypted with one (must match). */
  encryptionContext?: Record<string, string>;
}

export interface AwsKmsDecryptInput {
  ciphertextBlob: Uint8Array;
  keyId: string | undefined;
  encryptionContext: Record<string, string> | undefined;
}

export type AwsKmsDecryptFn = (input: AwsKmsDecryptInput) => Promise<Uint8Array>;

export interface AwsKmsMasterKeyProviderOptions {
  keys: AwsKmsKeyVersion[];
  currentKeyId: string;
  /** Passed to `new KMSClient()` when no `decrypt` override is supplied. */
  region?: string;
  /**
   * Override the actual KMS call — e.g. a client built with custom auth, or
   * a mock for tests. Bypasses the lazy `@aws-sdk/client-kms` import
   * entirely, so this is also how to unit test against this provider
   * without the SDK installed.
   */
  decrypt?: AwsKmsDecryptFn;
}

/**
 * Master key provider backed by AWS KMS.
 *
 * This does NOT ask KMS to do the per-tenant encryption — it asks KMS to
 * decrypt a small ciphertext blob back into the same raw master key bytes
 * `Knot` would otherwise read from an env var. Per-tenant HKDF derivation
 * and AES-GCM sealing still happen locally, exactly as in the no-KMS mode.
 * KMS is only ever used to protect the one master key at rest instead of
 * storing it as plaintext, and each rotation version decrypts independently
 * so old envelopes stay decryptable after rotating.
 *
 * ```ts
 * import { Knot } from 'knot-tenant-encryption';
 * import { AwsKmsMasterKeyProvider } from 'knot-tenant-encryption/kms';
 *
 * const provider = new AwsKmsMasterKeyProvider({
 *   region: 'us-east-1',
 *   keys: [{ id: 'v1', ciphertextBlob: process.env.KNOT_KMS_BLOB_V1! }],
 *   currentKeyId: 'v1',
 * });
 * const knot = await Knot.fromProvider(provider);
 * ```
 *
 * Requires `@aws-sdk/client-kms` (optional peer dependency) unless you pass
 * `decrypt` yourself.
 */
export class AwsKmsMasterKeyProvider implements MasterKeyProvider {
  readonly #opts: AwsKmsMasterKeyProviderOptions;
  readonly #cache = new Map<string, Uint8Array>();

  constructor(opts: AwsKmsMasterKeyProviderOptions) {
    if (opts.keys.length === 0) {
      throw new Error('AwsKmsMasterKeyProvider: `keys` must be non-empty');
    }
    if (!opts.keys.some((k) => k.id === opts.currentKeyId)) {
      throw new Error(`AwsKmsMasterKeyProvider: currentKeyId "${opts.currentKeyId}" not found in keys`);
    }
    this.#opts = opts;
  }

  async listKeyIds(): Promise<string[]> {
    return this.#opts.keys.map((k) => k.id);
  }

  async getCurrentKeyId(): Promise<string> {
    return this.#opts.currentKeyId;
  }

  async getKeyMaterial(keyId: string): Promise<Uint8Array> {
    const cached = this.#cache.get(keyId);
    if (cached) return cached;

    const entry = this.#opts.keys.find((k) => k.id === keyId);
    if (!entry) throw new UnknownKeyIdError(keyId);

    const decrypt = this.#opts.decrypt ?? (await defaultDecryptFn(this.#opts.region));
    const blob =
      typeof entry.ciphertextBlob === 'string' ? fromStandardBase64(entry.ciphertextBlob) : entry.ciphertextBlob;

    const bytes = await decrypt({
      ciphertextBlob: blob,
      keyId: entry.keyId,
      encryptionContext: entry.encryptionContext,
    });

    this.#cache.set(keyId, bytes);
    return bytes;
  }
}

interface AwsKmsSdk {
  KMSClient: new (config: { region?: string | undefined }) => {
    send(command: unknown): Promise<{ Plaintext?: Uint8Array | undefined }>;
  };
  DecryptCommand: new (input: {
    CiphertextBlob: Uint8Array;
    KeyId?: string | undefined;
    EncryptionContext?: Record<string, string> | undefined;
  }) => unknown;
}

async function defaultDecryptFn(region: string | undefined): Promise<AwsKmsDecryptFn> {
  let sdk: AwsKmsSdk;
  try {
    // Optional peer dependency — loaded lazily so the core package (and
    // this file, until called) never requires it to be installed. The
    // specifier is passed through a variable so `tsc` doesn't attempt to
    // resolve its types at compile time (it isn't a dependency of this
    // package, just an optional peer of consumers who use this provider).
    const specifier = '@aws-sdk/client-kms';
    sdk = (await import(specifier)) as unknown as AwsKmsSdk;
  } catch (err) {
    throw new Error(
      'AwsKmsMasterKeyProvider requires the "@aws-sdk/client-kms" package (or pass `decrypt` yourself). ' +
        'Install it with: npm install @aws-sdk/client-kms\n' +
        `(${err instanceof Error ? err.message : String(err)})`
    );
  }

  const client = new sdk.KMSClient({ region });
  return async ({ ciphertextBlob, keyId, encryptionContext }) => {
    const result = await client.send(
      new sdk.DecryptCommand({ CiphertextBlob: ciphertextBlob, KeyId: keyId, EncryptionContext: encryptionContext })
    );
    if (!result.Plaintext) {
      throw new Error('AWS KMS Decrypt returned no plaintext');
    }
    return result.Plaintext;
  };
}

function fromStandardBase64(s: string): Uint8Array {
  if (typeof Buffer !== 'undefined') {
    return new Uint8Array(Buffer.from(s, 'base64'));
  }
  const binary = atob(s);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
  return bytes;
}
