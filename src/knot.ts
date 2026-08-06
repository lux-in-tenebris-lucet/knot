import { parseMasterKey, type MasterKeySource } from './key.js';
import { deriveTenantWrapKey } from './hkdf.js';
import { aesGcmEncrypt, aesGcmDecrypt, randomBytes, NONCE_BYTES } from './aes.js';
import { encodeEnvelope, decodeEnvelope, isEnvelope, ENVELOPE_VERSION } from './envelope.js';
import { UnknownKeyIdError, InvalidMasterKeyError, StrictModeViolationError } from './errors.js';
import { toBase64Url } from './base64.js';
import type { MasterKeyProvider } from './provider.js';

const te = new TextEncoder();

export interface KnotOptions {
  key?: string | Uint8Array;
  keys?: Array<{ id: string; key: string | Uint8Array }>;
  currentKeyId?: string;
  strict?: boolean;
}

export interface EncryptOptions {
  /**
   * Additional authenticated data. If supplied, the same `aad` must be
   * provided on decrypt — otherwise decryption fails. Useful for binding
   * ciphertext to a specific context (e.g. a field name, row id, or
   * composite `"${model}:${field}"`) within a tenant, preventing
   * ciphertexts from being swapped across fields or rows.
   *
   * Important: if the `aad` string changes between encrypt and decrypt
   * (e.g. you rename a column), existing ciphertext becomes unreadable.
   * Treat the `aad` value you pick as part of the data schema.
   */
  aad?: string;
}

function buildDataAad(tenantId: string, aad?: string): string {
  const base = `knot:v${ENVELOPE_VERSION}:data:${tenantId}`;
  return aad ? `${base}:${aad}` : base;
}

const DEFAULT_KEY_ID = 'primary';

export class Knot {
  readonly #masters: Map<string, Uint8Array>;
  readonly #currentKeyId: string;
  readonly #strict: boolean;

  constructor(opts: KnotOptions) {
    if (opts.key && opts.keys) {
      throw new InvalidMasterKeyError('Provide either `key` or `keys`, not both');
    }

    const masters = new Map<string, Uint8Array>();
    let currentKeyId: string;

    if (opts.keys) {
      if (opts.keys.length === 0) {
        throw new InvalidMasterKeyError('`keys` must be non-empty');
      }
      const ids = new Set<string>();
      for (const { id, key } of opts.keys) {
        if (!id || typeof id !== 'string') {
          throw new InvalidMasterKeyError('Each key entry needs a non-empty string `id`');
        }
        if (ids.has(id)) {
          throw new InvalidMasterKeyError(`Duplicate key id: "${id}"`);
        }
        ids.add(id);
        masters.set(id, parseMasterKey(key));
      }
      currentKeyId = opts.currentKeyId ?? opts.keys[0]!.id;
      if (!masters.has(currentKeyId)) {
        throw new InvalidMasterKeyError(`currentKeyId "${currentKeyId}" not found in keys`);
      }
    } else if (opts.key) {
      masters.set(DEFAULT_KEY_ID, parseMasterKey(opts.key));
      currentKeyId = DEFAULT_KEY_ID;
    } else {
      throw new InvalidMasterKeyError('Provide `key` or `keys`');
    }

    this.#masters = masters;
    this.#currentKeyId = currentKeyId;
    this.#strict = opts.strict ?? true;
  }

  static fromEnv(envVar = 'MASTER_KEY'): Knot {
    const value = globalThis.process?.env?.[envVar];
    if (!value) {
      throw new InvalidMasterKeyError(
        `Environment variable "${envVar}" is not set. Generate a key with: npx knot generate-key`
      );
    }
    return new Knot({ key: value });
  }

  /**
   * Build a `Knot` from a `MasterKeyProvider` — env/static config, or an
   * optional KMS-backed provider from `knot-tenant-encryption/kms` (AWS
   * KMS, Vault, Infisical). The provider is resolved once, up front: every
   * key id it reports is fetched and handed to the regular constructor, so
   * the resulting `Knot` behaves identically to one built from `keys`
   * directly. Per-tenant derivation still happens locally either way — the
   * provider only supplies the master key material.
   */
  static async fromProvider(provider: MasterKeyProvider, opts: { strict?: boolean } = {}): Promise<Knot> {
    const currentKeyId = await provider.getCurrentKeyId();
    const knownIds = await provider.listKeyIds();
    const ids = knownIds.includes(currentKeyId) ? knownIds : [...knownIds, currentKeyId];

    const keys = await Promise.all(
      ids.map(async (id) => ({ id, key: await provider.getKeyMaterial(id) }))
    );

    return new Knot({ keys, currentKeyId, ...(opts.strict !== undefined ? { strict: opts.strict } : {}) });
  }

  get currentKeyId(): string {
    return this.#currentKeyId;
  }

  get keyIds(): string[] {
    return [...this.#masters.keys()];
  }

  async encrypt(
    tenantId: string,
    plaintext: string | Uint8Array,
    opts: EncryptOptions = {}
  ): Promise<string> {
    assertTenantId(tenantId);
    const bytes = typeof plaintext === 'string' ? te.encode(plaintext) : plaintext;

    const keyId = this.#currentKeyId;
    const master = this.#masters.get(keyId)!;
    const tenantWrapKey = await deriveTenantWrapKey(master, tenantId);

    const dek = randomBytes(32);
    const wrapNonce = randomBytes(NONCE_BYTES);
    const wrappedDek = await aesGcmEncrypt(
      tenantWrapKey,
      wrapNonce,
      dek,
      te.encode(`knot:v${ENVELOPE_VERSION}:wrap:${keyId}:${tenantId}`)
    );

    const dataNonce = randomBytes(NONCE_BYTES);
    const ciphertext = await aesGcmEncrypt(
      dek,
      dataNonce,
      bytes,
      te.encode(buildDataAad(tenantId, opts.aad))
    );

    zero(dek);

    return encodeEnvelope({
      version: ENVELOPE_VERSION,
      keyId,
      wrapNonce,
      wrappedDek,
      dataNonce,
      ciphertext,
    });
  }

  async decrypt(tenantId: string, envelope: string, opts: EncryptOptions = {}): Promise<string> {
    const bytes = await this.decryptBytes(tenantId, envelope, opts);
    return new TextDecoder().decode(bytes);
  }

  async decryptBytes(
    tenantId: string,
    envelope: string,
    opts: EncryptOptions = {}
  ): Promise<Uint8Array> {
    assertTenantId(tenantId);

    if (this.#strict && !isEnvelope(envelope)) {
      throw new StrictModeViolationError();
    }

    const parsed = decodeEnvelope(envelope);
    const master = this.#masters.get(parsed.keyId);
    if (!master) {
      throw new UnknownKeyIdError(parsed.keyId);
    }

    const tenantWrapKey = await deriveTenantWrapKey(master, tenantId);

    const dek = await aesGcmDecrypt(
      tenantWrapKey,
      parsed.wrapNonce,
      parsed.wrappedDek,
      te.encode(`knot:v${ENVELOPE_VERSION}:wrap:${parsed.keyId}:${tenantId}`)
    );

    try {
      const plaintext = await aesGcmDecrypt(
        dek,
        parsed.dataNonce,
        parsed.ciphertext,
        te.encode(buildDataAad(tenantId, opts.aad))
      );
      return plaintext;
    } finally {
      zero(dek);
    }
  }

  async rewrap(tenantId: string, envelope: string, newKeyId?: string): Promise<string> {
    const parsed = decodeEnvelope(envelope);
    const targetKeyId = newKeyId ?? this.#currentKeyId;

    if (parsed.keyId === targetKeyId) {
      return envelope;
    }

    const oldMaster = this.#masters.get(parsed.keyId);
    if (!oldMaster) throw new UnknownKeyIdError(parsed.keyId);
    const newMaster = this.#masters.get(targetKeyId);
    if (!newMaster) throw new UnknownKeyIdError(targetKeyId);

    const oldTenantWrapKey = await deriveTenantWrapKey(oldMaster, tenantId);
    const dek = await aesGcmDecrypt(
      oldTenantWrapKey,
      parsed.wrapNonce,
      parsed.wrappedDek,
      te.encode(`knot:v${ENVELOPE_VERSION}:wrap:${parsed.keyId}:${tenantId}`)
    );

    const newTenantWrapKey = await deriveTenantWrapKey(newMaster, tenantId);
    const newWrapNonce = randomBytes(NONCE_BYTES);
    const newWrappedDek = await aesGcmEncrypt(
      newTenantWrapKey,
      newWrapNonce,
      dek,
      te.encode(`knot:v${ENVELOPE_VERSION}:wrap:${targetKeyId}:${tenantId}`)
    );

    zero(dek);

    return encodeEnvelope({
      version: ENVELOPE_VERSION,
      keyId: targetKeyId,
      wrapNonce: newWrapNonce,
      wrappedDek: newWrappedDek,
      dataNonce: parsed.dataNonce,
      ciphertext: parsed.ciphertext,
    });
  }
}

function assertTenantId(tenantId: unknown): asserts tenantId is string {
  if (typeof tenantId !== 'string' || tenantId.length === 0) {
    throw new TypeError('tenantId must be a non-empty string');
  }
}

function zero(buf: Uint8Array): void {
  buf.fill(0);
}

export type { MasterKeySource };
