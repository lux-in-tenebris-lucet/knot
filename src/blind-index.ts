import { deriveTenantBlindIndexKey } from './hkdf.js';
import { toBase64Url } from './base64.js';
import { parseMasterKey } from './key.js';
import { InvalidMasterKeyError } from './errors.js';

const te = new TextEncoder();

export interface BlindIndexOptions {
  key: string | Uint8Array;
  /** Truncate to N bytes (default 16 = 128-bit). Set higher for more collision resistance, lower for DB index size. */
  outputBytes?: number;
}

export class BlindIndex {
  readonly #masterKey: Uint8Array;
  readonly #outputBytes: number;

  constructor(opts: BlindIndexOptions) {
    if (!opts.key) {
      throw new InvalidMasterKeyError('BlindIndex requires `key`');
    }
    this.#masterKey = parseMasterKey(opts.key);
    const n = opts.outputBytes ?? 16;
    if (n < 8 || n > 32) {
      throw new RangeError('outputBytes must be between 8 and 32');
    }
    this.#outputBytes = n;
  }

  /**
   * Compute a deterministic per-tenant hash of `value` usable for equality lookup.
   * Same (tenantId, fieldName, value) always yields the same output within the same master key.
   * Different tenants, different fields, and different master keys yield different outputs.
   */
  async compute(tenantId: string, fieldName: string, value: string): Promise<string> {
    if (typeof tenantId !== 'string' || tenantId.length === 0) {
      throw new TypeError('tenantId must be a non-empty string');
    }
    if (typeof fieldName !== 'string' || fieldName.length === 0) {
      throw new TypeError('fieldName must be a non-empty string');
    }
    if (typeof value !== 'string') {
      throw new TypeError('value must be a string');
    }

    const indexKey = await deriveTenantBlindIndexKey(this.#masterKey, tenantId, fieldName);
    const hmacKey = await crypto.subtle.importKey(
      'raw',
      indexKey as BufferSource,
      { name: 'HMAC', hash: 'SHA-256' },
      false,
      ['sign']
    );
    const sig = await crypto.subtle.sign('HMAC', hmacKey, te.encode(value) as BufferSource);
    const bytes = new Uint8Array(sig).slice(0, this.#outputBytes);
    return toBase64Url(bytes);
  }
}
