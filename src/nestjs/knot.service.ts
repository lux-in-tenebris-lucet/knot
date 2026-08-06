import { Inject, Injectable } from '@nestjs/common';
import type { Knot, EncryptOptions } from '../knot.js';
import type { BlindIndex } from '../blind-index.js';
import { KNOT_INSTANCE, KNOT_BLIND_INDEX_INSTANCE } from './constants.js';
import { KnotTenantContext } from './tenant-context.js';

/** Per-tenant encrypt/decrypt/blind-index bound to an explicit tenant id, for use outside request context. */
export interface KnotForTenant {
  encrypt(plaintext: string | Uint8Array, opts?: EncryptOptions): Promise<string>;
  decrypt(envelope: string, opts?: EncryptOptions): Promise<string>;
  decryptBytes(envelope: string, opts?: EncryptOptions): Promise<Uint8Array>;
  rewrap(envelope: string, newKeyId?: string): Promise<string>;
  blindIndex(fieldName: string, value: string): Promise<string>;
}

/**
 * Wraps `Knot` and `BlindIndex`, resolving the tenant id from
 * `KnotTenantContext` so call sites never pass it manually. Requires
 * `KnotTenantMiddleware` or `KnotTenantGuard` (or a manual
 * `KnotTenantContext.run()`) to have bound a tenant id for the current
 * request.
 */
@Injectable()
export class KnotService {
  constructor(
    @Inject(KNOT_INSTANCE) private readonly knot: Knot,
    @Inject(KNOT_BLIND_INDEX_INSTANCE) private readonly blindIndexInstance: BlindIndex | null,
    @Inject(KnotTenantContext) private readonly tenantContext: KnotTenantContext
  ) {}

  /** Escape hatch to the underlying `Knot` instance, e.g. for `keyIds`/`currentKeyId`. */
  get raw(): Knot {
    return this.knot;
  }

  // Every method here is declared `async` on purpose, even the ones with a
  // single-expression body: `tenantContext.tenantId` and `#requireBlindIndex()`
  // throw synchronously when unset, and without `async` that throw would
  // escape as an exception instead of a rejected promise — surprising for
  // methods typed `Promise<T>`. `Knot` itself follows the same rule.

  async encrypt(plaintext: string | Uint8Array, opts?: EncryptOptions): Promise<string> {
    return this.knot.encrypt(this.tenantContext.tenantId, plaintext, opts);
  }

  async decrypt(envelope: string, opts?: EncryptOptions): Promise<string> {
    return this.knot.decrypt(this.tenantContext.tenantId, envelope, opts);
  }

  async decryptBytes(envelope: string, opts?: EncryptOptions): Promise<Uint8Array> {
    return this.knot.decryptBytes(this.tenantContext.tenantId, envelope, opts);
  }

  async rewrap(envelope: string, newKeyId?: string): Promise<string> {
    return this.knot.rewrap(this.tenantContext.tenantId, envelope, newKeyId);
  }

  async blindIndex(fieldName: string, value: string): Promise<string> {
    return this.#requireBlindIndex().compute(this.tenantContext.tenantId, fieldName, value);
  }

  /**
   * Bind to an explicit tenant id instead of reading from request context —
   * for background jobs, queue consumers, or admin scripts that run outside
   * an HTTP request.
   */
  forTenant(tenantId: string): KnotForTenant {
    const { knot } = this;
    return {
      encrypt: (plaintext, opts) => knot.encrypt(tenantId, plaintext, opts),
      decrypt: (envelope, opts) => knot.decrypt(tenantId, envelope, opts),
      decryptBytes: (envelope, opts) => knot.decryptBytes(tenantId, envelope, opts),
      rewrap: (envelope, newKeyId) => knot.rewrap(tenantId, envelope, newKeyId),
      blindIndex: async (fieldName, value) =>
        this.#requireBlindIndex().compute(tenantId, fieldName, value),
    };
  }

  #requireBlindIndex(): BlindIndex {
    if (!this.blindIndexInstance) {
      throw new Error(
        'knot/nestjs: no `blindIndex` configured. Pass `blindIndex: { key }` to ' +
          'KnotModule.forRoot()/forRootAsync() to enable blind-index lookups.'
      );
    }
    return this.blindIndexInstance;
  }
}
