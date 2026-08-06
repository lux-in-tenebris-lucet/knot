import type { FactoryProvider, ModuleMetadata } from '@nestjs/common';
import type { KnotOptions } from '../knot.js';
import type { BlindIndexOptions } from '../blind-index.js';
import type { KnotRequest } from './default-tenant-id-resolver.js';

export interface KnotModuleOptions {
  /** Forwarded verbatim to `new Knot(...)`. */
  knot: KnotOptions;
  /**
   * Enables `KnotService.blindIndex()` / `KnotService.forTenant().blindIndex()`.
   * Omit if you don't need equality lookups on encrypted fields.
   */
  blindIndex?: BlindIndexOptions;
  /**
   * Extracts the tenant id from an incoming request. Used by
   * `KnotTenantMiddleware` and `KnotTenantGuard`. Defaults to reading the
   * `x-tenant-id` header.
   */
  tenantIdResolver?: (req: KnotRequest) => string | undefined | null;
  /** Register the module globally so KnotService doesn't need re-importing everywhere. */
  isGlobal?: boolean;
}

export interface KnotModuleAsyncOptions extends Pick<ModuleMetadata, 'imports'> {
  useFactory: (...args: unknown[]) => Promise<KnotModuleOptions> | KnotModuleOptions;
  inject?: FactoryProvider['inject'];
  isGlobal?: boolean;
}
