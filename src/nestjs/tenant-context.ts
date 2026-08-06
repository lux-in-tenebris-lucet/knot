import { AsyncLocalStorage } from 'node:async_hooks';
import { Injectable } from '@nestjs/common';

export interface KnotTenantStore {
  tenantId: string;
}

/**
 * Holds the current request's tenant id in an AsyncLocalStorage, so
 * KnotService can resolve the right per-tenant key without tenantId being
 * threaded through every call site.
 *
 * This is a singleton provider, not a REQUEST-scoped one: REQUEST scope
 * would force every consumer up the injection chain to become
 * request-scoped too, which is a real performance cost (a fresh DI subtree
 * per request). AsyncLocalStorage gives the same per-request isolation
 * without that cost.
 */
@Injectable()
export class KnotTenantContext {
  readonly #storage = new AsyncLocalStorage<KnotTenantStore>();

  /** Runs `fn` with `tenantId` bound for its entire (async) call tree. */
  run<T>(tenantId: string, fn: () => T): T {
    assertTenantId(tenantId);
    return this.#storage.run({ tenantId }, fn);
  }

  /**
   * Binds `tenantId` for the remainder of the current async execution
   * without wrapping a callback. Use from a guard/interceptor, where there's
   * no single function that spans "the rest of the request" to pass to
   * `run()`. Must be called from within the same unbroken async chain as
   * the code that will read `tenantId` (e.g. a guard's `canActivate`, not a
   * detached timer or queue callback).
   */
  set(tenantId: string): void {
    assertTenantId(tenantId);
    this.#storage.enterWith({ tenantId });
  }

  /** The active tenant id. Throws if no tenant context is bound. */
  get tenantId(): string {
    const store = this.#storage.getStore();
    if (!store) {
      throw new Error(
        'knot/nestjs: no tenant context is active. Apply KnotTenantMiddleware or ' +
          'KnotTenantGuard to this route, or call KnotTenantContext.run()/set() manually ' +
          '(e.g. in a queue consumer) before using KnotService.'
      );
    }
    return store.tenantId;
  }

  /** Same as `tenantId`, but returns null instead of throwing when unset. */
  get tenantIdOrNull(): string | null {
    return this.#storage.getStore()?.tenantId ?? null;
  }
}

function assertTenantId(tenantId: unknown): asserts tenantId is string {
  if (typeof tenantId !== 'string' || tenantId.length === 0) {
    throw new TypeError('knot/nestjs: tenantId must be a non-empty string');
  }
}
