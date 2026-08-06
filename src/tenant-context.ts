import { AsyncLocalStorage } from 'node:async_hooks';

/**
 * The process-wide tenant context.
 *
 * There is exactly ONE AsyncLocalStorage for tenant id, shared by every
 * adapter that needs an ambient tenant (currently `./typeorm` and
 * `./nestjs`). This matters for the common NestJS + TypeORM pairing: a
 * tenant bound by `KnotTenantGuard`/`KnotTenantMiddleware` must also be
 * visible to the TypeORM subscriber's cross-check, and vice versa. Separate
 * storages would silently fail to see each other — the guard would set a
 * tenant and the subscriber would still throw MissingTenantContextError.
 *
 * Adapters keep their own idiomatic wrappers around this (a DI-injectable
 * class for Nest, free functions for TypeORM); only the storage is shared.
 */
const storage = new AsyncLocalStorage<string>();

/** Run `fn` with `tenantId` bound for its entire (async) call tree. */
export function runWithTenantId<T>(tenantId: string, fn: () => T): T {
  return storage.run(tenantId, fn);
}

/**
 * Bind `tenantId` for the remainder of the current async execution without
 * wrapping a callback. Use where there's no single function spanning "the
 * rest of the request" to pass to `runWithTenantId` (e.g. a Nest guard).
 */
export function enterTenantId(tenantId: string): void {
  storage.enterWith(tenantId);
}

/** The ambient tenant id, or undefined when no context is bound. */
export function currentTenantId(): string | undefined {
  return storage.getStore();
}
