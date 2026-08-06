import { KnotError } from '../errors.js';
import { currentTenantId, runWithTenantId } from '../tenant-context.js';

export class MissingTenantContextError extends KnotError {
  constructor(
    message = 'knot/typeorm: no tenant context set. Wrap this call in runWithTenant(tenantId, fn) — ' +
      'typically once per request/job at your app boundary.'
  ) {
    super(message);
    this.name = 'MissingTenantContextError';
  }
}

/**
 * Run `fn` with `tenantId` bound as the ambient tenant for the duration of
 * the call (including anything awaited inside it — AsyncLocalStorage
 * follows the async call graph, not just the synchronous stack). Call this
 * once per request/job at your app boundary (an Express/Fastify middleware,
 * a GraphQL context, a queue job handler):
 *
 *   app.use((req, res, next) => runWithTenant(req.tenantId, next));
 *
 * `createKnotSubscriber` uses this ambient tenant id as a cross-check
 * against each row's own tenant id column, so a query that accidentally
 * omits a tenant-scoping filter fails loudly instead of silently
 * encrypting/decrypting under the wrong tenant's key.
 *
 * Under NestJS you don't need to call this: the tenant bound by
 * `KnotTenantGuard`/`KnotTenantMiddleware` (or `KnotTenantContext.run()`)
 * shares the same underlying storage and is visible here.
 */
export function runWithTenant<T>(tenantId: string, fn: () => T): T {
  if (typeof tenantId !== 'string' || tenantId.length === 0) {
    throw new TypeError('tenantId must be a non-empty string');
  }
  return runWithTenantId(tenantId, fn);
}

/** The ambient tenant id set by the nearest enclosing `runWithTenant`. Throws if none is set. */
export function getTenantId(): string {
  const id = currentTenantId();
  if (id === undefined) throw new MissingTenantContextError();
  return id;
}

/** Same as `getTenantId`, but returns `undefined` instead of throwing when no context is set. */
export function tryGetTenantId(): string | undefined {
  return currentTenantId();
}
