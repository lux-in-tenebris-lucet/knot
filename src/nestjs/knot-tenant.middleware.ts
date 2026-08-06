import { Inject, Injectable } from '@nestjs/common';
import type { NestMiddleware } from '@nestjs/common';
import { KNOT_MODULE_OPTIONS } from './constants.js';
import { KnotTenantContext } from './tenant-context.js';
import { defaultTenantIdResolver } from './default-tenant-id-resolver.js';
import type { KnotRequest } from './default-tenant-id-resolver.js';
import type { KnotModuleOptions } from './interfaces.js';

/**
 * Resolves the tenant id for each request and binds it for the rest of the
 * request's lifecycle:
 *
 *   consumer.apply(KnotTenantMiddleware).forRoutes('*');
 *
 * Runs before guards/interceptors/controllers, so it's the right choice when
 * the tenant id comes from something available up front (a header, a
 * subdomain). If it only becomes available after another guard runs (e.g. an
 * auth guard populating `req.user`), use `KnotTenantGuard` instead.
 */
@Injectable()
export class KnotTenantMiddleware implements NestMiddleware {
  constructor(
    @Inject(KnotTenantContext) private readonly tenantContext: KnotTenantContext,
    @Inject(KNOT_MODULE_OPTIONS) private readonly options: KnotModuleOptions
  ) {}

  use(req: KnotRequest, _res: unknown, next: (error?: unknown) => void): void {
    const resolve = this.options.tenantIdResolver ?? defaultTenantIdResolver;

    let tenantId: string | undefined | null;
    try {
      tenantId = resolve(req);
    } catch (err) {
      next(err);
      return;
    }

    if (!tenantId) {
      next(new Error('knot/nestjs: tenantIdResolver did not return a tenant id for this request'));
      return;
    }

    this.tenantContext.run(tenantId, () => next());
  }
}
