import { Inject, Injectable } from '@nestjs/common';
import type { CanActivate, ExecutionContext } from '@nestjs/common';
import { KNOT_MODULE_OPTIONS } from './constants.js';
import { KnotTenantContext } from './tenant-context.js';
import { defaultTenantIdResolver } from './default-tenant-id-resolver.js';
import type { KnotRequest } from './default-tenant-id-resolver.js';
import type { KnotModuleOptions } from './interfaces.js';

/**
 * Alternative to `KnotTenantMiddleware` for when the tenant id is only known
 * after another guard has run — e.g. an `AuthGuard` that attaches `req.user`
 * first. Register it after that guard (guards run in registration order):
 *
 *   @UseGuards(JwtAuthGuard, KnotTenantGuard)
 *
 * Uses `KnotTenantContext.set()` (AsyncLocalStorage#enterWith) rather than
 * `run()`: a guard's `canActivate()` returns before the controller executes,
 * so there's no callback it can wrap the rest of the pipeline in. This is
 * safe because guards, interceptors, and the handler all run within the same
 * unbroken async chain for a given request — just don't use it in code paths
 * that hop to a detached callback (a timer, a fire-and-forget queue publish).
 */
@Injectable()
export class KnotTenantGuard implements CanActivate {
  constructor(
    @Inject(KnotTenantContext) private readonly tenantContext: KnotTenantContext,
    @Inject(KNOT_MODULE_OPTIONS) private readonly options: KnotModuleOptions
  ) {}

  canActivate(context: ExecutionContext): boolean {
    const req = context.switchToHttp().getRequest<KnotRequest>();
    const resolve = this.options.tenantIdResolver ?? defaultTenantIdResolver;
    const tenantId = resolve(req);

    if (!tenantId) {
      throw new Error('knot/nestjs: tenantIdResolver did not return a tenant id for this request');
    }

    this.tenantContext.set(tenantId);
    return true;
  }
}
