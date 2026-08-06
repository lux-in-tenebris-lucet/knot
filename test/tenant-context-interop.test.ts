import { describe, expect, it } from 'vitest';
import { KnotTenantContext } from '../src/nestjs/tenant-context.js';
import { getTenantId, runWithTenant, tryGetTenantId } from '../src/typeorm/context.js';

/**
 * NestJS + TypeORM is a very common pairing. The tenant is typically bound
 * once by the Nest guard/middleware, and the TypeORM subscriber then
 * cross-checks each row against it. That only works if both adapters read
 * the same AsyncLocalStorage — with separate storages the guard would set a
 * tenant and the subscriber would still throw MissingTenantContextError.
 */
describe('tenant context interop (nestjs <-> typeorm)', () => {
  it('a tenant bound via Nest KnotTenantContext.run is visible to the TypeORM context', () => {
    const ctx = new KnotTenantContext();
    ctx.run('tenant-a', () => {
      expect(getTenantId()).toBe('tenant-a');
    });
  });

  it('a tenant bound via TypeORM runWithTenant is visible to Nest KnotTenantContext', () => {
    const ctx = new KnotTenantContext();
    runWithTenant('tenant-b', () => {
      expect(ctx.tenantId).toBe('tenant-b');
    });
  });

  it('both views agree across an async boundary', async () => {
    const ctx = new KnotTenantContext();
    await ctx.run('tenant-c', async () => {
      await Promise.resolve();
      expect(getTenantId()).toBe('tenant-c');
      expect(ctx.tenantId).toBe('tenant-c');
    });
  });

  it('nested binds shadow correctly and restore on exit', () => {
    const ctx = new KnotTenantContext();
    ctx.run('outer', () => {
      expect(getTenantId()).toBe('outer');
      runWithTenant('inner', () => {
        expect(ctx.tenantId).toBe('inner');
      });
      expect(ctx.tenantId).toBe('outer');
    });
  });

  it('leaves no ambient tenant outside a bind', () => {
    const ctx = new KnotTenantContext();
    ctx.run('tenant-d', () => undefined);
    expect(tryGetTenantId()).toBeUndefined();
    expect(ctx.tenantIdOrNull).toBeNull();
  });
});
