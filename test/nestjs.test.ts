import 'reflect-metadata';
import { describe, test, expect } from 'vitest';
import { Knot } from '../src/index.js';
import { BlindIndex } from '../src/blind-index.js';
import { KnotModule } from '../src/nestjs/knot.module.js';
import { KnotService } from '../src/nestjs/knot.service.js';
import { KnotTenantContext } from '../src/nestjs/tenant-context.js';
import { KnotTenantMiddleware } from '../src/nestjs/knot-tenant.middleware.js';
import { KnotTenantGuard } from '../src/nestjs/knot-tenant.guard.js';
import { KNOT_MODULE_OPTIONS, KNOT_INSTANCE, KNOT_BLIND_INDEX_INSTANCE } from '../src/nestjs/constants.js';
import { defaultTenantIdResolver } from '../src/nestjs/default-tenant-id-resolver.js';
import type { KnotModuleOptions } from '../src/nestjs/interfaces.js';
import type { ExecutionContext, Provider } from '@nestjs/common';

const MK = 'nestjs-test-master-key-32-bytes!';

describe('KnotTenantContext', () => {
  test('run() binds tenantId for the duration of the callback', () => {
    const ctx = new KnotTenantContext();
    expect(ctx.tenantIdOrNull).toBeNull();
    const result = ctx.run('tenant-a', () => ctx.tenantId);
    expect(result).toBe('tenant-a');
    expect(ctx.tenantIdOrNull).toBeNull();
  });

  test('run() binds tenantId across the async call tree', async () => {
    const ctx = new KnotTenantContext();
    const result = await ctx.run('tenant-a', async () => {
      await Promise.resolve();
      return ctx.tenantId;
    });
    expect(result).toBe('tenant-a');
  });

  test('tenantId getter throws with a helpful message when unset', () => {
    const ctx = new KnotTenantContext();
    expect(() => ctx.tenantId).toThrow(/no tenant context is active/);
  });

  test('set() binds tenantId for the rest of the current async chain', async () => {
    const ctx = new KnotTenantContext();
    async function simulateGuardThenHandler() {
      ctx.set('tenant-b');
      await Promise.resolve();
      return ctx.tenantId;
    }
    expect(await simulateGuardThenHandler()).toBe('tenant-b');
  });

  test('run()/set() reject empty tenantId', () => {
    const ctx = new KnotTenantContext();
    expect(() => ctx.run('', () => undefined)).toThrow(TypeError);
    expect(() => ctx.set('')).toThrow(TypeError);
  });

  test('nested run() calls isolate tenant ids from each other', async () => {
    const ctx = new KnotTenantContext();
    const [a, b] = await Promise.all([
      ctx.run('tenant-a', async () => {
        await new Promise((r) => setTimeout(r, 5));
        return ctx.tenantId;
      }),
      ctx.run('tenant-b', async () => {
        return ctx.tenantId;
      }),
    ]);
    expect(a).toBe('tenant-a');
    expect(b).toBe('tenant-b');
  });
});

describe('defaultTenantIdResolver', () => {
  test('reads x-tenant-id header', () => {
    expect(defaultTenantIdResolver({ headers: { 'x-tenant-id': 'tenant-a' } })).toBe('tenant-a');
  });

  test('takes the first value when the header repeats', () => {
    expect(defaultTenantIdResolver({ headers: { 'x-tenant-id': ['tenant-a', 'tenant-b'] } })).toBe(
      'tenant-a'
    );
  });

  test('returns undefined when absent', () => {
    expect(defaultTenantIdResolver({ headers: {} })).toBeUndefined();
    expect(defaultTenantIdResolver({})).toBeUndefined();
  });
});

function moduleOptions(overrides: Partial<KnotModuleOptions> = {}): KnotModuleOptions {
  return { knot: { key: MK }, ...overrides };
}

describe('KnotTenantMiddleware', () => {
  test('resolves tenant via default header and makes it visible to next()', () => {
    const ctx = new KnotTenantContext();
    const mw = new KnotTenantMiddleware(ctx, moduleOptions());
    let seenTenant: string | null = null;
    mw.use({ headers: { 'x-tenant-id': 'tenant-a' } }, {}, () => {
      seenTenant = ctx.tenantId;
    });
    expect(seenTenant).toBe('tenant-a');
  });

  test('uses a custom tenantIdResolver from module options', () => {
    const ctx = new KnotTenantContext();
    const mw = new KnotTenantMiddleware(
      ctx,
      moduleOptions({ tenantIdResolver: (req) => (req as { orgId?: string }).orgId })
    );
    let seenTenant: string | null = null;
    mw.use({ orgId: 'org-42' }, {}, () => {
      seenTenant = ctx.tenantId;
    });
    expect(seenTenant).toBe('org-42');
  });

  test('calls next(error) when no tenant id can be resolved', () => {
    const ctx = new KnotTenantContext();
    const mw = new KnotTenantMiddleware(ctx, moduleOptions());
    let err: unknown;
    mw.use({ headers: {} }, {}, (e) => {
      err = e;
    });
    expect(err).toBeInstanceOf(Error);
    expect((err as Error).message).toMatch(/did not return a tenant id/);
  });

  test('calls next(error) when the resolver itself throws', () => {
    const ctx = new KnotTenantContext();
    const mw = new KnotTenantMiddleware(
      ctx,
      moduleOptions({
        tenantIdResolver: () => {
          throw new Error('boom');
        },
      })
    );
    let err: unknown;
    mw.use({}, {}, (e) => {
      err = e;
    });
    expect((err as Error).message).toBe('boom');
  });
});

describe('KnotTenantGuard', () => {
  function fakeContext(req: unknown): ExecutionContext {
    return { switchToHttp: () => ({ getRequest: () => req }) } as unknown as ExecutionContext;
  }

  test('resolves tenant and allows the request through', () => {
    const ctx = new KnotTenantContext();
    const guard = new KnotTenantGuard(ctx, moduleOptions());
    const allowed = guard.canActivate(fakeContext({ headers: { 'x-tenant-id': 'tenant-a' } }));
    expect(allowed).toBe(true);
    expect(ctx.tenantId).toBe('tenant-a');
  });

  test('throws when no tenant id can be resolved', () => {
    const ctx = new KnotTenantContext();
    const guard = new KnotTenantGuard(ctx, moduleOptions());
    expect(() => guard.canActivate(fakeContext({ headers: {} }))).toThrow(
      /did not return a tenant id/
    );
  });

  test('tenant set by the guard is visible later in the same async chain', async () => {
    const ctx = new KnotTenantContext();
    const guard = new KnotTenantGuard(
      ctx,
      moduleOptions({ tenantIdResolver: (req) => (req as { user?: { orgId: string } }).user?.orgId })
    );
    guard.canActivate(fakeContext({ user: { orgId: 'org-9' } }));
    await Promise.resolve();
    expect(ctx.tenantId).toBe('org-9');
  });
});

describe('KnotService', () => {
  function makeService(opts: { blindIndex?: boolean } = {}) {
    const knot = new Knot({ key: MK });
    const blindIndex = opts.blindIndex ? new BlindIndex({ key: MK }) : null;
    const ctx = new KnotTenantContext();
    const service = new KnotService(knot, blindIndex, ctx);
    return { service, ctx, knot };
  }

  test('encrypt/decrypt use the tenant bound in KnotTenantContext', async () => {
    const { service, ctx } = makeService();
    const sealed = await ctx.run('tenant-a', () => service.encrypt('secret-value'));
    const plain = await ctx.run('tenant-a', () => service.decrypt(sealed));
    expect(plain).toBe('secret-value');
  });

  test('decrypt fails when called under a different tenant than it was encrypted for', async () => {
    const { service, ctx } = makeService();
    const sealed = await ctx.run('tenant-a', () => service.encrypt('secret-value'));
    await expect(ctx.run('tenant-b', () => service.decrypt(sealed))).rejects.toThrow();
  });

  test('methods throw KnotTenantContext\'s error when called with no tenant bound', async () => {
    const { service } = makeService();
    await expect(service.encrypt('x')).rejects.toThrow(/no tenant context is active/);
  });

  test('rewrap re-wraps under the bound tenant', async () => {
    const { service, ctx, knot } = makeService();
    const sealed = await ctx.run('tenant-a', () => service.encrypt('secret-value'));
    const rewrapped = await ctx.run('tenant-a', () => service.rewrap(sealed));
    expect(await knot.decrypt('tenant-a', rewrapped)).toBe('secret-value');
  });

  test('blindIndex throws a clear error when no blindIndex option was configured', async () => {
    const { service, ctx } = makeService({ blindIndex: false });
    await expect(ctx.run('tenant-a', () => service.blindIndex('email', 'a@b.com'))).rejects.toThrow(
      /no `blindIndex` configured/
    );
  });

  test('blindIndex computes a stable per-tenant hash when configured', async () => {
    const { service, ctx } = makeService({ blindIndex: true });
    const a = await ctx.run('tenant-a', () => service.blindIndex('email', 'a@b.com'));
    const again = await ctx.run('tenant-a', () => service.blindIndex('email', 'a@b.com'));
    const otherTenant = await ctx.run('tenant-b', () => service.blindIndex('email', 'a@b.com'));
    expect(a).toBe(again);
    expect(a).not.toBe(otherTenant);
  });

  test('raw exposes the underlying Knot instance', () => {
    const { service, knot } = makeService();
    expect(service.raw).toBe(knot);
  });

  test('forTenant() encrypts/decrypts against an explicit tenant, bypassing request context', async () => {
    const { service } = makeService();
    const scoped = service.forTenant('background-job-tenant');
    const sealed = await scoped.encrypt('queued-secret');
    expect(await scoped.decrypt(sealed)).toBe('queued-secret');
    // Never touched KnotTenantContext, so this must work outside any run()/set().
  });

  test('forTenant().blindIndex throws without a configured blindIndex', async () => {
    const { service } = makeService({ blindIndex: false });
    await expect(service.forTenant('t').blindIndex('email', 'a@b.com')).rejects.toThrow(
      /no `blindIndex` configured/
    );
  });

  test('forTenant().blindIndex computes per-tenant hashes when configured', async () => {
    const { service } = makeService({ blindIndex: true });
    const a = await service.forTenant('tenant-a').blindIndex('email', 'a@b.com');
    const b = await service.forTenant('tenant-b').blindIndex('email', 'a@b.com');
    expect(a).not.toBe(b);
  });
});

describe('KnotModule', () => {
  function providerToken(p: Provider): unknown {
    return typeof p === 'object' && p !== null && 'provide' in p ? p.provide : p;
  }

  test('forRoot() wires the options, Knot, BlindIndex, and tenant providers', () => {
    const dynamicModule = KnotModule.forRoot(moduleOptions({ blindIndex: { key: MK } }));
    expect(dynamicModule.module).toBe(KnotModule);
    expect(dynamicModule.global).toBe(false);

    const tokens = (dynamicModule.providers ?? []).map(providerToken);
    expect(tokens).toContain(KNOT_MODULE_OPTIONS);
    expect(tokens).toContain(KNOT_INSTANCE);
    expect(tokens).toContain(KNOT_BLIND_INDEX_INSTANCE);
    expect(tokens).toContain(KnotService);
    expect(tokens).toContain(KnotTenantContext);
    expect(tokens).toContain(KnotTenantMiddleware);
    expect(tokens).toContain(KnotTenantGuard);

    expect(dynamicModule.exports).toContain(KnotService);
    expect(dynamicModule.exports).toContain(KnotTenantContext);
    expect(dynamicModule.exports).toContain(KNOT_INSTANCE);
  });

  test('forRoot({ isGlobal: true }) marks the module global', () => {
    const dynamicModule = KnotModule.forRoot(moduleOptions({ isGlobal: true }));
    expect(dynamicModule.global).toBe(true);
  });

  test('the KNOT_INSTANCE factory constructs a working Knot from module options', async () => {
    const dynamicModule = KnotModule.forRoot(moduleOptions());
    const knotProvider = (dynamicModule.providers ?? []).find(
      (p): p is Extract<Provider, { provide: unknown }> =>
        typeof p === 'object' && p !== null && 'provide' in p && p.provide === KNOT_INSTANCE
    );
    expect(knotProvider).toBeDefined();
    const useFactory = (knotProvider as { useFactory: (opts: KnotModuleOptions) => Knot }).useFactory;
    const knot = useFactory(moduleOptions());
    const sealed = await knot.encrypt('tenant-a', 'hello');
    expect(await knot.decrypt('tenant-a', sealed)).toBe('hello');
  });

  test('the KNOT_BLIND_INDEX_INSTANCE factory returns null when blindIndex is not configured', () => {
    const dynamicModule = KnotModule.forRoot(moduleOptions());
    const provider = (dynamicModule.providers ?? []).find(
      (p): p is Extract<Provider, { provide: unknown }> =>
        typeof p === 'object' && p !== null && 'provide' in p && p.provide === KNOT_BLIND_INDEX_INSTANCE
    );
    const useFactory = (provider as { useFactory: (opts: KnotModuleOptions) => BlindIndex | null })
      .useFactory;
    expect(useFactory(moduleOptions())).toBeNull();
  });

  test('forRootAsync() forwards useFactory/inject and imports to the options provider', () => {
    class FakeConfigModule {}
    const useFactory = () => moduleOptions();
    const dynamicModule = KnotModule.forRootAsync({
      imports: [FakeConfigModule],
      useFactory,
      inject: ['CONFIG_TOKEN'],
    });

    expect(dynamicModule.imports).toEqual([FakeConfigModule]);
    const optionsProvider = (dynamicModule.providers ?? []).find(
      (p): p is Extract<Provider, { provide: unknown }> =>
        typeof p === 'object' && p !== null && 'provide' in p && p.provide === KNOT_MODULE_OPTIONS
    );
    expect((optionsProvider as { useFactory: unknown }).useFactory).toBe(useFactory);
    expect((optionsProvider as { inject: unknown }).inject).toEqual(['CONFIG_TOKEN']);
  });
});
