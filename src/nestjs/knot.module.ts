import { Module } from '@nestjs/common';
import type { DynamicModule, Provider } from '@nestjs/common';
import { Knot } from '../knot.js';
import { BlindIndex } from '../blind-index.js';
import { KnotService } from './knot.service.js';
import { KnotTenantContext } from './tenant-context.js';
import { KnotTenantMiddleware } from './knot-tenant.middleware.js';
import { KnotTenantGuard } from './knot-tenant.guard.js';
import { KNOT_MODULE_OPTIONS, KNOT_INSTANCE, KNOT_BLIND_INDEX_INSTANCE } from './constants.js';
import type { KnotModuleOptions, KnotModuleAsyncOptions } from './interfaces.js';

const sharedProviders: Provider[] = [
  {
    provide: KNOT_INSTANCE,
    useFactory: (options: KnotModuleOptions) => new Knot(options.knot),
    inject: [KNOT_MODULE_OPTIONS],
  },
  {
    provide: KNOT_BLIND_INDEX_INSTANCE,
    useFactory: (options: KnotModuleOptions) =>
      options.blindIndex ? new BlindIndex(options.blindIndex) : null,
    inject: [KNOT_MODULE_OPTIONS],
  },
  KnotTenantContext,
  KnotService,
  KnotTenantMiddleware,
  KnotTenantGuard,
];

const exportedProviders = [KnotService, KnotTenantContext, KnotTenantMiddleware, KnotTenantGuard, KNOT_INSTANCE];

/**
 * Wires up `Knot`, an optional `BlindIndex`, and the tenant-context plumbing
 * that lets `KnotService` resolve the current tenant's keys automatically.
 *
 *   KnotModule.forRoot({
 *     knot: { key: process.env.MASTER_KEY! },
 *     blindIndex: { key: process.env.MASTER_KEY! }, // optional
 *   })
 *
 * Apply `KnotTenantMiddleware` (or `KnotTenantGuard`) in your `AppModule` to
 * populate the tenant id per request — see the README's NestJS section.
 */
@Module({})
export class KnotModule {
  static forRoot(options: KnotModuleOptions): DynamicModule {
    return {
      module: KnotModule,
      global: options.isGlobal ?? false,
      providers: [{ provide: KNOT_MODULE_OPTIONS, useValue: options }, ...sharedProviders],
      exports: exportedProviders,
    };
  }

  static forRootAsync(options: KnotModuleAsyncOptions): DynamicModule {
    return {
      module: KnotModule,
      global: options.isGlobal ?? false,
      imports: options.imports ?? [],
      providers: [
        {
          provide: KNOT_MODULE_OPTIONS,
          useFactory: options.useFactory,
          inject: options.inject ?? [],
        },
        ...sharedProviders,
      ],
      exports: exportedProviders,
    };
  }
}
