import { KnotError } from '../errors.js';
import { tryGetTenantId } from './context.js';
import { encryptEntityFields, decryptEntityFields } from './crypto.js';
import type { Knot } from '../knot.js';
import type { TypeOrmEntityConfig } from './config.js';
import type {
  AnyEntity,
  EntitySubscriberInterface,
  InsertEvent,
  UpdateEvent,
  LoadEvent,
} from './types.js';

export class TenantContextMismatchError extends KnotError {
  constructor(entityLabel: string, ambientTenantId: string, rowTenantId: string) {
    super(
      `knot/typeorm: ambient tenant context ("${ambientTenantId}", set via runWithTenant) does ` +
        `not match ${entityLabel}'s own tenant id column ("${rowTenantId}"). Refusing to ` +
        'encrypt/decrypt — this usually means a query is missing a tenant-scoping filter and ' +
        "returned (or is about to write) a row that belongs to a different tenant than the " +
        'current request.'
    );
    this.name = 'TenantContextMismatchError';
  }
}

export interface KnotSubscriberOptions {
  knot: Knot;
  /** Map of entity name (as TypeORM sees it — `EntityMetadata.name`, usually the class name) → config. */
  entities: Record<string, TypeOrmEntityConfig>;
}

function resolveTenantId(entityLabel: string, cfg: TypeOrmEntityConfig, entity: AnyEntity): string {
  const rowTenantId = entity[cfg.tenantIdColumn];
  const ambientTenantId = tryGetTenantId();

  if (typeof rowTenantId !== 'string' || rowTenantId.length === 0) {
    if (ambientTenantId !== undefined) return ambientTenantId;
    throw new TypeError(
      `knot/typeorm: ${entityLabel} is missing tenantId column "${cfg.tenantIdColumn}"`
    );
  }

  // If the caller wrapped this work in runWithTenant(), cross-check the
  // row's own tenant id against it. A mismatch means a query somewhere is
  // missing a tenant-scoping filter — fail loudly rather than
  // encrypting/decrypting under whichever tenant the row happens to claim.
  if (ambientTenantId !== undefined && ambientTenantId !== rowTenantId) {
    throw new TenantContextMismatchError(entityLabel, ambientTenantId, rowTenantId);
  }

  return rowTenantId;
}

function entityLabelOf(entity: AnyEntity, event?: LoadEvent): string | undefined {
  return event?.metadata.name ?? (entity.constructor as { name?: string } | undefined)?.name;
}

/**
 * TypeORM entity subscriber that performs the actual (async) encrypt/decrypt
 * work `encryptedColumn()` cannot do inside its synchronous transformer.
 * Register it once on your DataSource:
 *
 *   new DataSource({
 *     ...,
 *     subscribers: [createKnotSubscriber({
 *       knot,
 *       entities: { ApiKey: { tenantIdColumn: 'organizationId', fields: ['value'] } },
 *     })],
 *   })
 *
 * Covers the entity lifecycle: `save()` / `insert()` (via `beforeInsert`),
 * `save()` on an existing entity (via `beforeUpdate`), and any `find*()`
 * load (via `afterLoad`). It does NOT cover `repository.update()` or a raw
 * QueryBuilder update/insert — TypeORM does not run subscribers for those.
 * Use `encryptPartial()` to pre-encrypt values before calling them, and
 * `decryptRows()` for raw QueryBuilder reads (`.getRawMany()`), which never
 * produce real entity instances and so never trigger `afterLoad`.
 */
export function createKnotSubscriber(opts: KnotSubscriberOptions): EntitySubscriberInterface {
  const { knot, entities } = opts;

  return {
    async beforeInsert(event: InsertEvent): Promise<void> {
      const label = event.metadata.name;
      const cfg = entities[label];
      if (!cfg) return;
      const tenantId = resolveTenantId(label, cfg, event.entity);
      await encryptEntityFields(knot, tenantId, cfg, event.entity);
    },

    async beforeUpdate(event: UpdateEvent): Promise<void> {
      const label = event.metadata.name;
      const cfg = entities[label];
      if (!cfg) return;
      // `entity` is only populated when the update went through the full
      // entity lifecycle (repository.save()). Partial updates via
      // repository.update() / QueryBuilder never reach subscribers at all,
      // so this isn't the guard against that path — see encryptPartial().
      if (!event.entity) return;

      const changedFields = event.updatedColumns
        .map((c) => c.propertyName)
        .filter((name) => cfg.fields.includes(name));
      if (changedFields.length === 0) return;

      const tenantId = resolveTenantId(label, cfg, event.entity);
      await encryptEntityFields(knot, tenantId, cfg, event.entity, changedFields);
    },

    async afterLoad(entity: AnyEntity, event?: LoadEvent): Promise<void> {
      const label = entityLabelOf(entity, event);
      if (!label) return;
      const cfg = entities[label];
      if (!cfg) return;
      const tenantId = resolveTenantId(label, cfg, entity);
      await decryptEntityFields(knot, tenantId, cfg, entity);
    },
  };
}
