/**
 * Minimal structural mirrors of the TypeORM types this adapter needs.
 *
 * We deliberately do NOT import from `typeorm` — matching `src/prisma` and
 * `src/drizzle`, neither of which imports `@prisma/client` or `drizzle-orm`
 * either. TypeScript uses structural typing, so an object built against
 * these local shapes is assignable wherever the real typeorm types are
 * expected (`DataSourceOptions.subscribers`, `@Column({ transformer })`,
 * etc.) — consumers get full type safety from their own `typeorm`
 * installation without this package ever depending on it, even at the
 * type level.
 */

export type AnyEntity = Record<string, unknown>;

export interface ValueTransformer {
  to(value: unknown): unknown;
  from(value: unknown): unknown;
}

export interface EntityMetadataLike {
  /** The entity's name as TypeORM sees it, e.g. `"ApiKey"`. */
  name: string;
}

export interface InsertEvent<Entity = AnyEntity> {
  entity: Entity;
  metadata: EntityMetadataLike;
}

export interface UpdateEvent<Entity = AnyEntity> {
  /**
   * The full entity being saved. Only populated when the update went
   * through `repository.save()` / the entity lifecycle. Absent for
   * `repository.update()` and raw QueryBuilder updates — those bypass
   * subscribers entirely (see `encryptPartial` for that path).
   */
  entity?: Entity;
  databaseEntity: Entity;
  metadata: EntityMetadataLike;
  updatedColumns: Array<{ propertyName: string }>;
}

export interface LoadEvent<Entity = AnyEntity> {
  metadata: EntityMetadataLike;
}

export interface EntitySubscriberInterface<Entity = AnyEntity> {
  listenTo?(): unknown;
  beforeInsert?(event: InsertEvent<Entity>): Promise<unknown> | void;
  beforeUpdate?(event: UpdateEvent<Entity>): Promise<unknown> | void;
  afterLoad?(entity: Entity, event?: LoadEvent<Entity>): Promise<unknown> | void;
}
