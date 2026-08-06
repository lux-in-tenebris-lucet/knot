import type { Knot } from '../knot.js';
import type { TypeOrmEntityConfig } from './config.js';

type AnyObj = Record<string, unknown>;

/**
 * Pre-encrypt a partial update payload for `repository.update()` / a raw
 * QueryBuilder update — both bypass TypeORM's entity lifecycle, so
 * `createKnotSubscriber()` never sees them. Only fields present in
 * `partial` are touched.
 *
 *   await repo.update({ id }, await encryptPartial(knot, tenantId, cfg, { value: 'new-secret' }));
 */
export async function encryptPartial<T extends AnyObj>(
  knot: Knot,
  tenantId: string,
  cfg: TypeOrmEntityConfig,
  partial: Partial<T>
): Promise<Partial<T>> {
  if (typeof tenantId !== 'string' || tenantId.length === 0) {
    throw new TypeError('tenantId must be a non-empty string');
  }
  const out: AnyObj = { ...partial };

  if (cfg.blindIndex) {
    for (const bi of cfg.blindIndex) {
      const v = out[bi.sourceField];
      if (typeof v !== 'string') continue;
      out[bi.column] = await bi.index.compute(tenantId, bi.sourceField, v);
    }
  }
  for (const field of cfg.fields) {
    const v = out[field];
    if (v == null) continue;
    if (typeof v !== 'string') continue;
    // Always encrypt non-null strings — including empty strings. No
    // prefix-based skip: a plaintext value happening to start with "k1."
    // must NOT bypass encryption.
    const aad = cfg.aadFor ? cfg.aadFor(field) : undefined;
    out[field] = await knot.encrypt(tenantId, v, aad === undefined ? {} : { aad });
  }
  return out as Partial<T>;
}

/**
 * Decrypt plain row objects from a raw QueryBuilder read (`.getRawMany()`,
 * `.getRawOne()`) or any path that doesn't produce real entity instances —
 * those never run `afterLoad`, so the subscriber never sees them.
 */
export async function decryptRows<T extends AnyObj>(
  knot: Knot,
  cfg: TypeOrmEntityConfig,
  rows: readonly T[]
): Promise<T[]> {
  return Promise.all(
    rows.map(async (row) => {
      const tenantId = row[cfg.tenantIdColumn];
      if (typeof tenantId !== 'string' || tenantId.length === 0) {
        throw new TypeError(
          `knot/typeorm: row is missing tenant id on column "${cfg.tenantIdColumn}"`
        );
      }
      const out: AnyObj = { ...row };
      for (const field of cfg.fields) {
        const v = out[field];
        if (v == null) continue;
        if (typeof v !== 'string') continue;
        const aad = cfg.aadFor ? cfg.aadFor(field) : undefined;
        // Fail-closed: any decrypt error bubbles up to the caller.
        out[field] = await knot.decrypt(tenantId, v, aad === undefined ? {} : { aad });
      }
      return out as T;
    })
  );
}
