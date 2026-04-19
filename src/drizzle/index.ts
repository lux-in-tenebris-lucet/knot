import type { Knot } from '../knot.js';
import { isEnvelope } from '../envelope.js';

/**
 * Drizzle does not have a middleware hook like Prisma $extends. These helpers
 * give you explicit, composable encrypt/decrypt at the query boundary.
 *
 *   import { seal, reveal, revealRows } from 'knot/drizzle';
 *
 *   // write:
 *   await db.insert(apiKeys).values({
 *     organizationId: org.id,
 *     value: await seal(knot, org.id, 'sk_live_abc'),
 *   });
 *
 *   // read single:
 *   const row = await db.query.apiKeys.findFirst();
 *   if (row) row.value = await reveal(knot, row.organizationId, row.value);
 *
 *   // read many, decrypting specific fields:
 *   const rows = await revealRows(knot, await db.select().from(apiKeys), {
 *     tenantIdColumn: 'organizationId',
 *     fields: ['value'],
 *   });
 */

import type { Knot as KnotType } from '../knot.js';

export async function seal(knot: KnotType, tenantId: string, plaintext: string): Promise<string> {
  return knot.encrypt(tenantId, plaintext);
}

export async function reveal(knot: KnotType, tenantId: string, envelope: string | null | undefined): Promise<string | null> {
  if (envelope == null) return null;
  if (!isEnvelope(envelope)) return envelope;
  return knot.decrypt(tenantId, envelope);
}

export interface RevealConfig {
  tenantIdColumn: string;
  fields: readonly string[];
}

export async function revealRows<T extends Record<string, unknown>>(
  knot: KnotType,
  rows: T[],
  cfg: RevealConfig
): Promise<T[]> {
  return Promise.all(
    rows.map(async (row) => {
      const tenantId = row[cfg.tenantIdColumn];
      if (typeof tenantId !== 'string') return row;
      const out: Record<string, unknown> = { ...row };
      for (const f of cfg.fields) {
        const v = out[f];
        if (typeof v === 'string' && isEnvelope(v)) {
          try {
            out[f] = await knot.decrypt(tenantId, v);
          } catch {
            // leave as-is on failure
          }
        }
      }
      return out as T;
    })
  );
}

export async function sealRow<T extends Record<string, unknown>>(
  knot: KnotType,
  row: T,
  cfg: RevealConfig
): Promise<T> {
  const tenantId = row[cfg.tenantIdColumn];
  if (typeof tenantId !== 'string' || tenantId.length === 0) {
    throw new Error(
      `knot/drizzle: missing tenant id on column "${cfg.tenantIdColumn}" when sealing row`
    );
  }
  const out: Record<string, unknown> = { ...row };
  for (const f of cfg.fields) {
    const v = out[f];
    if (typeof v === 'string' && v.length > 0 && !isEnvelope(v)) {
      out[f] = await knot.encrypt(tenantId, v);
    }
  }
  return out as T;
}
