import type { Knot } from '../knot.js';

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
 *
 * All reveal paths are fail-closed by default: non-envelope input or decrypt
 * failure throws. Pass `{ allowPlaintext: true }` only for migration windows
 * where legacy plaintext rows may still exist alongside encrypted ones.
 */

export async function seal(knot: Knot, tenantId: string, plaintext: string, aad?: string): Promise<string> {
  return knot.encrypt(tenantId, plaintext, aad === undefined ? {} : { aad });
}

export interface RevealOptions {
  /**
   * If true, return non-envelope input as-is instead of throwing.
   * Intended for migration windows where some rows are still plaintext.
   * NEVER enable in normal production — it defeats strict mode.
   * Default: false (fail-closed).
   */
  allowPlaintext?: boolean;
}

export async function reveal(
  knot: Knot,
  tenantId: string,
  envelope: string | null | undefined,
  opts: RevealOptions & { aad?: string } = {}
): Promise<string | null> {
  if (envelope == null) return null;
  if (opts.allowPlaintext) {
    const { isEnvelope } = await import('../envelope.js');
    if (!isEnvelope(envelope)) return envelope;
  }
  return knot.decrypt(tenantId, envelope, opts.aad === undefined ? {} : { aad: opts.aad });
}

export interface RevealConfig {
  tenantIdColumn: string;
  fields: readonly string[];
  /**
   * Optional AAD derivation from field name. When provided, the returned
   * string is bound into the ciphertext on encrypt and required on decrypt —
   * this prevents ciphertext-swap attacks across fields within the same
   * tenant (e.g. copying tenant A's `email` ciphertext into their `apiKey`
   * column). The same function must be used on both sides.
   *
   * If the returned value changes for a field (e.g. schema rename), existing
   * ciphertext becomes unreadable. Treat the output as part of your schema.
   */
  aadFor?: (fieldName: string) => string;
}

export async function revealRows<T extends Record<string, unknown>>(
  knot: Knot,
  rows: T[],
  cfg: RevealConfig,
  opts: RevealOptions = {}
): Promise<T[]> {
  const { isEnvelope } = await import('../envelope.js');
  return Promise.all(
    rows.map(async (row) => {
      const tenantId = row[cfg.tenantIdColumn];
      if (typeof tenantId !== 'string' || tenantId.length === 0) {
        throw new Error(
          `knot/drizzle: row is missing tenant id on column "${cfg.tenantIdColumn}"`
        );
      }
      const out: Record<string, unknown> = { ...row };
      for (const f of cfg.fields) {
        const v = out[f];
        if (v == null) continue;
        if (typeof v !== 'string') continue;
        if (opts.allowPlaintext && !isEnvelope(v)) continue;
        const aad = cfg.aadFor ? cfg.aadFor(f) : undefined;
        out[f] = await knot.decrypt(tenantId, v, aad === undefined ? {} : { aad });
      }
      return out as T;
    })
  );
}

export async function sealRow<T extends Record<string, unknown>>(
  knot: Knot,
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
    if (v == null) continue;
    if (typeof v !== 'string') continue;
    // Always encrypt non-null strings — including empty strings. No
    // prefix-based skip: a plaintext value happening to start with "k1."
    // must NOT bypass encryption.
    const aad = cfg.aadFor ? cfg.aadFor(f) : undefined;
    out[f] = await knot.encrypt(tenantId, v, aad === undefined ? {} : { aad });
  }
  return out as T;
}
