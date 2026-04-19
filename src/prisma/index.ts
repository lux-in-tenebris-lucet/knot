import type { Knot } from '../knot.js';

export interface ModelConfig {
  /** Name of the column on this model that holds the tenant id (e.g. `organization_id`). */
  tenantIdColumn: string;
  /** Fields on this model to encrypt at rest. */
  fields: readonly string[];
}

export interface KnotPrismaOptions {
  knot: Knot;
  /** Map of model name → config. Model name matches Prisma model names (usually PascalCase). */
  models: Record<string, ModelConfig>;
  /**
   * If true, the adapter returns non-envelope values as-is on read instead of
   * throwing. Intended only for migration windows where some rows are still
   * plaintext. NEVER enable in normal production — it defeats strict mode.
   * Default: false (fail-closed).
   */
  allowPlaintextReads?: boolean;
}

type AnyObj = Record<string, unknown>;

/**
 * Prisma client extension that transparently encrypts/decrypts configured fields.
 *
 * Usage:
 *   import { PrismaClient } from '@prisma/client';
 *   import { Knot } from 'knot';
 *   import { knotPrisma } from 'knot/prisma';
 *
 *   const knot = Knot.fromEnv();
 *   const prisma = new PrismaClient().$extends(knotPrisma({
 *     knot,
 *     models: {
 *       ApiKey: { tenantIdColumn: 'organization_id', fields: ['value'] },
 *     },
 *   }));
 *
 * Fail-closed by default: a row whose "encrypted" field is plaintext, a row
 * whose ciphertext was tampered with, or a row whose tenant id doesn't match
 * the envelope's binding will raise on read rather than silently returning
 * unverified data.
 */
export function knotPrisma(opts: KnotPrismaOptions) {
  const { knot, models, allowPlaintextReads = false } = opts;

  async function encryptRow(modelName: string, row: AnyObj): Promise<AnyObj> {
    const cfg = models[modelName];
    if (!cfg) return row;
    const tenantId = row[cfg.tenantIdColumn];
    if (typeof tenantId !== 'string' || tenantId.length === 0) {
      throw new Error(
        `knot/prisma: model ${modelName} is missing tenantId column "${cfg.tenantIdColumn}" on write`
      );
    }
    const out: AnyObj = { ...row };
    for (const field of cfg.fields) {
      const v = out[field];
      if (v == null) continue;
      if (typeof v !== 'string' || v.length === 0) continue;
      // Always encrypt. No prefix-based skip: a plaintext value happening to
      // start with "k1." must NOT bypass encryption.
      out[field] = await knot.encrypt(tenantId, v);
    }
    return out;
  }

  async function decryptRow(modelName: string, row: AnyObj): Promise<AnyObj> {
    const cfg = models[modelName];
    if (!cfg) return row;
    const tenantId = row[cfg.tenantIdColumn];
    if (typeof tenantId !== 'string' || tenantId.length === 0) {
      throw new Error(
        `knot/prisma: model ${modelName} row is missing tenantId column "${cfg.tenantIdColumn}" on read`
      );
    }
    const { isEnvelope } = await import('../envelope.js');
    const out: AnyObj = { ...row };
    for (const field of cfg.fields) {
      const v = out[field];
      if (v == null) continue;
      if (typeof v !== 'string') continue;
      if (allowPlaintextReads && !isEnvelope(v)) continue;
      // Fail-closed: any decrypt error (non-envelope, tampered ciphertext,
      // tenant mismatch, unknown keyId) bubbles up to the caller.
      out[field] = await knot.decrypt(tenantId, v);
    }
    return out;
  }

  async function decryptResult(modelName: string, result: unknown): Promise<unknown> {
    if (result == null) return result;
    if (Array.isArray(result)) {
      return Promise.all(result.map((r) => decryptRow(modelName, r as AnyObj)));
    }
    if (typeof result === 'object') {
      return decryptRow(modelName, result as AnyObj);
    }
    return result;
  }

  const modelNames = Object.keys(models);
  const query: Record<string, Record<string, unknown>> = {};

  for (const modelName of modelNames) {
    query[modelName] = {
      async create({ args, query }: { args: { data: AnyObj }; query: (a: unknown) => Promise<unknown> }) {
        args.data = await encryptRow(modelName, args.data);
        return decryptResult(modelName, await query(args));
      },
      async createMany({ args, query }: { args: { data: AnyObj | AnyObj[] }; query: (a: unknown) => Promise<unknown> }) {
        if (Array.isArray(args.data)) {
          args.data = await Promise.all(args.data.map((d) => encryptRow(modelName, d)));
        } else {
          args.data = await encryptRow(modelName, args.data);
        }
        return query(args);
      },
      async update({ args, query }: { args: { data: AnyObj; where: AnyObj }; query: (a: unknown) => Promise<unknown> }) {
        if ('where' in args && args.where) {
          const merged = { ...args.where, ...args.data } as AnyObj;
          args.data = await encryptRow(modelName, merged);
          for (const k of Object.keys(args.where)) delete (args.data as AnyObj)[k];
        }
        return decryptResult(modelName, await query(args));
      },
      async upsert({ args, query }: { args: { create: AnyObj; update: AnyObj; where: AnyObj }; query: (a: unknown) => Promise<unknown> }) {
        args.create = await encryptRow(modelName, args.create);
        const mergedUpdate = { ...args.where, ...args.update };
        args.update = await encryptRow(modelName, mergedUpdate);
        for (const k of Object.keys(args.where)) delete (args.update as AnyObj)[k];
        return decryptResult(modelName, await query(args));
      },
      async findUnique({ args, query }: { args: unknown; query: (a: unknown) => Promise<unknown> }) {
        return decryptResult(modelName, await query(args));
      },
      async findFirst({ args, query }: { args: unknown; query: (a: unknown) => Promise<unknown> }) {
        return decryptResult(modelName, await query(args));
      },
      async findMany({ args, query }: { args: unknown; query: (a: unknown) => Promise<unknown> }) {
        return decryptResult(modelName, await query(args));
      },
    };
  }

  return {
    name: 'knot',
    query,
  };
}
