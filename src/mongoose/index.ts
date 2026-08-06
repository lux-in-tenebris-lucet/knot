import type { Schema, Document, Query } from 'mongoose';
import type { Knot } from '../knot.js';
import { BlindIndex } from '../blind-index.js';

/**
 * Mongoose is an optional peer dependency. This file only ever imports its
 * *types* (erased at compile time), so knot's core stays zero-runtime-dependency
 * even when this subpath is published. Consumers must install `mongoose`
 * themselves to use it.
 */

type AnyObj = Record<string, unknown>;

// Mongoose's own Schema/Query overloads are heavily generic and awkward to
// satisfy from a generic plugin function. We register hooks through this
// narrow, loosely-typed view instead — the public API below still accepts a
// real `Schema`, so callers get normal editor support at the call site.
interface MongooseSchemaLike {
  pre(method: string, fn: (this: unknown) => unknown): unknown;
  post(method: string, fn: (this: unknown, result: unknown) => unknown): unknown;
  query: Record<string, (...args: never[]) => unknown>;
  statics: Record<string, (...args: never[]) => unknown>;
}

const CONTEXT_KEY = 'knotTenantId';

export interface KnotMongooseBlindIndexConfig {
  key: string | Uint8Array;
  /** Truncate to N bytes (default 16 = 128-bit). See {@link BlindIndex}. */
  outputBytes?: number;
  /** Map of encrypted field name -> path on the schema that stores its blind index. */
  fields: Record<string, string>;
}

export interface KnotMongooseOptions {
  knot: Knot;
  /** Name of the path on this schema that holds the tenant id (e.g. `organizationId`). */
  tenantIdColumn: string;
  /** Paths on this schema to encrypt at rest. */
  fields: readonly string[];
  /**
   * Optional AAD derivation from field name — see the Prisma/Drizzle adapters
   * for the full rationale. The same function must be used on both sides;
   * changing its output for a field makes existing ciphertext unreadable.
   */
  aadFor?: (fieldName: string) => string;
  /**
   * If true, the adapter returns non-envelope values as-is on read instead of
   * throwing. Intended only for migration windows where some rows are still
   * plaintext. NEVER enable in normal production — it defeats strict mode.
   * Default: false (fail-closed).
   */
  allowPlaintextReads?: boolean;
  /** Maintain sibling blind-index fields for equality lookups on encrypted fields. */
  blindIndex?: KnotMongooseBlindIndexConfig;
}

function isMongooseDocument(value: unknown): boolean {
  // Every hydrated Mongoose document carries an internal `$__` state bag;
  // lean() plain objects never do. This is the same check Mongoose itself
  // uses internally (see mongoose/lib/helpers/isMongooseObject.js).
  return !!value && typeof value === 'object' && (value as AnyObj)['$__'] != null;
}

function readContextTenantId(bag: AnyObj | null | undefined): string | undefined {
  const v = bag?.[CONTEXT_KEY];
  return typeof v === 'string' && v.length > 0 ? v : undefined;
}

function resolveDocTenantId(doc: Document, cfg: KnotMongooseOptions): string {
  const fromContext = readContextTenantId(doc.$locals as AnyObj);
  const tenantId = fromContext ?? doc.get(cfg.tenantIdColumn);
  if (typeof tenantId !== 'string' || tenantId.length === 0) {
    throw new Error(
      `knot/mongoose: missing tenant id — set doc.$locals.${CONTEXT_KEY} or populate "${cfg.tenantIdColumn}"`
    );
  }
  return tenantId;
}

function resolveQueryTenantId(query: Query<unknown, unknown>, cfg: KnotMongooseOptions): string {
  const options = (query.getOptions?.() ?? {}) as AnyObj;
  const fromContext = readContextTenantId(options);
  if (fromContext) return fromContext;

  const filter = (query.getQuery?.() ?? {}) as AnyObj;
  const fromFilter = filter[cfg.tenantIdColumn];
  if (typeof fromFilter === 'string' && fromFilter.length > 0) return fromFilter;

  const update = (query.getUpdate?.() ?? {}) as AnyObj | null;
  const setBlock = (update?.['$set'] ?? {}) as AnyObj;
  const fromUpdate = update?.[cfg.tenantIdColumn];
  const fromSet = setBlock[cfg.tenantIdColumn];
  if (typeof fromUpdate === 'string' && fromUpdate.length > 0) return fromUpdate;
  if (typeof fromSet === 'string' && fromSet.length > 0) return fromSet;

  throw new Error(
    `knot/mongoose: cannot resolve tenant id for this query — include "${cfg.tenantIdColumn}" in ` +
      `the filter/update, or call .setOptions({ ${CONTEXT_KEY}: '...' })`
  );
}

async function encryptValue(
  cfg: KnotMongooseOptions,
  field: string,
  value: string,
  tenantId: string
): Promise<string> {
  const aad = cfg.aadFor?.(field);
  return cfg.knot.encrypt(tenantId, value, aad === undefined ? {} : { aad });
}

async function decryptValue(
  cfg: KnotMongooseOptions,
  field: string,
  value: string,
  tenantId: string
): Promise<string> {
  if (cfg.allowPlaintextReads) {
    const { isEnvelope } = await import('../envelope.js');
    if (!isEnvelope(value)) return value;
  }
  const aad = cfg.aadFor?.(field);
  return cfg.knot.decrypt(tenantId, value, aad === undefined ? {} : { aad });
}

/**
 * Mongoose schema plugin: encrypts configured paths on save/update,
 * decrypts on read, and maintains sibling blind-index fields for equality
 * queries.
 *
 *   import { knotMongoose } from 'knot-tenant-encryption/mongoose';
 *
 *   schema.plugin(knotMongoose, {
 *     knot,
 *     tenantIdColumn: 'organizationId',
 *     fields: ['apiKey'],
 *     blindIndex: {
 *       key: process.env.BLIND_INDEX_KEY!,
 *       fields: { apiKey: 'apiKeyIndex' },
 *     },
 *   });
 *
 * Fail-closed by default, matching the Prisma/Drizzle adapters: a document
 * whose field isn't a valid envelope, was tampered with, or was encrypted
 * for a different tenant raises on read. Pass `allowPlaintextReads: true`
 * only during a migration window.
 *
 * TENANT ID RESOLUTION: checked in this order —
 *   1. `.setOptions({ knotTenantId })` (queries) or `doc.$locals.knotTenantId`
 *      (documents) — an explicit context override.
 *   2. The configured `tenantIdColumn`, read from the document, the query
 *      filter, or the update payload.
 *
 * KNOWN SHARP EDGES:
 *
 * - Update operations that bypass document middleware: `updateOne`,
 *   `updateMany`, `findOneAndUpdate`, `findOneAndReplace`, and `replaceOne`
 *   are intercepted below — their `pre` query hooks encrypt matching
 *   top-level and `$set` fields. `Model.collection.*` (the raw driver),
 *   `bulkWrite`, and `insertMany` are NOT intercepted: Mongoose does not run
 *   schema middleware for them at all. Route writes through the intercepted
 *   methods, or encrypt manually with `knot.encrypt()` first.
 * - Reads are decrypted from `post('find')` / `post('findOne')` /
 *   `post('findOneAndUpdate')` / `post('findOneAndDelete')` /
 *   `post('findOneAndReplace')` — deliberately NOT from `post('init')`.
 *   Mongoose's own docs state that `init` hooks are always synchronous; a
 *   Promise returned from one is discarded, so async decryption there would
 *   race the caller and intermittently leave ciphertext in place. The
 *   query-level hooks below are real async hooks and cover both hydrated
 *   documents and `.lean()` plain objects (which skip `init` entirely)
 *   uniformly.
 * - `save()` decrypts its result back to plaintext via `post('save')` so
 *   `create()`/`doc.save()` hand back the value you wrote, not the
 *   ciphertext just persisted.
 */
export function knotMongoose(schema: Schema, opts: KnotMongooseOptions): void {
  const cfg = opts;
  if (!cfg.knot) throw new Error('knot/mongoose: `knot` is required');
  if (!cfg.tenantIdColumn) throw new Error('knot/mongoose: `tenantIdColumn` is required');
  if (!cfg.fields || cfg.fields.length === 0) throw new Error('knot/mongoose: `fields` must be non-empty');
  if (cfg.fields.includes(cfg.tenantIdColumn)) {
    throw new Error('knot/mongoose: `tenantIdColumn` must not be one of the encrypted `fields`');
  }

  const bi = cfg.blindIndex
    ? new BlindIndex(
        cfg.blindIndex.outputBytes === undefined
          ? { key: cfg.blindIndex.key }
          : { key: cfg.blindIndex.key, outputBytes: cfg.blindIndex.outputBytes }
      )
    : undefined;

  if (cfg.blindIndex) {
    for (const source of Object.keys(cfg.blindIndex.fields)) {
      if (!cfg.fields.includes(source)) {
        throw new Error(`knot/mongoose: blindIndex references field "${source}" not listed in \`fields\``);
      }
    }
  }

  // Communicates, from pre-save to post-save, exactly which fields this
  // save() call actually encrypted — see decryptDocInPlace below for why.
  const ENCRYPTED_THIS_SAVE = '__knotEncryptedThisSave';

  async function encryptDocInPlace(doc: Document): Promise<void> {
    const tenantId = resolveDocTenantId(doc, cfg);
    const touched: string[] = [];
    for (const field of cfg.fields) {
      if (!doc.isModified(field)) continue;
      const value: unknown = doc.get(field);
      if (value == null || typeof value !== 'string') continue;
      const idxPath = cfg.blindIndex?.fields[field];
      if (bi && idxPath) {
        doc.set(idxPath, await bi.compute(tenantId, field, value));
      }
      doc.set(field, await encryptValue(cfg, field, value, tenantId));
      touched.push(field);
    }
    doc.$locals[ENCRYPTED_THIS_SAVE] = touched;
  }

  function rawBagOf(doc: Document): AnyObj {
    // Write straight to the internal doc bag rather than doc.set(): set()
    // would mark these paths modified, so an untouched doc that's simply
    // re-saved after a read would re-encrypt (and re-derive a new envelope
    // for) fields the caller never changed.
    return (doc as unknown as AnyObj)['_doc'] as AnyObj;
  }

  async function decryptDocInPlace(doc: Document): Promise<void> {
    // Only decrypt fields pre-save actually just encrypted. A field that
    // was untouched (isModified === false) was skipped by encryptDocInPlace
    // and is therefore still holding the plaintext left over from an
    // earlier read — decrypting it again would throw (or worse, silently
    // corrupt it) since it was never re-enveloped by this save.
    const touched = (doc.$locals[ENCRYPTED_THIS_SAVE] as string[] | undefined) ?? [];
    if (touched.length === 0) return;
    const tenantId = resolveDocTenantId(doc, cfg);
    const raw = rawBagOf(doc);
    for (const field of touched) {
      const value = raw[field];
      if (value == null || typeof value !== 'string') continue;
      raw[field] = await decryptValue(cfg, field, value, tenantId);
    }
    delete doc.$locals[ENCRYPTED_THIS_SAVE];
  }

  // Decrypts a single query result — hydrated Document or lean plain object.
  //
  // IMPORTANT: this does NOT run via post('init'). Mongoose's own docs state
  // that init hooks are always synchronous (see Document.prototype.init in
  // mongoose's own source) — any Promise a post('init') hook returns is
  // discarded by Kareem's execPostSync, so async decryption there silently
  // races the caller and randomly leaves ciphertext in place. Every read
  // path is decrypted here instead, from the async (properly awaited)
  // post-find-family query hooks below, which cover both hydrated documents
  // (already run through init by the time this fires) and lean() results
  // (which skip init entirely).
  async function decryptResultInPlace(query: Query<unknown, unknown> | undefined, item: unknown): Promise<void> {
    if (item == null) return;
    const options = (query?.getOptions?.() ?? {}) as AnyObj;
    const fromContext = readContextTenantId(options);

    if (isMongooseDocument(item)) {
      const doc = item as Document;
      const tenantId = fromContext ?? doc.get(cfg.tenantIdColumn);
      if (typeof tenantId !== 'string' || tenantId.length === 0) {
        throw new Error(`knot/mongoose: result is missing tenant id at "${cfg.tenantIdColumn}"`);
      }
      const raw = rawBagOf(doc);
      for (const field of cfg.fields) {
        const value = raw[field];
        if (value == null || typeof value !== 'string') continue;
        raw[field] = await decryptValue(cfg, field, value, tenantId);
      }
      return;
    }

    const obj = item as AnyObj;
    const tenantId = fromContext ?? obj[cfg.tenantIdColumn];
    if (typeof tenantId !== 'string' || tenantId.length === 0) {
      throw new Error(`knot/mongoose: lean result is missing tenant id at "${cfg.tenantIdColumn}"`);
    }
    for (const field of cfg.fields) {
      const value = obj[field];
      if (value == null || typeof value !== 'string') continue;
      obj[field] = await decryptValue(cfg, field, value, tenantId);
    }
  }

  async function encryptUpdateInPlace(query: Query<unknown, unknown>): Promise<void> {
    const tenantId = resolveQueryTenantId(query, cfg);
    const update = (query.getUpdate?.() ?? {}) as AnyObj;
    const setBlock = update['$set'] as AnyObj | undefined;
    for (const field of cfg.fields) {
      const idxPath = cfg.blindIndex?.fields[field];

      if (typeof update[field] === 'string') {
        const plain = update[field] as string;
        if (bi && idxPath) update[idxPath] = await bi.compute(tenantId, field, plain);
        update[field] = await encryptValue(cfg, field, plain, tenantId);
      }
      if (setBlock && typeof setBlock[field] === 'string') {
        const plain = setBlock[field] as string;
        if (bi && idxPath) setBlock[idxPath] = await bi.compute(tenantId, field, plain);
        setBlock[field] = await encryptValue(cfg, field, plain, tenantId);
      }
    }
  }

  const s = schema as unknown as MongooseSchemaLike;

  s.pre('save', function (this: unknown) {
    return encryptDocInPlace(this as Document);
  });

  // Restores plaintext on the document `save()`/`create()` resolve with, so
  // the caller sees the value they wrote rather than the ciphertext the
  // pre-save hook just stored. This is a genuine async hook (unlike 'init'
  // — see decryptResultInPlace above) so it's safe to await crypto here.
  s.post('save', function (this: unknown) {
    return decryptDocInPlace(this as Document);
  });

  const UPDATE_METHODS = ['updateOne', 'updateMany', 'findOneAndUpdate', 'findOneAndReplace', 'replaceOne'];
  for (const method of UPDATE_METHODS) {
    s.pre(method, function (this: unknown) {
      return encryptUpdateInPlace(this as Query<unknown, unknown>);
    });
  }

  const READ_METHODS = ['find', 'findOne', 'findOneAndUpdate', 'findOneAndDelete', 'findOneAndReplace'];
  for (const method of READ_METHODS) {
    s.post(method, function (this: unknown, result: unknown) {
      const query = this as Query<unknown, unknown>;
      if (result == null) return undefined;
      if (Array.isArray(result)) {
        return Promise.all(result.map((r) => decryptResultInPlace(query, r)));
      }
      return decryptResultInPlace(query, result);
    });
  }

  if (cfg.blindIndex && bi) {
    const blindIndexCfg = cfg.blindIndex;

    // A genuine mongoose query helper (schema.query.*): stays synchronous
    // and chainable, at the cost of taking an already-computed index value
    // rather than the raw plaintext — computing the HMAC needs Web Crypto,
    // which is inherently async, and query helpers must return `this`
    // synchronously to stay chainable.
    s.query['whereKnotIndex'] = function (this: Query<unknown, unknown>, field: string, indexValue: string) {
      const idxPath = blindIndexCfg.fields[field];
      if (!idxPath) throw new Error(`knot/mongoose: no blind index configured for field "${field}"`);
      return (this as unknown as { where(p: string): { equals(v: string): unknown } })
        .where(idxPath)
        .equals(indexValue);
    };

    // Convenience statics that do the compute-then-query round trip in one
    // call, for the common case where chaining isn't needed.
    s.statics['computeKnotIndex'] = function (field: string, tenantId: string, value: string): Promise<string> {
      if (!blindIndexCfg.fields[field]) {
        throw new Error(`knot/mongoose: no blind index configured for field "${field}"`);
      }
      return bi.compute(tenantId, field, value);
    };

    s.statics['findByKnotIndex'] = async function (
      this: { find(filter: AnyObj): unknown },
      field: string,
      tenantId: string,
      value: string
    ) {
      const idxPath = blindIndexCfg.fields[field];
      if (!idxPath) throw new Error(`knot/mongoose: no blind index configured for field "${field}"`);
      const computed = await bi.compute(tenantId, field, value);
      return this.find({ [idxPath]: computed });
    };

    s.statics['findOneByKnotIndex'] = async function (
      this: { findOne(filter: AnyObj): unknown },
      field: string,
      tenantId: string,
      value: string
    ) {
      const idxPath = blindIndexCfg.fields[field];
      if (!idxPath) throw new Error(`knot/mongoose: no blind index configured for field "${field}"`);
      const computed = await bi.compute(tenantId, field, value);
      return this.findOne({ [idxPath]: computed });
    };
  }
}
