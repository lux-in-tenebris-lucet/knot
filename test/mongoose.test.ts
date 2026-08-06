import mongoose, { Schema } from 'mongoose';
import { MongoMemoryServer } from 'mongodb-memory-server';
import { afterAll, afterEach, beforeAll, describe, expect, test } from 'vitest';
import { Knot, StrictModeViolationError } from '../src/index.js';
import { knotMongoose } from '../src/mongoose/index.js';

const MK = 'mongoose-adapter-test-master-key-32b';

let mongod: MongoMemoryServer;
let modelCounter = 0;

beforeAll(async () => {
  mongod = await MongoMemoryServer.create();
  await mongoose.connect(mongod.getUri());
}, 60_000);

afterAll(async () => {
  await mongoose.disconnect();
  await mongod.stop();
});

afterEach(async () => {
  for (const name of Object.keys(mongoose.connection.collections)) {
    await mongoose.connection.collections[name]!.deleteMany({});
  }
});

interface Opts {
  knot: Knot;
  tenantIdColumn?: string;
  fields?: string[];
  allowPlaintextReads?: boolean;
  aadFor?: (f: string) => string;
  blindIndex?: {
    key: string | Uint8Array;
    outputBytes?: number;
    fields: Record<string, string>;
  };
}

function buildModel(opts: Opts) {
  const schema = new Schema(
    {
      organizationId: { type: String },
      apiKey: { type: String },
      apiKeyIndex: { type: String },
      label: { type: String },
    },
    { strict: false }
  );
  schema.plugin(knotMongoose, {
    knot: opts.knot,
    tenantIdColumn: opts.tenantIdColumn ?? 'organizationId',
    fields: opts.fields ?? ['apiKey'],
    allowPlaintextReads: opts.allowPlaintextReads,
    aadFor: opts.aadFor,
    blindIndex: opts.blindIndex,
  });
  modelCounter += 1;
  return mongoose.model(`ApiKey${modelCounter}`, schema);
}

describe('mongoose adapter: encrypt on save / decrypt on read', () => {
  test('save() encrypts the configured field at rest', async () => {
    const knot = new Knot({ key: MK });
    const Model = buildModel({ knot });

    const doc = await Model.create({ organizationId: 'tenant-a', apiKey: 'sk_live_abc' });
    const raw = await Model.collection.findOne({ _id: doc._id });

    expect(raw!['apiKey']).not.toBe('sk_live_abc');
    expect((raw!['apiKey'] as string).startsWith('k1.')).toBe(true);
    // in-memory value on the just-saved document is already back to plaintext
    expect(doc.get('apiKey')).toBe('sk_live_abc');
  });

  test('find()/findOne() decrypt hydrated documents via post(find)/post(findOne)', async () => {
    const knot = new Knot({ key: MK });
    const Model = buildModel({ knot });
    await Model.create({ organizationId: 'tenant-a', apiKey: 'sk_live_abc' });

    const found = await Model.findOne({ organizationId: 'tenant-a' });
    expect(found!.get('apiKey')).toBe('sk_live_abc');

    const many = await Model.find({ organizationId: 'tenant-a' });
    expect(many[0]!.get('apiKey')).toBe('sk_live_abc');
  });

  test('lean() results are decrypted via post(find) — known sharp edge otherwise', async () => {
    const knot = new Knot({ key: MK });
    const Model = buildModel({ knot });
    await Model.create({ organizationId: 'tenant-a', apiKey: 'sk_live_abc' });

    const leanOne = await Model.findOne({ organizationId: 'tenant-a' }).lean();
    expect(leanOne!['apiKey']).toBe('sk_live_abc');

    const leanMany = await Model.find({ organizationId: 'tenant-a' }).lean();
    expect(leanMany[0]!['apiKey']).toBe('sk_live_abc');
  });

  test('re-saving an untouched document does not re-encrypt (isModified guard)', async () => {
    const knot = new Knot({ key: MK });
    const Model = buildModel({ knot });
    await Model.create({ organizationId: 'tenant-a', apiKey: 'sk_live_abc', label: 'v1' });

    const before = await Model.collection.findOne({ organizationId: 'tenant-a' });
    const doc = await Model.findOne({ organizationId: 'tenant-a' });
    doc!.set('label', 'v2');
    await doc!.save();
    const after = await Model.collection.findOne({ organizationId: 'tenant-a' });

    expect(after!['apiKey']).toBe(before!['apiKey']);
    expect(after!['label']).toBe('v2');
  });

  test('decrypting a hydrated document does not mark it modified', async () => {
    const knot = new Knot({ key: MK });
    const Model = buildModel({ knot });
    await Model.create({ organizationId: 'tenant-a', apiKey: 'sk_live_abc' });

    const doc = await Model.findOne({ organizationId: 'tenant-a' });
    expect(doc!.isModified('apiKey')).toBe(false);
  });
});

describe('mongoose adapter: update operations that bypass document middleware', () => {
  test('findOneAndUpdate encrypts on write and decrypts the returned doc', async () => {
    const knot = new Knot({ key: MK });
    const Model = buildModel({ knot });
    await Model.create({ organizationId: 'tenant-a', apiKey: 'old-key' });

    const updated = await Model.findOneAndUpdate(
      { organizationId: 'tenant-a' },
      { $set: { apiKey: 'new-key' } },
      { returnDocument: 'after' }
    );
    expect(updated!.get('apiKey')).toBe('new-key');

    const raw = await Model.collection.findOne({ organizationId: 'tenant-a' });
    expect((raw!['apiKey'] as string).startsWith('k1.')).toBe(true);
    expect(await knot.decrypt('tenant-a', raw!['apiKey'] as string)).toBe('new-key');
  });

  test('updateOne encrypts $set fields at rest', async () => {
    const knot = new Knot({ key: MK });
    const Model = buildModel({ knot });
    await Model.create({ organizationId: 'tenant-a', apiKey: 'old-key' });

    await Model.updateOne({ organizationId: 'tenant-a' }, { $set: { apiKey: 'rotated' } });

    const raw = await Model.collection.findOne({ organizationId: 'tenant-a' });
    expect((raw!['apiKey'] as string).startsWith('k1.')).toBe(true);
    expect(await knot.decrypt('tenant-a', raw!['apiKey'] as string)).toBe('rotated');
  });

  test('updateMany encrypts top-level (non-$set) fields too', async () => {
    const knot = new Knot({ key: MK });
    const Model = buildModel({ knot });
    await Model.create({ organizationId: 'tenant-a', apiKey: 'k1' });
    await Model.create({ organizationId: 'tenant-a', apiKey: 'k2' });

    await Model.updateMany({ organizationId: 'tenant-a' }, { apiKey: 'shared-rotated' });

    const rows = await Model.collection.find({ organizationId: 'tenant-a' }).toArray();
    for (const row of rows) {
      expect((row['apiKey'] as string).startsWith('k1.')).toBe(true);
      expect(await knot.decrypt('tenant-a', row['apiKey'] as string)).toBe('shared-rotated');
    }
  });

  test('replaceOne encrypts the replacement document', async () => {
    const knot = new Knot({ key: MK });
    const Model = buildModel({ knot });
    await Model.create({ organizationId: 'tenant-a', apiKey: 'old-key' });

    await Model.replaceOne(
      { organizationId: 'tenant-a' },
      { organizationId: 'tenant-a', apiKey: 'replaced-key' }
    );

    const raw = await Model.collection.findOne({ organizationId: 'tenant-a' });
    expect(await knot.decrypt('tenant-a', raw!['apiKey'] as string)).toBe('replaced-key');
  });

  test('query without a resolvable tenant id throws', async () => {
    const knot = new Knot({ key: MK });
    const Model = buildModel({ knot });
    await Model.create({ organizationId: 'tenant-a', apiKey: 'old-key' });

    await expect(Model.updateOne({ label: 'unrelated' }, { $set: { apiKey: 'x' } })).rejects.toThrow(
      /cannot resolve tenant id/
    );
  });

  test('insertMany does NOT run save middleware — documented sharp edge', async () => {
    const knot = new Knot({ key: MK });
    const Model = buildModel({ knot });

    await Model.insertMany([{ organizationId: 'tenant-a', apiKey: 'plaintext-slipped-through' }]);
    const raw = await Model.collection.findOne({ organizationId: 'tenant-a' });
    expect(raw!['apiKey']).toBe('plaintext-slipped-through');
  });
});

describe('mongoose adapter: tenant id resolution — field vs explicit context', () => {
  test('doc.$locals.knotTenantId overrides the configured tenantIdColumn on save', async () => {
    const knot = new Knot({ key: MK });
    const Model = buildModel({ knot });

    const doc = new Model({ apiKey: 'ctx-secret' });
    doc.$locals['knotTenantId'] = 'ctx-tenant';
    await doc.save();

    const raw = await Model.collection.findOne({ _id: doc._id });
    expect(await knot.decrypt('ctx-tenant', raw!['apiKey'] as string)).toBe('ctx-secret');
  });

  test('.setOptions({ knotTenantId }) overrides tenant resolution for updateOne', async () => {
    const knot = new Knot({ key: MK });
    const Model = buildModel({ knot });
    const doc = new Model({ apiKey: 'initial' });
    doc.$locals['knotTenantId'] = 'ctx-tenant';
    await doc.save();

    await Model.updateOne({ _id: doc._id }, { $set: { apiKey: 'rotated-by-context' } }).setOptions({
      knotTenantId: 'ctx-tenant',
    });

    const raw = await Model.collection.findOne({ _id: doc._id });
    expect(await knot.decrypt('ctx-tenant', raw!['apiKey'] as string)).toBe('rotated-by-context');
  });

  test('save() without a resolvable tenant id throws', async () => {
    const knot = new Knot({ key: MK });
    const Model = buildModel({ knot });
    const doc = new Model({ apiKey: 'no-tenant' });
    await expect(doc.save()).rejects.toThrow(/missing tenant id/);
  });
});

describe('mongoose adapter: fail-closed semantics', () => {
  test('reading a plaintext field throws StrictModeViolationError by default', async () => {
    const knot = new Knot({ key: MK });
    const Model = buildModel({ knot });
    await Model.collection.insertOne({ organizationId: 'tenant-a', apiKey: 'raw-plaintext' });

    await expect(Model.findOne({ organizationId: 'tenant-a' })).rejects.toThrow(StrictModeViolationError);
  });

  test('allowPlaintextReads: true passes plaintext through unchanged', async () => {
    const knot = new Knot({ key: MK });
    const Model = buildModel({ knot, allowPlaintextReads: true });
    await Model.collection.insertOne({ organizationId: 'tenant-a', apiKey: 'legacy-plaintext' });

    const found = await Model.findOne({ organizationId: 'tenant-a' });
    expect(found!.get('apiKey')).toBe('legacy-plaintext');
  });

  test('tampered ciphertext throws on read', async () => {
    const knot = new Knot({ key: MK });
    const Model = buildModel({ knot });
    const doc = await Model.create({ organizationId: 'tenant-a', apiKey: 'secret' });
    const raw = await Model.collection.findOne({ _id: doc._id });
    const tampered = (raw!['apiKey'] as string).slice(0, -4) + 'xxxx';
    await Model.collection.updateOne({ _id: doc._id }, { $set: { apiKey: tampered } });

    await expect(Model.findOne({ _id: doc._id })).rejects.toThrow();
  });

  test('ciphertext encrypted for a different tenant fails to decrypt', async () => {
    const knot = new Knot({ key: MK });
    const Model = buildModel({ knot });
    const sealedForA = await knot.encrypt('tenant-a', 'secret');
    await Model.collection.insertOne({ organizationId: 'tenant-b', apiKey: sealedForA });

    await expect(Model.findOne({ organizationId: 'tenant-b' })).rejects.toThrow();
  });

  test('aadFor binds ciphertext to field — cross-field swap fails', async () => {
    const knot = new Knot({ key: MK });
    const Model = buildModel({
      knot,
      fields: ['apiKey', 'label'],
      aadFor: (f) => f,
    });
    const doc = await Model.create({ organizationId: 'tenant-a', apiKey: 'secret-key', label: 'secret-label' });
    const raw = await Model.collection.findOne({ _id: doc._id });

    await Model.collection.updateOne(
      { _id: doc._id },
      { $set: { apiKey: raw!['label'], label: raw!['apiKey'] } }
    );

    await expect(Model.findOne({ _id: doc._id })).rejects.toThrow();
  });
});

describe('mongoose adapter: blind index', () => {
  function buildIndexedModel(knot: Knot) {
    return buildModel({
      knot,
      blindIndex: {
        key: 'blind-index-test-key-32-bytes!!!',
        fields: { apiKey: 'apiKeyIndex' },
      },
    });
  }

  test('save() populates the sibling blind-index field', async () => {
    const knot = new Knot({ key: MK });
    const Model = buildIndexedModel(knot);
    const doc = await Model.create({ organizationId: 'tenant-a', apiKey: 'sk_live_findme' });

    const raw = await Model.collection.findOne({ _id: doc._id });
    expect(typeof raw!['apiKeyIndex']).toBe('string');
    expect((raw!['apiKeyIndex'] as string).length).toBeGreaterThan(0);
  });

  test('schema.query.whereKnotIndex + statics.computeKnotIndex find the doc', async () => {
    const knot = new Knot({ key: MK });
    const Model = buildIndexedModel(knot);
    await Model.create({ organizationId: 'tenant-a', apiKey: 'sk_live_findme' });
    await Model.create({ organizationId: 'tenant-a', apiKey: 'sk_live_someone_else' });

    const computed = await (Model as unknown as { computeKnotIndex(f: string, t: string, v: string): Promise<string> })
      .computeKnotIndex('apiKey', 'tenant-a', 'sk_live_findme');

    const found = await (Model.find() as unknown as { whereKnotIndex(f: string, v: string): mongoose.Query<unknown, unknown> })
      .whereKnotIndex('apiKey', computed);
    const results = (await found) as unknown as Array<{ get(p: string): unknown }>;

    expect(results).toHaveLength(1);
    expect(results[0]!.get('apiKey')).toBe('sk_live_findme');
  });

  test('statics.findOneByKnotIndex resolves the plaintext lookup end-to-end', async () => {
    const knot = new Knot({ key: MK });
    const Model = buildIndexedModel(knot);
    await Model.create({ organizationId: 'tenant-a', apiKey: 'sk_live_findme' });

    const found = await (
      Model as unknown as {
        findOneByKnotIndex(f: string, t: string, v: string): Promise<{ get(p: string): unknown } | null>;
      }
    ).findOneByKnotIndex('apiKey', 'tenant-a', 'sk_live_findme');

    expect(found).not.toBeNull();
    expect(found!.get('apiKey')).toBe('sk_live_findme');
  });

  test('blind index is recomputed on updateOne so lookups stay in sync', async () => {
    const knot = new Knot({ key: MK });
    const Model = buildIndexedModel(knot);
    const doc = await Model.create({ organizationId: 'tenant-a', apiKey: 'old-value' });

    await Model.updateOne({ _id: doc._id, organizationId: 'tenant-a' }, { $set: { apiKey: 'new-value' } });

    const found = await (
      Model as unknown as {
        findOneByKnotIndex(f: string, t: string, v: string): Promise<{ get(p: string): unknown } | null>;
      }
    ).findOneByKnotIndex('apiKey', 'tenant-a', 'new-value');
    expect(found).not.toBeNull();
    expect(found!.get('apiKey')).toBe('new-value');
  });
});

describe('mongoose adapter: plugin configuration guards', () => {
  test('throws when tenantIdColumn is also listed in fields', () => {
    const knot = new Knot({ key: MK });
    const schema = new Schema({ organizationId: String });
    expect(() =>
      schema.plugin(knotMongoose, {
        knot,
        tenantIdColumn: 'organizationId',
        fields: ['organizationId'],
      })
    ).toThrow();
  });

  test('throws when blindIndex references a field not in fields', () => {
    const knot = new Knot({ key: MK });
    const schema = new Schema({ organizationId: String, apiKey: String, other: String });
    expect(() =>
      schema.plugin(knotMongoose, {
        knot,
        tenantIdColumn: 'organizationId',
        fields: ['apiKey'],
        blindIndex: { key: MK, fields: { other: 'otherIndex' } },
      })
    ).toThrow();
  });

  test('throws when fields is empty', () => {
    const knot = new Knot({ key: MK });
    const schema = new Schema({ organizationId: String });
    expect(() =>
      schema.plugin(knotMongoose, { knot, tenantIdColumn: 'organizationId', fields: [] })
    ).toThrow();
  });
});
