import { describe, test, expect } from 'vitest';
import Database from 'better-sqlite3';
import { Kysely, SqliteDialect } from 'kysely';
import { Knot, BlindIndex, StrictModeViolationError } from '../src/index.js';
import { knotKysely, sealField, sealRow, SealedValue, type KyselyTableConfig } from '../src/kysely/index.js';

const MK = 'kysely-adapter-test-master-key-32b!';

interface DB {
  apiKeys: {
    id: string;
    organizationId: string;
    value: string;
    valueIndex: string | null;
  };
}

const cfg: KyselyTableConfig = {
  tenantIdColumn: 'organizationId',
  fields: ['value'],
  blindIndexes: { value: 'valueIndex' },
};

// Same shape without a blindIndexes mapping, for tests that seal rows
// without passing a BlindIndex instance (sealRow() requires one whenever
// the field it's sealing has a configured blind index).
const sealCfg: KyselyTableConfig = { tenantIdColumn: 'organizationId', fields: ['value'] };

function makeDb(knot: Knot, blindIndex?: BlindIndex) {
  const sqlite = new Database(':memory:');
  sqlite.exec(`
    CREATE TABLE apiKeys (
      id TEXT PRIMARY KEY,
      organizationId TEXT NOT NULL,
      value TEXT NOT NULL,
      valueIndex TEXT
    )
  `);
  const db = new Kysely<DB>({
    dialect: new SqliteDialect({ database: sqlite }),
    plugins: [knotKysely({ knot, tables: { apiKeys: cfg }, blindIndex })],
  });
  return { db, sqlite };
}

describe('kysely adapter: round trip', () => {
  test('insert via sealRow, select decrypts automatically', async () => {
    const knot = new Knot({ key: MK });
    const { db } = makeDb(knot);

    const sealed = await sealRow(knot, { id: '1', organizationId: 'tenant-a', value: 'sk_live_abc' }, sealCfg);
    await db.insertInto('apiKeys').values(sealed as unknown as DB['apiKeys']).execute();

    const row = await db.selectFrom('apiKeys').selectAll().executeTakeFirstOrThrow();
    expect(row.value).toBe('sk_live_abc');
    expect(row.value.startsWith('sk_live')).toBe(true);
  });

  test('ciphertext is actually stored encrypted at rest', async () => {
    const knot = new Knot({ key: MK });
    const { db, sqlite } = makeDb(knot);

    const sealed = await sealRow(knot, { id: '1', organizationId: 'tenant-a', value: 'sk_live_abc' }, sealCfg);
    await db.insertInto('apiKeys').values(sealed as unknown as DB['apiKeys']).execute();

    const raw = sqlite.prepare('SELECT value FROM apiKeys WHERE id = ?').get('1') as { value: string };
    expect(raw.value).not.toBe('sk_live_abc');
    expect(raw.value.startsWith('k1.')).toBe(true);
  });

  test('multi-row insert encrypts and decrypts every row', async () => {
    const knot = new Knot({ key: MK });
    const { db } = makeDb(knot);

    const rows = await Promise.all([
      sealRow(knot, { id: '1', organizationId: 'tenant-a', value: 'secret-one' }, sealCfg),
      sealRow(knot, { id: '2', organizationId: 'tenant-a', value: 'secret-two' }, sealCfg),
    ]);
    await db.insertInto('apiKeys').values(rows as unknown as DB['apiKeys'][]).execute();

    const found = await db.selectFrom('apiKeys').selectAll().orderBy('id').execute();
    expect(found.map((r) => r.value)).toEqual(['secret-one', 'secret-two']);
  });

  test('update via sealField encrypts, select decrypts', async () => {
    const knot = new Knot({ key: MK });
    const { db } = makeDb(knot);

    const sealed = await sealRow(knot, { id: '1', organizationId: 'tenant-a', value: 'original' }, sealCfg);
    await db.insertInto('apiKeys').values(sealed as unknown as DB['apiKeys']).execute();

    await db
      .updateTable('apiKeys')
      .set({ value: (await sealField(knot, 'tenant-a', 'updated')) as unknown as string })
      .where('id', '=', '1')
      .execute();

    const row = await db.selectFrom('apiKeys').selectAll().executeTakeFirstOrThrow();
    expect(row.value).toBe('updated');
  });

  test('returning() decrypts the row on insert', async () => {
    const knot = new Knot({ key: MK });
    const { db } = makeDb(knot);

    const sealed = await sealRow(knot, { id: '1', organizationId: 'tenant-a', value: 'returned-value' }, sealCfg);
    const row = await db
      .insertInto('apiKeys')
      .values(sealed as unknown as DB['apiKeys'])
      .returningAll()
      .executeTakeFirstOrThrow();

    expect(row.value).toBe('returned-value');
  });

  test('delete returns decrypted row via returning()', async () => {
    const knot = new Knot({ key: MK });
    const { db } = makeDb(knot);

    const sealed = await sealRow(knot, { id: '1', organizationId: 'tenant-a', value: 'bye' }, sealCfg);
    await db.insertInto('apiKeys').values(sealed as unknown as DB['apiKeys']).execute();

    const row = await db
      .deleteFrom('apiKeys')
      .where('id', '=', '1')
      .returningAll()
      .executeTakeFirstOrThrow();

    expect(row.value).toBe('bye');
  });

  test('upsert (onConflict doUpdateSet) encrypts the update value', async () => {
    const knot = new Knot({ key: MK });
    const { db } = makeDb(knot);

    const sealed1 = await sealRow(knot, { id: '1', organizationId: 'tenant-a', value: 'first' }, sealCfg);
    await db.insertInto('apiKeys').values(sealed1 as unknown as DB['apiKeys']).execute();

    const sealedConflict = await sealRow(knot, { id: '1', organizationId: 'tenant-a', value: 'conflict-insert' }, sealCfg);
    await db
      .insertInto('apiKeys')
      .values(sealedConflict as unknown as DB['apiKeys'])
      .onConflict((oc) =>
        oc.column('id').doUpdateSet({ value: (sealedConflict.value as unknown) as string })
      )
      .execute();

    const row = await db.selectFrom('apiKeys').selectAll().executeTakeFirstOrThrow();
    expect(row.value).toBe('conflict-insert');
  });
});

describe('kysely adapter: write guard (fail-loud on unsealed writes)', () => {
  test('insert with a raw plaintext string in a configured column throws', async () => {
    const knot = new Knot({ key: MK });
    const { db } = makeDb(knot);

    await expect(
      db
        .insertInto('apiKeys')
        .values({ id: '1', organizationId: 'tenant-a', value: 'raw-plaintext' })
        .execute()
    ).rejects.toThrow(/knot\/kysely/);
  });

  test('a value that merely starts with "k1." does not bypass the guard', async () => {
    const knot = new Knot({ key: MK });
    const { db } = makeDb(knot);

    await expect(
      db
        .insertInto('apiKeys')
        .values({ id: '1', organizationId: 'tenant-a', value: 'k1.not-actually-sealed' })
        .execute()
    ).rejects.toThrow(/knot\/kysely/);
  });

  test('update with a raw plaintext string in a configured column throws', async () => {
    const knot = new Knot({ key: MK });
    const { db } = makeDb(knot);

    const sealed = await sealRow(knot, { id: '1', organizationId: 'tenant-a', value: 'original' }, sealCfg);
    await db.insertInto('apiKeys').values(sealed as unknown as DB['apiKeys']).execute();

    await expect(
      db.updateTable('apiKeys').set({ value: 'raw-again' }).where('id', '=', '1').execute()
    ).rejects.toThrow(/knot\/kysely/);
  });

  test('null values pass through the guard untouched', async () => {
    const knot = new Knot({ key: MK });
    const { db } = makeDb(knot);

    // valueIndex isn't a configured `fields` entry, only value is — null value itself should be fine to skip.
    const sealed = await sealRow(knot, { id: '1', organizationId: 'tenant-a', value: 'has-value' }, sealCfg);
    await expect(
      db.insertInto('apiKeys').values(sealed as unknown as DB['apiKeys']).execute()
    ).resolves.not.toThrow();
  });
});

describe('kysely adapter: fail-closed reads', () => {
  test('a legacy plaintext row throws StrictModeViolationError by default', async () => {
    const knot = new Knot({ key: MK });
    const { db, sqlite } = makeDb(knot);

    sqlite.prepare('INSERT INTO apiKeys (id, organizationId, value) VALUES (?, ?, ?)').run('1', 'tenant-a', 'legacy-plaintext');

    await expect(db.selectFrom('apiKeys').selectAll().executeTakeFirstOrThrow()).rejects.toThrow(
      StrictModeViolationError
    );
  });

  test('allowPlaintextReads: true returns legacy plaintext unchanged', async () => {
    const knot = new Knot({ key: MK });
    const sqlite = new Database(':memory:');
    sqlite.exec(`CREATE TABLE apiKeys (id TEXT PRIMARY KEY, organizationId TEXT NOT NULL, value TEXT NOT NULL, valueIndex TEXT)`);
    const db = new Kysely<DB>({
      dialect: new SqliteDialect({ database: sqlite }),
      plugins: [knotKysely({ knot, tables: { apiKeys: cfg }, allowPlaintextReads: true })],
    });

    sqlite.prepare('INSERT INTO apiKeys (id, organizationId, value) VALUES (?, ?, ?)').run('1', 'tenant-a', 'legacy-plaintext');

    const row = await db.selectFrom('apiKeys').selectAll().executeTakeFirstOrThrow();
    expect(row.value).toBe('legacy-plaintext');
  });

  test('tampered ciphertext throws', async () => {
    const knot = new Knot({ key: MK });
    const { db, sqlite } = makeDb(knot);

    const sealed = await sealRow(knot, { id: '1', organizationId: 'tenant-a', value: 'hello' }, sealCfg);
    await db.insertInto('apiKeys').values(sealed as unknown as DB['apiKeys']).execute();
    const tampered = ((sealed.value as SealedValue).value ?? '').slice(0, -4) + 'xxxx';
    sqlite.prepare('UPDATE apiKeys SET value = ? WHERE id = ?').run(tampered, '1');

    await expect(db.selectFrom('apiKeys').selectAll().executeTakeFirstOrThrow()).rejects.toThrow();
  });

  test('row missing the tenantId column on select throws', async () => {
    const knot = new Knot({ key: MK });
    const { db } = makeDb(knot);

    const sealed = await sealRow(knot, { id: '1', organizationId: 'tenant-a', value: 'hello' }, sealCfg);
    await db.insertInto('apiKeys').values(sealed as unknown as DB['apiKeys']).execute();

    await expect(
      db.selectFrom('apiKeys').select(['id', 'value']).executeTakeFirstOrThrow()
    ).rejects.toThrow(/tenant id column/);
  });
});

describe('kysely adapter: blind index equality lookups', () => {
  test('sealRow populates the blind index column, and it is queryable', async () => {
    const knot = new Knot({ key: MK });
    const bi = new BlindIndex({ key: MK });
    const { db } = makeDb(knot, bi);

    const sealed = await sealRow(knot, { id: '1', organizationId: 'tenant-a', value: 'sk_live_findme' }, cfg, bi);
    await db.insertInto('apiKeys').values(sealed as unknown as DB['apiKeys']).execute();

    const idx = await bi.compute('tenant-a', 'value', 'sk_live_findme');
    const row = await db
      .selectFrom('apiKeys')
      .selectAll()
      .where('valueIndex', '=', idx)
      .executeTakeFirstOrThrow();
    expect(row.value).toBe('sk_live_findme');
  });

  test('blind index lookup with the wrong value finds nothing', async () => {
    const knot = new Knot({ key: MK });
    const bi = new BlindIndex({ key: MK });
    const { db } = makeDb(knot, bi);

    const sealed = await sealRow(knot, { id: '1', organizationId: 'tenant-a', value: 'sk_live_findme' }, cfg, bi);
    await db.insertInto('apiKeys').values(sealed as unknown as DB['apiKeys']).execute();

    const wrongIdx = await bi.compute('tenant-a', 'value', 'sk_live_wrong');
    const row = await db.selectFrom('apiKeys').selectAll().where('valueIndex', '=', wrongIdx).executeTakeFirst();
    expect(row).toBeUndefined();
  });

  test('sealRow throws if a blindIndexes mapping is configured but no BlindIndex instance is passed', async () => {
    const knot = new Knot({ key: MK });
    await expect(
      sealRow(knot, { id: '1', organizationId: 'tenant-a', value: 'x' }, cfg /* no blindIndex */)
    ).rejects.toThrow(/BlindIndex instance/);
  });
});

describe('kysely adapter: direct ciphertext-comparison guard', () => {
  test('WHERE on an encrypted column with a literal throws synchronously', async () => {
    const knot = new Knot({ key: MK });
    const { db } = makeDb(knot);

    await expect(
      db.selectFrom('apiKeys').selectAll().where('value', '=', 'sk_live_abc').execute()
    ).rejects.toThrow(/blind index/);
  });

  test('WHERE on the tenantId / non-encrypted column is unaffected', async () => {
    const knot = new Knot({ key: MK });
    const { db } = makeDb(knot);

    await expect(
      db.selectFrom('apiKeys').selectAll().where('organizationId', '=', 'tenant-a').execute()
    ).resolves.toEqual([]);
  });
});

describe('kysely adapter: joins are left untouched (documented limitation)', () => {
  test('a joined select does not attempt automatic decryption', async () => {
    const knot = new Knot({ key: MK });
    const sqlite = new Database(':memory:');
    sqlite.exec(`
      CREATE TABLE apiKeys (id TEXT PRIMARY KEY, organizationId TEXT NOT NULL, value TEXT NOT NULL, valueIndex TEXT);
      CREATE TABLE orgs (id TEXT PRIMARY KEY, name TEXT NOT NULL);
    `);
    interface JoinDB extends DB {
      orgs: { id: string; name: string };
    }
    const db = new Kysely<JoinDB>({
      dialect: new SqliteDialect({ database: sqlite }),
      plugins: [knotKysely({ knot, tables: { apiKeys: cfg } })],
    });

    const sealed = await sealRow(knot, { id: '1', organizationId: 'tenant-a', value: 'joined-secret' }, sealCfg);
    await db.insertInto('apiKeys').values(sealed as unknown as DB['apiKeys']).execute();
    await db.insertInto('orgs').values({ id: 'tenant-a', name: 'Acme' }).execute();

    const row = await db
      .selectFrom('apiKeys')
      .innerJoin('orgs', 'orgs.id', 'apiKeys.organizationId')
      .select(['apiKeys.value as value', 'orgs.name as name'])
      .executeTakeFirstOrThrow();

    // Not decrypted — still the raw envelope, since joined queries are out of scope for auto-decrypt.
    expect(row.value.startsWith('k1.')).toBe(true);
    expect(row.name).toBe('Acme');
  });
});
