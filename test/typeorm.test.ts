import { describe, test, expect } from 'vitest';
import { Knot, BlindIndex, StrictModeViolationError } from '../src/index.js';
import {
  encryptedColumn,
  createKnotSubscriber,
  TenantContextMismatchError,
  runWithTenant,
  getTenantId,
  tryGetTenantId,
  MissingTenantContextError,
  encryptPartial,
  decryptRows,
} from '../src/typeorm/index.js';
import type { InsertEvent, UpdateEvent, LoadEvent } from '../src/typeorm/index.js';

const MK = 'typeorm-adapter-test-master-32b!';

const CFG = { tenantIdColumn: 'organizationId', fields: ['value'] };

describe('encryptedColumn transformer', () => {
  test('to() passes through null/undefined', () => {
    const t = encryptedColumn();
    expect(t.to(null)).toBeNull();
    expect(t.to(undefined)).toBeUndefined();
  });

  test('to() passes through an already-encrypted envelope unchanged', async () => {
    const knot = new Knot({ key: MK });
    const sealed = await knot.encrypt('t', 'secret');
    const t = encryptedColumn();
    expect(t.to(sealed)).toBe(sealed);
  });

  test('to() throws on a raw plaintext string — the subscriber never ran', () => {
    const t = encryptedColumn({ label: 'ApiKey.value' });
    expect(() => t.to('plaintext')).toThrow(StrictModeViolationError);
  });

  test('to() throws TypeError on non-string, non-nullish input', () => {
    const t = encryptedColumn();
    expect(() => t.to(42)).toThrow(TypeError);
  });

  test('from() passes ciphertext through unchanged (decryption happens in afterLoad)', () => {
    const t = encryptedColumn();
    expect(t.from('k1.whatever')).toBe('k1.whatever');
    expect(t.from(null)).toBeNull();
  });
});

describe('tenant context (AsyncLocalStorage)', () => {
  test('getTenantId throws outside of runWithTenant', () => {
    expect(() => getTenantId()).toThrow(MissingTenantContextError);
  });

  test('tryGetTenantId returns undefined outside of runWithTenant', () => {
    expect(tryGetTenantId()).toBeUndefined();
  });

  test('runWithTenant binds the tenant id for the duration of the call', () => {
    const result = runWithTenant('tenant-a', () => getTenantId());
    expect(result).toBe('tenant-a');
  });

  test('runWithTenant context survives across awaits inside the callback', async () => {
    const result = await runWithTenant('tenant-b', async () => {
      await new Promise((r) => setTimeout(r, 1));
      return getTenantId();
    });
    expect(result).toBe('tenant-b');
  });

  test('nested runWithTenant calls do not leak into each other after returning', async () => {
    await runWithTenant('outer', async () => {
      await runWithTenant('inner', async () => {
        expect(getTenantId()).toBe('inner');
      });
      expect(getTenantId()).toBe('outer');
    });
  });

  test('concurrent runWithTenant calls stay isolated', async () => {
    const results = await Promise.all([
      runWithTenant('tenant-1', async () => {
        await new Promise((r) => setTimeout(r, Math.random() * 5));
        return getTenantId();
      }),
      runWithTenant('tenant-2', async () => {
        await new Promise((r) => setTimeout(r, Math.random() * 5));
        return getTenantId();
      }),
    ]);
    expect(results).toEqual(['tenant-1', 'tenant-2']);
  });

  test('runWithTenant rejects an empty tenant id', () => {
    expect(() => runWithTenant('', () => 'x')).toThrow(TypeError);
  });
});

describe('createKnotSubscriber: beforeInsert', () => {
  test('encrypts configured fields on the entity in place', async () => {
    const knot = new Knot({ key: MK });
    const sub = createKnotSubscriber({ knot, entities: { ApiKey: CFG } });
    const entity: Record<string, unknown> = { organizationId: 'tenant-a', value: 'sk_live_abc' };
    const event: InsertEvent = { entity, metadata: { name: 'ApiKey' } };

    await sub.beforeInsert!(event);

    expect(entity.value).not.toBe('sk_live_abc');
    expect((entity.value as string).startsWith('k1.')).toBe(true);
    expect(await knot.decrypt('tenant-a', entity.value as string)).toBe('sk_live_abc');
  });

  test('skips entities not present in the config', async () => {
    const knot = new Knot({ key: MK });
    const sub = createKnotSubscriber({ knot, entities: { ApiKey: CFG } });
    const entity: Record<string, unknown> = { organizationId: 'tenant-a', value: 'plaintext' };
    const event: InsertEvent = { entity, metadata: { name: 'SomeOtherEntity' } };

    await sub.beforeInsert!(event);
    expect(entity.value).toBe('plaintext');
  });

  test('always encrypts — a value that already looks like an envelope is not treated as pre-encrypted', async () => {
    const knot = new Knot({ key: MK });
    const sub = createKnotSubscriber({ knot, entities: { ApiKey: CFG } });
    const attacker = 'k1.not-actually-encrypted';
    const entity: Record<string, unknown> = { organizationId: 'tenant-a', value: attacker };
    const event: InsertEvent = { entity, metadata: { name: 'ApiKey' } };

    await sub.beforeInsert!(event);
    expect(entity.value).not.toBe(attacker);
    expect(await knot.decrypt('tenant-a', entity.value as string)).toBe(attacker);
  });

  test('throws when the entity is missing its tenantId column', async () => {
    const knot = new Knot({ key: MK });
    const sub = createKnotSubscriber({ knot, entities: { ApiKey: CFG } });
    const entity: Record<string, unknown> = { value: 'x' };
    const event: InsertEvent = { entity, metadata: { name: 'ApiKey' } };

    await expect(sub.beforeInsert!(event)).rejects.toThrow(TypeError);
  });

  test('throws TenantContextMismatchError when the ambient tenant differs from the row', async () => {
    const knot = new Knot({ key: MK });
    const sub = createKnotSubscriber({ knot, entities: { ApiKey: CFG } });
    const entity: Record<string, unknown> = { organizationId: 'tenant-b', value: 'x' };
    const event: InsertEvent = { entity, metadata: { name: 'ApiKey' } };

    await expect(
      runWithTenant('tenant-a', () => sub.beforeInsert!(event))
    ).rejects.toThrow(TenantContextMismatchError);
  });

  test('succeeds when the ambient tenant matches the row', async () => {
    const knot = new Knot({ key: MK });
    const sub = createKnotSubscriber({ knot, entities: { ApiKey: CFG } });
    const entity: Record<string, unknown> = { organizationId: 'tenant-a', value: 'x' };
    const event: InsertEvent = { entity, metadata: { name: 'ApiKey' } };

    await runWithTenant('tenant-a', () => sub.beforeInsert!(event));
    expect(await knot.decrypt('tenant-a', entity.value as string)).toBe('x');
  });

  test('auto-populates a configured blind-index column from the plaintext', async () => {
    const knot = new Knot({ key: MK });
    const bi = new BlindIndex({ key: MK });
    const cfg = {
      tenantIdColumn: 'organizationId',
      fields: ['email'],
      blindIndex: [{ sourceField: 'email', column: 'emailBlindIndex', index: bi }],
    };
    const sub = createKnotSubscriber({ knot, entities: { User: cfg } });
    const entity: Record<string, unknown> = { organizationId: 'tenant-a', email: 'user@example.com' };
    const event: InsertEvent = { entity, metadata: { name: 'User' } };

    await sub.beforeInsert!(event);

    const expected = await bi.compute('tenant-a', 'email', 'user@example.com');
    expect(entity.emailBlindIndex).toBe(expected);
    expect(entity.email).not.toBe('user@example.com');
  });
});

describe('createKnotSubscriber: beforeUpdate', () => {
  test('encrypts only the changed configured fields', async () => {
    const knot = new Knot({ key: MK });
    const cfg = { tenantIdColumn: 'organizationId', fields: ['value', 'other'] };
    const sub = createKnotSubscriber({ knot, entities: { ApiKey: cfg } });
    const entity: Record<string, unknown> = {
      organizationId: 'tenant-a',
      value: 'new-secret',
      other: 'untouched-plaintext-envelope-guard-bypass', // not in updatedColumns, must be left alone
    };
    const event: UpdateEvent = {
      entity,
      databaseEntity: {},
      metadata: { name: 'ApiKey' },
      updatedColumns: [{ propertyName: 'value' }],
    };

    await sub.beforeUpdate!(event);

    expect((entity.value as string).startsWith('k1.')).toBe(true);
    expect(entity.other).toBe('untouched-plaintext-envelope-guard-bypass');
  });

  test('no-ops when entity is absent (partial update outside the entity lifecycle)', async () => {
    const knot = new Knot({ key: MK });
    const sub = createKnotSubscriber({ knot, entities: { ApiKey: CFG } });
    const event: UpdateEvent = {
      databaseEntity: {},
      metadata: { name: 'ApiKey' },
      updatedColumns: [{ propertyName: 'value' }],
    };
    await expect(sub.beforeUpdate!(event)).resolves.toBeUndefined();
  });

  test('no-ops when no configured field changed', async () => {
    const knot = new Knot({ key: MK });
    const sub = createKnotSubscriber({ knot, entities: { ApiKey: CFG } });
    const entity: Record<string, unknown> = { organizationId: 'tenant-a', value: 'plaintext', unrelated: 1 };
    const event: UpdateEvent = {
      entity,
      databaseEntity: {},
      metadata: { name: 'ApiKey' },
      updatedColumns: [{ propertyName: 'unrelated' }],
    };
    await sub.beforeUpdate!(event);
    expect(entity.value).toBe('plaintext'); // untouched: 'value' wasn't in updatedColumns
  });
});

describe('createKnotSubscriber: afterLoad', () => {
  test('decrypts configured fields using event.metadata.name', async () => {
    const knot = new Knot({ key: MK });
    const sub = createKnotSubscriber({ knot, entities: { ApiKey: CFG } });
    const sealed = await knot.encrypt('tenant-a', 'hello');
    const entity: Record<string, unknown> = { organizationId: 'tenant-a', value: sealed };
    const event: LoadEvent = { metadata: { name: 'ApiKey' } };

    await sub.afterLoad!(entity, event);
    expect(entity.value).toBe('hello');
  });

  test('falls back to entity.constructor.name when no event is supplied', async () => {
    const knot = new Knot({ key: MK });
    const sub = createKnotSubscriber({ knot, entities: { ApiKey: CFG } });
    const sealed = await knot.encrypt('tenant-a', 'hello');

    class ApiKey {
      organizationId = 'tenant-a';
      value = sealed;
    }
    const entity = new ApiKey();

    await sub.afterLoad!(entity as unknown as Record<string, unknown>);
    expect(entity.value).toBe('hello');
  });

  test('fails closed on a plaintext field', async () => {
    const knot = new Knot({ key: MK });
    const sub = createKnotSubscriber({ knot, entities: { ApiKey: CFG } });
    const entity: Record<string, unknown> = { organizationId: 'tenant-a', value: 'leaked-plaintext' };
    const event: LoadEvent = { metadata: { name: 'ApiKey' } };

    await expect(sub.afterLoad!(entity, event)).rejects.toThrow(StrictModeViolationError);
  });

  test('fails closed on tampered ciphertext', async () => {
    const knot = new Knot({ key: MK });
    const sub = createKnotSubscriber({ knot, entities: { ApiKey: CFG } });
    const sealed = await knot.encrypt('tenant-a', 'hello');
    const tampered = sealed.slice(0, -4) + 'xxxx';
    const entity: Record<string, unknown> = { organizationId: 'tenant-a', value: tampered };
    const event: LoadEvent = { metadata: { name: 'ApiKey' } };

    await expect(sub.afterLoad!(entity, event)).rejects.toThrow();
  });

  test('throws TenantContextMismatchError if the loaded row belongs to a different tenant than the ambient request', async () => {
    // This is the scenario the ambient tenant context exists to catch: a
    // query missing a tenant-scoping WHERE clause returns another
    // tenant's (validly-encrypted) row.
    const knot = new Knot({ key: MK });
    const sub = createKnotSubscriber({ knot, entities: { ApiKey: CFG } });
    const sealed = await knot.encrypt('tenant-b', 'someone elses secret');
    const entity: Record<string, unknown> = { organizationId: 'tenant-b', value: sealed };
    const event: LoadEvent = { metadata: { name: 'ApiKey' } };

    await expect(
      runWithTenant('tenant-a', () => sub.afterLoad!(entity, event))
    ).rejects.toThrow(TenantContextMismatchError);
  });
});

describe('encryptPartial (repository.update()/QueryBuilder escape hatch)', () => {
  test('encrypts only the fields present in the partial payload', async () => {
    const knot = new Knot({ key: MK });
    const cfg = { tenantIdColumn: 'organizationId', fields: ['value', 'other'] };
    const out = await encryptPartial(knot, 'tenant-a', cfg, { value: 'new-secret' });

    expect((out.value as string).startsWith('k1.')).toBe(true);
    expect(out.other).toBeUndefined();
    expect(await knot.decrypt('tenant-a', out.value as string)).toBe('new-secret');
  });

  test('populates blind-index columns when the source field is present', async () => {
    const knot = new Knot({ key: MK });
    const bi = new BlindIndex({ key: MK });
    const cfg = {
      tenantIdColumn: 'organizationId',
      fields: ['email'],
      blindIndex: [{ sourceField: 'email', column: 'emailBlindIndex', index: bi }],
    };
    const out = await encryptPartial(knot, 'tenant-a', cfg, { email: 'new@example.com' });
    expect(out.emailBlindIndex).toBe(await bi.compute('tenant-a', 'email', 'new@example.com'));
  });

  test('rejects an empty tenant id', async () => {
    const knot = new Knot({ key: MK });
    await expect(encryptPartial(knot, '', CFG, { value: 'x' })).rejects.toThrow(TypeError);
  });
});

describe('decryptRows (raw QueryBuilder read escape hatch)', () => {
  test('decrypts configured fields on plain row objects', async () => {
    const knot = new Knot({ key: MK });
    const sealed = await knot.encrypt('tenant-a', 'hello');
    const rows = [{ organizationId: 'tenant-a', value: sealed }];

    const out = await decryptRows(knot, CFG, rows);
    expect(out[0]!.value).toBe('hello');
  });

  test('throws when a row is missing its tenant id column', async () => {
    const knot = new Knot({ key: MK });
    const rows = [{ value: 'k1.whatever' }];
    await expect(decryptRows(knot, CFG, rows)).rejects.toThrow(TypeError);
  });

  test('fails closed on tampered ciphertext', async () => {
    const knot = new Knot({ key: MK });
    const sealed = await knot.encrypt('tenant-a', 'hello');
    const tampered = sealed.slice(0, -4) + 'xxxx';
    const rows = [{ organizationId: 'tenant-a', value: tampered }];
    await expect(decryptRows(knot, CFG, rows)).rejects.toThrow();
  });
});

describe('end-to-end: subscriber insert → load round trip', () => {
  test('a value encrypted by beforeInsert is readable by afterLoad, and passes the transformer guard', async () => {
    const knot = new Knot({ key: MK });
    const sub = createKnotSubscriber({ knot, entities: { ApiKey: CFG } });
    const transformer = encryptedColumn({ label: 'ApiKey.value' });

    const entity: Record<string, unknown> = { organizationId: 'tenant-a', value: 'sk_live_roundtrip' };
    await sub.beforeInsert!({ entity, metadata: { name: 'ApiKey' } });

    // Simulate TypeORM's column transformer pipeline running on the way to SQL.
    const persisted = transformer.to(entity.value);
    expect(typeof persisted).toBe('string');

    // Simulate a fresh load: raw ciphertext comes back from the DB, from()
    // passes it through, then afterLoad decrypts the full entity.
    const loaded: Record<string, unknown> = { organizationId: 'tenant-a', value: transformer.from(persisted) };
    await sub.afterLoad!(loaded, { metadata: { name: 'ApiKey' } });

    expect(loaded.value).toBe('sk_live_roundtrip');
  });
});
