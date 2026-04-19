import { describe, test, expect } from 'vitest';
import { Knot, StrictModeViolationError } from '../src/index.js';
import { seal, sealRow, reveal, revealRows } from '../src/drizzle/index.js';
import { knotPrisma } from '../src/prisma/index.js';

const MK = 'adapter-test-master-key-32-bytes!';

describe('drizzle adapter: fail-closed semantics', () => {
  test('sealRow always encrypts — plaintext starting with "k1." must not bypass', async () => {
    const knot = new Knot({ key: MK });
    const attacker = 'k1.not-actually-encrypted';
    const row = { orgId: 'tenant-a', value: attacker };
    const sealed = await sealRow(knot, row, { tenantIdColumn: 'orgId', fields: ['value'] });
    expect(sealed.value).not.toBe(attacker);
    expect(typeof sealed.value).toBe('string');
    expect((sealed.value as string).startsWith('k1.')).toBe(true);
    // Round-trip to confirm the sealed value is the actual plaintext, encrypted
    const plain = await knot.decrypt('tenant-a', sealed.value as string);
    expect(plain).toBe(attacker);
  });

  test('seal always encrypts even if the input looks like an envelope', async () => {
    const knot = new Knot({ key: MK });
    const out = await seal(knot, 't', 'k1.fake');
    expect(out).not.toBe('k1.fake');
    expect(await knot.decrypt('t', out)).toBe('k1.fake');
  });

  test('reveal throws on non-envelope input by default', async () => {
    const knot = new Knot({ key: MK });
    await expect(reveal(knot, 't', 'plain text leaked in')).rejects.toThrow(
      StrictModeViolationError
    );
  });

  test('reveal returns null for null/undefined', async () => {
    const knot = new Knot({ key: MK });
    expect(await reveal(knot, 't', null)).toBeNull();
    expect(await reveal(knot, 't', undefined)).toBeNull();
  });

  test('reveal with allowPlaintext=true returns legacy plaintext unchanged', async () => {
    const knot = new Knot({ key: MK });
    const out = await reveal(knot, 't', 'legacy plaintext', { allowPlaintext: true });
    expect(out).toBe('legacy plaintext');
  });

  test('revealRows throws on tampered ciphertext (no silent fallback)', async () => {
    const knot = new Knot({ key: MK });
    const good = await seal(knot, 'tenant-a', 'hello');
    const tampered = good.slice(0, -4) + 'xxxx';
    const rows = [{ orgId: 'tenant-a', value: tampered }];
    await expect(
      revealRows(knot, rows, { tenantIdColumn: 'orgId', fields: ['value'] })
    ).rejects.toThrow();
  });

  test('revealRows throws on tenant-mismatched ciphertext', async () => {
    const knot = new Knot({ key: MK });
    const forA = await seal(knot, 'tenant-a', 'secret');
    const rows = [{ orgId: 'tenant-b', value: forA }];
    await expect(
      revealRows(knot, rows, { tenantIdColumn: 'orgId', fields: ['value'] })
    ).rejects.toThrow();
  });

  test('revealRows throws on plaintext field by default', async () => {
    const knot = new Knot({ key: MK });
    const rows = [{ orgId: 'tenant-a', value: 'legacy plaintext' }];
    await expect(
      revealRows(knot, rows, { tenantIdColumn: 'orgId', fields: ['value'] })
    ).rejects.toThrow(StrictModeViolationError);
  });

  test('revealRows with allowPlaintext=true skips plaintext rows', async () => {
    const knot = new Knot({ key: MK });
    const encrypted = await seal(knot, 'tenant-a', 'ciphered');
    const rows = [
      { orgId: 'tenant-a', value: 'legacy plain' },
      { orgId: 'tenant-a', value: encrypted },
    ];
    const out = await revealRows(
      knot,
      rows,
      { tenantIdColumn: 'orgId', fields: ['value'] },
      { allowPlaintext: true }
    );
    expect(out[0]!.value).toBe('legacy plain');
    expect(out[1]!.value).toBe('ciphered');
  });

  test('sealRow rejects rows missing tenantId', async () => {
    const knot = new Knot({ key: MK });
    await expect(
      sealRow(knot, { orgId: '', value: 'x' }, { tenantIdColumn: 'orgId', fields: ['value'] })
    ).rejects.toThrow();
  });

  test('sealRow encrypts empty strings (does not leave them plaintext)', async () => {
    const knot = new Knot({ key: MK });
    const row = { orgId: 'tenant-a', value: '' };
    const sealed = await sealRow(knot, row, { tenantIdColumn: 'orgId', fields: ['value'] });
    expect(typeof sealed.value).toBe('string');
    expect((sealed.value as string).startsWith('k1.')).toBe(true);
    expect(sealed.value).not.toBe('');
    const plain = await knot.decrypt('tenant-a', sealed.value as string);
    expect(plain).toBe('');
  });

  test('aadFor binds ciphertext to field — cross-field swap fails', async () => {
    const knot = new Knot({ key: MK });
    const cfg = {
      tenantIdColumn: 'orgId',
      fields: ['email', 'apiKey'],
      aadFor: (f: string) => f,
    };
    const sealed = await sealRow(knot, { orgId: 't', email: 'user@x.com', apiKey: 'sk_live_1' }, cfg);

    // Swap email ciphertext into apiKey position and try to reveal.
    const swapped = [{ orgId: 't', email: sealed.apiKey as string, apiKey: sealed.email as string }];
    await expect(revealRows(knot, swapped, cfg)).rejects.toThrow();
  });

  test('aadFor round-trips cleanly on matching config', async () => {
    const knot = new Knot({ key: MK });
    const cfg = {
      tenantIdColumn: 'orgId',
      fields: ['email'],
      aadFor: (f: string) => f,
    };
    const sealed = await sealRow(knot, { orgId: 't', email: 'user@x.com' }, cfg);
    const [out] = await revealRows(knot, [sealed], cfg);
    expect(out!.email).toBe('user@x.com');
  });
});

describe('prisma adapter: fail-closed semantics', () => {
  test('encrypt path always encrypts — plaintext looking like envelope does not bypass', async () => {
    const knot = new Knot({ key: MK });
    const attacker = 'k1.not-encrypted';

    // Simulate what the extension's encryptRow does via a direct call through query interception.
    const ext = knotPrisma({
      knot,
      models: { ApiKey: { tenantIdColumn: 'organizationId', fields: ['value'] } },
    });

    const create = (ext.query as Record<string, Record<string, unknown>>)['ApiKey']!['create'] as (arg: {
      args: { data: Record<string, unknown> };
      query: (a: unknown) => Promise<unknown>;
    }) => Promise<unknown>;

    let captured: Record<string, unknown> | null = null;
    await create({
      args: { data: { organizationId: 'tenant-a', value: attacker } },
      query: async (a) => {
        captured = (a as { data: Record<string, unknown> }).data;
        return captured;
      },
    });

    expect(captured).not.toBeNull();
    const storedValue = captured!['value'] as string;
    expect(storedValue).not.toBe(attacker);
    expect(storedValue.startsWith('k1.')).toBe(true);
    const plain = await knot.decrypt('tenant-a', storedValue);
    expect(plain).toBe(attacker);
  });

  test('decrypt path throws on plaintext field by default', async () => {
    const knot = new Knot({ key: MK });
    const ext = knotPrisma({
      knot,
      models: { ApiKey: { tenantIdColumn: 'organizationId', fields: ['value'] } },
    });

    const findFirst = (ext.query as Record<string, Record<string, unknown>>)['ApiKey']!['findFirst'] as (arg: {
      args: unknown;
      query: (a: unknown) => Promise<unknown>;
    }) => Promise<unknown>;

    await expect(
      findFirst({
        args: {},
        query: async () => ({ organizationId: 'tenant-a', value: 'plaintext-leaked' }),
      })
    ).rejects.toThrow(StrictModeViolationError);
  });

  test('decrypt path throws on tampered ciphertext', async () => {
    const knot = new Knot({ key: MK });
    const sealed = await knot.encrypt('tenant-a', 'hello');
    const tampered = sealed.slice(0, -4) + 'xxxx';
    const ext = knotPrisma({
      knot,
      models: { ApiKey: { tenantIdColumn: 'organizationId', fields: ['value'] } },
    });

    const findFirst = (ext.query as Record<string, Record<string, unknown>>)['ApiKey']!['findFirst'] as (arg: {
      args: unknown;
      query: (a: unknown) => Promise<unknown>;
    }) => Promise<unknown>;

    await expect(
      findFirst({
        args: {},
        query: async () => ({ organizationId: 'tenant-a', value: tampered }),
      })
    ).rejects.toThrow();
  });

  test('decrypt path with allowPlaintextReads=true skips plaintext rows', async () => {
    const knot = new Knot({ key: MK });
    const ext = knotPrisma({
      knot,
      models: { ApiKey: { tenantIdColumn: 'organizationId', fields: ['value'] } },
      allowPlaintextReads: true,
    });

    const findFirst = (ext.query as Record<string, Record<string, unknown>>)['ApiKey']!['findFirst'] as (arg: {
      args: unknown;
      query: (a: unknown) => Promise<unknown>;
    }) => Promise<unknown>;

    const result = await findFirst({
      args: {},
      query: async () => ({ organizationId: 'tenant-a', value: 'legacy-plaintext' }),
    });

    expect((result as { value: string }).value).toBe('legacy-plaintext');
  });

  test('encrypt path encrypts empty strings (does not leave them plaintext)', async () => {
    const knot = new Knot({ key: MK });
    const ext = knotPrisma({
      knot,
      models: { ApiKey: { tenantIdColumn: 'organizationId', fields: ['value'] } },
    });

    const create = (ext.query as Record<string, Record<string, unknown>>)['ApiKey']!['create'] as (arg: {
      args: { data: Record<string, unknown> };
      query: (a: unknown) => Promise<unknown>;
    }) => Promise<unknown>;

    let captured: Record<string, unknown> | null = null;
    await create({
      args: { data: { organizationId: 'tenant-a', value: '' } },
      query: async (a) => {
        captured = (a as { data: Record<string, unknown> }).data;
        return captured;
      },
    });
    const storedValue = captured!['value'] as string;
    expect(storedValue).not.toBe('');
    expect(storedValue.startsWith('k1.')).toBe(true);
    const plain = await knot.decrypt('tenant-a', storedValue);
    expect(plain).toBe('');
  });

  test('findUniqueOrThrow and findFirstOrThrow decrypt results', async () => {
    const knot = new Knot({ key: MK });
    const sealed = await knot.encrypt('tenant-a', 'secret');
    const ext = knotPrisma({
      knot,
      models: { ApiKey: { tenantIdColumn: 'organizationId', fields: ['value'] } },
    });

    for (const method of ['findUniqueOrThrow', 'findFirstOrThrow'] as const) {
      const fn = (ext.query as Record<string, Record<string, unknown>>)['ApiKey']![method] as (arg: {
        args: unknown;
        query: (a: unknown) => Promise<unknown>;
      }) => Promise<unknown>;

      const result = await fn({
        args: {},
        query: async () => ({ organizationId: 'tenant-a', value: sealed }),
      });
      expect((result as { value: string }).value).toBe('secret');
    }
  });

  test('updateMany encrypts data and requires tenantId in where', async () => {
    const knot = new Knot({ key: MK });
    const ext = knotPrisma({
      knot,
      models: { ApiKey: { tenantIdColumn: 'organizationId', fields: ['value'] } },
    });

    const updateMany = (ext.query as Record<string, Record<string, unknown>>)['ApiKey']!['updateMany'] as (arg: {
      args: { data: Record<string, unknown>; where?: Record<string, unknown> };
      query: (a: unknown) => Promise<unknown>;
    }) => Promise<unknown>;

    // Missing tenantId in where → throws
    await expect(
      updateMany({
        args: { data: { value: 'new' }, where: { id: 'x' } },
        query: async () => ({ count: 0 }),
      })
    ).rejects.toThrow();

    // With tenantId in where → encrypts the data
    let captured: Record<string, unknown> | null = null;
    await updateMany({
      args: { data: { value: 'new' }, where: { organizationId: 'tenant-a', id: 'x' } },
      query: async (a) => {
        captured = (a as { data: Record<string, unknown> }).data;
        return { count: 1 };
      },
    });
    const storedValue = captured!['value'] as string;
    expect(storedValue.startsWith('k1.')).toBe(true);
    const plain = await knot.decrypt('tenant-a', storedValue);
    expect(plain).toBe('new');
  });

  test('createManyAndReturn encrypts on write, decrypts on result', async () => {
    const knot = new Knot({ key: MK });
    const ext = knotPrisma({
      knot,
      models: { ApiKey: { tenantIdColumn: 'organizationId', fields: ['value'] } },
    });

    const createManyAndReturn = (ext.query as Record<string, Record<string, unknown>>)['ApiKey']!['createManyAndReturn'] as (arg: {
      args: { data: Record<string, unknown>[] };
      query: (a: unknown) => Promise<unknown>;
    }) => Promise<unknown>;

    let capturedData: Record<string, unknown>[] | null = null;
    const result = await createManyAndReturn({
      args: { data: [{ organizationId: 'tenant-a', value: 'abc' }, { organizationId: 'tenant-a', value: 'def' }] },
      query: async (a) => {
        capturedData = (a as { data: Record<string, unknown>[] }).data;
        return capturedData;
      },
    });

    expect((capturedData![0]!.value as string).startsWith('k1.')).toBe(true);
    expect((capturedData![1]!.value as string).startsWith('k1.')).toBe(true);
    const arr = result as { value: string }[];
    expect(arr[0]!.value).toBe('abc');
    expect(arr[1]!.value).toBe('def');
  });

  test('delete decrypts the returned row', async () => {
    const knot = new Knot({ key: MK });
    const sealed = await knot.encrypt('tenant-a', 'bye');
    const ext = knotPrisma({
      knot,
      models: { ApiKey: { tenantIdColumn: 'organizationId', fields: ['value'] } },
    });

    const del = (ext.query as Record<string, Record<string, unknown>>)['ApiKey']!['delete'] as (arg: {
      args: unknown;
      query: (a: unknown) => Promise<unknown>;
    }) => Promise<unknown>;

    const result = await del({
      args: { where: { id: 'x' } },
      query: async () => ({ organizationId: 'tenant-a', value: sealed }),
    });
    expect((result as { value: string }).value).toBe('bye');
  });
});
