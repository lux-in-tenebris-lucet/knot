import type { Knot } from '../knot.js';
import type { BlindIndex } from '../blind-index.js';
import type {
  KyselyPlugin,
  PluginTransformQueryArgs,
  PluginTransformResultArgs,
  RootOperationNode,
  OperationNode,
  QueryId,
  QueryResult,
  UnknownRow,
  InsertQueryNode,
  UpdateQueryNode,
  DeleteQueryNode,
  SelectQueryNode,
  ColumnUpdateNode,
  ValueNode,
  ValuesNode,
  ValuesItemNode,
  TableNode,
  AliasNode,
  FromNode,
  JoinNode,
  WhereNode,
  AndNode,
  OrNode,
  ParensNode,
  BinaryOperationNode,
  OperatorNode,
  ReferenceNode,
  ColumnNode,
} from 'kysely';

/**
 * `kysely` is only referenced here via `import type` — every name above is
 * erased at compile time, so this module has zero runtime dependency on the
 * `kysely` package. Only TypeScript consumers who actually import from
 * `knot/kysely` need `kysely` installed (as an optional peer dependency).
 */

export interface KyselyTableConfig {
  /** Name of the column on this table that holds the tenant id (e.g. `organization_id`). */
  tenantIdColumn: string;
  /** Columns on this table to encrypt at rest. */
  fields: readonly string[];
  /**
   * Optional AAD derivation from field name. When provided, the returned
   * string is bound into the ciphertext on encrypt and required on decrypt —
   * this prevents ciphertext-swap attacks across fields within the same
   * tenant. The same function must be used on both sides.
   *
   * If the returned value changes for a field (e.g. column rename), existing
   * ciphertext becomes unreadable. Treat the output as part of your schema.
   */
  aadFor?: (fieldName: string) => string;
  /**
   * Maps an encrypted field name to the column that stores its blind index
   * (a deterministic per-tenant HMAC — see `BlindIndex`). `sealRow()`
   * populates the mapped column automatically. A `BlindIndex` instance must
   * be supplied via `KnotKyselyOptions.blindIndex` for this to take effect.
   *
   * Equality lookups against the encrypted column itself can never work
   * (AES-GCM ciphertext is non-deterministic) — query the index column
   * instead, computing the lookup value with the same `BlindIndex` instance:
   *
   *   const idx = await blindIndex.compute(tenantId, 'email', 'user@example.com');
   *   await db.selectFrom('users').where('emailIndex', '=', idx).executeTakeFirst();
   */
  blindIndexes?: Readonly<Record<string, string>>;
}

export interface KnotKyselyOptions {
  knot: Knot;
  /** Map of table name → config. Table name matches the name used in `.from()` / `.insertInto()` / `.updateTable()` / `.deleteFrom()`. */
  tables: Record<string, KyselyTableConfig>;
  /** Required if any table config uses `blindIndexes`. */
  blindIndex?: BlindIndex;
  /**
   * If true, the plugin returns non-envelope values as-is on read instead of
   * throwing. Intended only for migration windows where some rows are still
   * plaintext. NEVER enable in normal production — it defeats strict mode.
   * Default: false (fail-closed).
   */
  allowPlaintextReads?: boolean;
}

/**
 * Kysely cannot run async code while building a query: `transformQuery` in
 * the `KyselyPlugin` interface is synchronous, but encryption (Web Crypto)
 * is not. So writes can't be encrypted "for free" inside the plugin the way
 * Prisma's async `$extends` hooks can — there has to be an explicit async
 * step before the value reaches `.values()` / `.set()`.
 *
 * `SealedValue` is that step's output: a small marker object produced by
 * `sealField()` / `sealRow()`. The plugin unwraps it back to ciphertext at
 * query-build time and — this is the point of wrapping it — throws if a
 * configured column instead receives a bare string, so a forgotten `await
 * seal...()` fails the query immediately instead of writing plaintext.
 */
export class SealedValue {
  readonly value: string;
  constructor(value: string) {
    this.value = value;
  }
}

function isSealedValue(v: unknown): v is SealedValue {
  return v instanceof SealedValue;
}

/** Encrypt a single value for insertion into a configured Kysely column. */
export async function sealField(
  knot: Knot,
  tenantId: string,
  plaintext: string,
  aad?: string
): Promise<SealedValue> {
  return new SealedValue(await knot.encrypt(tenantId, plaintext, aad === undefined ? {} : { aad }));
}

/**
 * Encrypt configured fields on a row before passing it to `.values()` /
 * `.set()`. Populates any configured blind-index columns alongside the
 * ciphertext (pass `blindIndex` if `cfg.blindIndexes` is used).
 *
 *   await db.insertInto('apiKeys')
 *     .values(await sealRow(knot, { organizationId: org.id, value: 'sk_live_x' }, cfg))
 *     .execute();
 *
 * Always encrypts non-null strings, including empty strings — there is no
 * prefix-based "already encrypted" skip, since a plaintext value happening
 * to start with `k1.` must not bypass encryption.
 *
 * The returned object's encrypted fields hold `SealedValue` markers, not
 * plain strings — Kysely's generated `.values()` types will likely complain
 * about the mismatch, so a cast (`as any` / `as YourInsertType`) is usually
 * needed at the call site. The `knotKysely()` plugin unwraps the markers
 * back to ciphertext strings when it builds the actual query.
 */
export async function sealRow<T extends Record<string, unknown>>(
  knot: Knot,
  row: T,
  cfg: KyselyTableConfig,
  blindIndex?: BlindIndex
): Promise<Record<string, unknown>> {
  const tenantId = row[cfg.tenantIdColumn];
  if (typeof tenantId !== 'string' || tenantId.length === 0) {
    throw new Error(`knot/kysely: missing tenant id on column "${cfg.tenantIdColumn}" when sealing row`);
  }
  const out: Record<string, unknown> = { ...row };
  for (const field of cfg.fields) {
    const v = out[field];
    if (v == null) continue;
    if (typeof v !== 'string') continue;
    const plaintext = v;
    const aad = cfg.aadFor ? cfg.aadFor(field) : undefined;
    out[field] = new SealedValue(await knot.encrypt(tenantId, plaintext, aad === undefined ? {} : { aad }));

    const indexColumn = cfg.blindIndexes?.[field];
    if (indexColumn) {
      if (!blindIndex) {
        throw new Error(
          `knot/kysely: field "${field}" has a blindIndexes mapping to column "${indexColumn}" but no BlindIndex instance was passed to sealRow()`
        );
      }
      out[indexColumn] = await blindIndex.compute(tenantId, field, plaintext);
    }
  }
  return out;
}

interface ResultTarget {
  tableName: string;
  cfg: KyselyTableConfig;
}

/**
 * Kysely plugin: transparently decrypts configured columns on read, and
 * guards writes so a configured column can never silently receive
 * plaintext. See module doc on `SealedValue` for why writes need an
 * explicit `sealField()` / `sealRow()` step first — `transformQuery` in
 * Kysely's plugin API is synchronous, so it cannot itself call the async
 * `Knot.encrypt()`.
 *
 *   import { Kysely, SqliteDialect } from 'kysely';
 *   import { Knot } from 'knot';
 *   import { knotKysely, sealRow } from 'knot/kysely';
 *
 *   const knot = Knot.fromEnv();
 *   const db = new Kysely<DB>({
 *     dialect: new SqliteDialect({ database: new Database('app.db') }),
 *     plugins: [knotKysely({ knot, tables: { apiKeys: { tenantIdColumn: 'organizationId', fields: ['value'] } } })],
 *   });
 *
 *   await db.insertInto('apiKeys')
 *     .values(await sealRow(knot, { organizationId: org.id, value: 'sk_live_abc' }, cfg))
 *     .execute();
 *
 *   const row = await db.selectFrom('apiKeys').selectAll().executeTakeFirst();
 *   console.log(row.value); // decrypted automatically
 *
 * LIMITATIONS:
 * - Automatic read-side decryption only applies to single-table queries
 *   (no joins, no aliased/subquery `FROM`) against a configured table.
 *   Joined or aliased queries are left untouched — decrypt those rows
 *   manually with `knot.decrypt()`.
 * - Only plain literal values passed to `.values()` / `.set()` are checked.
 *   Raw `sql` expressions, subqueries, or column references written into a
 *   configured column bypass the seal guard (and are not encrypted for
 *   you) — the plugin cannot inspect what an arbitrary SQL expression will
 *   produce.
 * - `INSERT ... SELECT` is not intercepted; seal values before the insert
 *   using ordinary `.values()`.
 */
export function knotKysely(opts: KnotKyselyOptions): KyselyPlugin {
  const { knot, tables, blindIndex, allowPlaintextReads = false } = opts;

  const resultTargets = new WeakMap<QueryId, ResultTarget>();

  function unwrapAlias(node: OperationNode | undefined): OperationNode | undefined {
    return node && node.kind === 'AliasNode' ? (node as AliasNode).node : node;
  }

  function tableNameOf(node: OperationNode | undefined): string | undefined {
    const n = unwrapAlias(node);
    return n && n.kind === 'TableNode' ? (n as TableNode).table.identifier.name : undefined;
  }

  function singleFromTableName(
    from: FromNode | undefined,
    joins: ReadonlyArray<JoinNode> | undefined
  ): string | undefined {
    if (!from || from.froms.length !== 1) return undefined;
    if (joins && joins.length > 0) return undefined;
    return tableNameOf(from.froms[0]);
  }

  function columnNameOf(node: OperationNode): string | undefined {
    return node.kind === 'ColumnNode' ? (node as ColumnNode).column.name : undefined;
  }

  function referencedColumnName(node: OperationNode): string | undefined {
    if (node.kind === 'ReferenceNode') {
      const col = (node as ReferenceNode).column;
      return col.kind === 'ColumnNode' ? (col as ColumnNode).column.name : undefined;
    }
    return columnNameOf(node);
  }

  /** Best-effort guard: catches the common mistake of `WHERE encryptedCol = <literal>`, which can never match. */
  function guardWhere(where: WhereNode | undefined, tableName: string, cfg: KyselyTableConfig): void {
    if (where) walk(where.where);

    function walk(node: OperationNode): void {
      if (node.kind === 'AndNode' || node.kind === 'OrNode') {
        const n = node as AndNode | OrNode;
        walk(n.left);
        walk(n.right);
        return;
      }
      if (node.kind === 'ParensNode') {
        walk((node as ParensNode).node);
        return;
      }
      if (node.kind === 'BinaryOperationNode') {
        const n = node as BinaryOperationNode;
        const operator = (n.operator as OperatorNode).operator;
        if (operator === '=' || operator === '==') {
          const colName = referencedColumnName(n.leftOperand) ?? referencedColumnName(n.rightOperand);
          if (colName && cfg.fields.includes(colName)) {
            throw new Error(
              `knot/kysely: WHERE "${tableName}"."${colName}" = ... compares an encrypted column directly — ` +
                `AES-GCM ciphertext is non-deterministic and this will never match. Configure a blind index ` +
                `for "${colName}" (KyselyTableConfig.blindIndexes) and query the index column instead.`
            );
          }
        }
      }
    }
  }

  function unwrapSealedOrThrow(v: unknown, tableName: string, field: string): unknown {
    if (v == null) return v;
    if (isSealedValue(v)) return v.value;
    if (typeof v === 'string') {
      throw new Error(
        `knot/kysely: "${tableName}"."${field}" is a configured encrypted column but received a plain string. ` +
          `Seal it first: value: await sealField(knot, tenantId, plaintext) — or seal the whole row with sealRow().`
      );
    }
    return v;
  }

  function transformValuesItem(
    item: ValuesItemNode,
    encryptedPositions: ReadonlyArray<{ name: string; i: number }>,
    tableName: string
  ): ValuesItemNode {
    if (encryptedPositions.length === 0) return item;

    if (item.kind === 'PrimitiveValueListNode') {
      const values = item.values.slice();
      for (const { name, i } of encryptedPositions) {
        values[i] = unwrapSealedOrThrow(values[i], tableName, name);
      }
      return { ...item, values };
    }

    // ValueListNode
    const values = item.values.slice();
    for (const { name, i } of encryptedPositions) {
      const node = values[i];
      if (!node || node.kind !== 'ValueNode') continue; // complex expression — can't police statically
      const raw = (node as ValueNode).value;
      const unwrapped = unwrapSealedOrThrow(raw, tableName, name);
      const newNode: ValueNode = { ...(node as ValueNode), value: unwrapped };
      values[i] = newNode;
    }
    return { ...item, values };
  }

  function transformInsert(node: InsertQueryNode, tableName: string, cfg: KyselyTableConfig): InsertQueryNode {
    if (!node.columns || !node.values || node.values.kind !== 'ValuesNode') return node;

    const columnNames = node.columns.map((c) => c.column.name);
    const encryptedPositions = columnNames
      .map((name, i) => ({ name, i }))
      .filter(({ name }) => cfg.fields.includes(name));
    if (encryptedPositions.length === 0) return node;

    const valuesNode = node.values as ValuesNode;
    const newRows = valuesNode.values.map((row) =>
      transformValuesItem(row, encryptedPositions, tableName)
    );
    const newValuesNode: ValuesNode = { ...valuesNode, values: newRows };
    return { ...node, values: newValuesNode };
  }

  function transformUpdatesList(
    updates: ReadonlyArray<ColumnUpdateNode>,
    tableName: string,
    cfg: KyselyTableConfig
  ): ReadonlyArray<ColumnUpdateNode> {
    return updates.map((u) => {
      const colName = columnNameOf(u.column);
      if (!colName || !cfg.fields.includes(colName)) return u;
      if (u.value.kind !== 'ValueNode') return u; // complex expression — can't police statically
      const raw = (u.value as ValueNode).value;
      const unwrapped = unwrapSealedOrThrow(raw, tableName, colName);
      const newValue: ValueNode = { ...(u.value as ValueNode), value: unwrapped };
      return { ...u, value: newValue };
    });
  }

  function transformUpdate(node: UpdateQueryNode, tableName: string, cfg: KyselyTableConfig): UpdateQueryNode {
    if (!node.updates) return node;
    return { ...node, updates: transformUpdatesList(node.updates, tableName, cfg) };
  }

  function transformInsertOnConflict(node: InsertQueryNode, tableName: string, cfg: KyselyTableConfig): InsertQueryNode {
    if (!node.onConflict?.updates) return node;
    return {
      ...node,
      onConflict: { ...node.onConflict, updates: transformUpdatesList(node.onConflict.updates, tableName, cfg) },
    };
  }

  async function decryptRow(row: UnknownRow, cfg: KyselyTableConfig, isEnvelope: (s: string) => boolean): Promise<UnknownRow> {
    const tenantId = row[cfg.tenantIdColumn];
    if (typeof tenantId !== 'string' || tenantId.length === 0) {
      throw new Error(
        `knot/kysely: result row is missing tenant id column "${cfg.tenantIdColumn}" — select it alongside encrypted fields so knot can decrypt them`
      );
    }
    const out: UnknownRow = { ...row };
    for (const field of cfg.fields) {
      const v = out[field];
      if (v == null) continue;
      if (typeof v !== 'string') continue;
      if (allowPlaintextReads && !isEnvelope(v)) continue;
      const aad = cfg.aadFor ? cfg.aadFor(field) : undefined;
      out[field] = await knot.decrypt(tenantId, v, aad === undefined ? {} : { aad });
    }
    return out;
  }

  return {
    transformQuery(args: PluginTransformQueryArgs): RootOperationNode {
      const { node, queryId } = args;

      switch (node.kind) {
        case 'InsertQueryNode': {
          const n = node as InsertQueryNode;
          const tableName = tableNameOf(n.into);
          const cfg = tableName ? tables[tableName] : undefined;
          if (!cfg || !tableName) return n;
          resultTargets.set(queryId, { tableName, cfg });
          return transformInsertOnConflict(transformInsert(n, tableName, cfg), tableName, cfg);
        }
        case 'UpdateQueryNode': {
          const n = node as UpdateQueryNode;
          const tableName = tableNameOf(n.table);
          const cfg = tableName ? tables[tableName] : undefined;
          if (!cfg || !tableName) return n;
          resultTargets.set(queryId, { tableName, cfg });
          guardWhere(n.where, tableName, cfg);
          return transformUpdate(n, tableName, cfg);
        }
        case 'DeleteQueryNode': {
          const n = node as DeleteQueryNode;
          const tableName = singleFromTableName(n.from, n.joins);
          const cfg = tableName ? tables[tableName] : undefined;
          if (!cfg || !tableName) return n;
          resultTargets.set(queryId, { tableName, cfg });
          guardWhere(n.where, tableName, cfg);
          return n;
        }
        case 'SelectQueryNode': {
          const n = node as SelectQueryNode;
          const tableName = singleFromTableName(n.from, n.joins);
          const cfg = tableName ? tables[tableName] : undefined;
          if (!cfg || !tableName) return n;
          resultTargets.set(queryId, { tableName, cfg });
          guardWhere(n.where, tableName, cfg);
          return n;
        }
        default:
          return node;
      }
    },

    async transformResult(args: PluginTransformResultArgs): Promise<QueryResult<UnknownRow>> {
      const target = resultTargets.get(args.queryId);
      if (!target || !args.result.rows || args.result.rows.length === 0) {
        return args.result;
      }
      const { isEnvelope } = await import('../envelope.js');
      const rows = await Promise.all(args.result.rows.map((row) => decryptRow(row, target.cfg, isEnvelope)));
      return { ...args.result, rows };
    },
  };
}
