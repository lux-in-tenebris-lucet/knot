import { isEnvelope } from '../envelope.js';
import { StrictModeViolationError } from '../errors.js';
import type { ValueTransformer } from './types.js';

export interface EncryptedColumnOptions {
  /** Human-readable label used in error messages, e.g. `"ApiKey.value"`. Defaults to `"column"`. */
  label?: string;
}

/**
 * ValueTransformer factory for `@Column({ transformer })`.
 *
 * `ValueTransformer.to()`/`.from()` are synchronous, and knot's encryption
 * is async (WebCrypto has no sync API) and needs the tenant id, which the
 * transformer never receives — TypeORM calls it with just the column
 * value. So this transformer does NOT perform encryption itself. Instead:
 *
 *   - `to()` is a fail-closed guard: it passes through values that are
 *     already knot envelopes, and throws on anything else. The real
 *     encryption happens in `createKnotSubscriber`'s `beforeInsert` /
 *     `beforeUpdate` hooks, which run BEFORE column transformers, are
 *     allowed to be async, and receive the full entity (so they have the
 *     tenant id). By the time `to()` sees the value, it should already be
 *     ciphertext — if it isn't, something bypassed the subscriber (it
 *     isn't registered, or the write went through `repository.update()` /
 *     a raw QueryBuilder, neither of which runs subscribers) and this
 *     throws loudly instead of silently persisting plaintext.
 *   - `from()` passes the raw ciphertext through unchanged. Decryption
 *     happens afterward in `afterLoad`, once the full entity — and its
 *     tenant id column — is available, for the same sync/async reason.
 *
 * Usage:
 *
 *   @Column({ transformer: encryptedColumn({ label: 'ApiKey.value' }) })
 *   value!: string;
 *
 * Pair this with `createKnotSubscriber()` registered on your DataSource.
 * For writes that bypass the entity lifecycle (`repository.update()`,
 * QueryBuilder), pre-encrypt with `encryptPartial()` instead.
 */
export function encryptedColumn(opts: EncryptedColumnOptions = {}): ValueTransformer {
  const label = opts.label ?? 'column';

  return {
    to(value: unknown): unknown {
      if (value == null) return value;
      if (typeof value !== 'string') {
        throw new TypeError(`knot/typeorm: ${label} must be a string, got ${typeof value}`);
      }
      if (isEnvelope(value)) return value;
      throw new StrictModeViolationError(
        `knot/typeorm: ${label} received a non-envelope value at the SQL boundary. ` +
          'Either createKnotSubscriber() is not registered on this DataSource, or this ' +
          'write bypassed the entity lifecycle (repository.update() / a raw QueryBuilder ' +
          'do not run subscribers) — pre-encrypt with encryptPartial() before those calls.'
      );
    },
    from(value: unknown): unknown {
      return value;
    },
  };
}
