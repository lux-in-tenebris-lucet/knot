import type { Knot } from '../knot.js';
import type { TypeOrmEntityConfig } from './config.js';
import type { AnyEntity } from './types.js';

/**
 * Encrypt `fieldsToEncrypt` (default: all of `cfg.fields`) on `entity`
 * in place. Blind-index columns are computed from the plaintext first,
 * since encrypting a field overwrites it with ciphertext.
 */
export async function encryptEntityFields(
  knot: Knot,
  tenantId: string,
  cfg: TypeOrmEntityConfig,
  entity: AnyEntity,
  fieldsToEncrypt: readonly string[] = cfg.fields
): Promise<void> {
  if (cfg.blindIndex) {
    for (const bi of cfg.blindIndex) {
      if (!fieldsToEncrypt.includes(bi.sourceField)) continue;
      const v = entity[bi.sourceField];
      if (typeof v !== 'string') continue;
      entity[bi.column] = await bi.index.compute(tenantId, bi.sourceField, v);
    }
  }
  for (const field of fieldsToEncrypt) {
    const v = entity[field];
    if (v == null) continue;
    if (typeof v !== 'string') continue;
    // Always encrypt non-null strings — including empty strings. No
    // prefix-based skip: a plaintext value happening to start with "k1."
    // must NOT bypass encryption.
    const aad = cfg.aadFor ? cfg.aadFor(field) : undefined;
    entity[field] = await knot.encrypt(tenantId, v, aad === undefined ? {} : { aad });
  }
}

/** Decrypt `cfg.fields` on `entity` in place. */
export async function decryptEntityFields(
  knot: Knot,
  tenantId: string,
  cfg: TypeOrmEntityConfig,
  entity: AnyEntity
): Promise<void> {
  for (const field of cfg.fields) {
    const v = entity[field];
    if (v == null) continue;
    if (typeof v !== 'string') continue;
    const aad = cfg.aadFor ? cfg.aadFor(field) : undefined;
    // Fail-closed: any decrypt error (non-envelope, tampered ciphertext,
    // tenant mismatch, unknown keyId) bubbles up to the caller.
    entity[field] = await knot.decrypt(tenantId, v, aad === undefined ? {} : { aad });
  }
}
