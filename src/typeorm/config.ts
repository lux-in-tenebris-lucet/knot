import type { BlindIndex } from '../blind-index.js';

export interface TypeOrmBlindIndexConfig {
  /** Plaintext source field to hash (must also be listed in `fields` if it should be encrypted at rest — blind-indexing an unencrypted field is fine too). */
  sourceField: string;
  /** Column that stores the computed blind index. Must not itself be listed in `fields`. */
  column: string;
  /** BlindIndex instance used to compute the hash for this field. Reuse one instance across fields/entities. */
  index: BlindIndex;
}

export interface TypeOrmEntityConfig {
  /** Name of the column on this entity that holds the tenant id (e.g. `organizationId`). */
  tenantIdColumn: string;
  /** Fields on this entity to encrypt at rest. */
  fields: readonly string[];
  /**
   * Optional AAD derivation from field name. When provided, the returned
   * string is bound into the ciphertext on encrypt and required on decrypt —
   * this prevents ciphertext-swap attacks across fields within the same
   * tenant. The same function must be used consistently for a given field.
   *
   * If the returned value changes for a field (e.g. column rename), existing
   * ciphertext becomes unreadable. Treat the output as part of your schema.
   */
  aadFor?: (fieldName: string) => string;
  /** Auto-populate blind-index columns on insert/update, for equality lookups without decrypting. */
  blindIndex?: readonly TypeOrmBlindIndexConfig[];
}
