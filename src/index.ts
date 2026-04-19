export { Knot, type KnotOptions, type EncryptOptions } from './knot.js';
export { BlindIndex, type BlindIndexOptions } from './blind-index.js';
export {
  KnotError,
  InvalidMasterKeyError,
  InvalidEnvelopeError,
  UnknownKeyIdError,
  DecryptionFailedError,
  StrictModeViolationError,
} from './errors.js';
export { isEnvelope, ENVELOPE_VERSION, ENVELOPE_PREFIX } from './envelope.js';
