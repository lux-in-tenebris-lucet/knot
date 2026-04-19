export class KnotError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'KnotError';
  }
}

export class InvalidMasterKeyError extends KnotError {
  constructor(message: string) {
    super(message);
    this.name = 'InvalidMasterKeyError';
  }
}

export class InvalidEnvelopeError extends KnotError {
  constructor(message: string) {
    super(message);
    this.name = 'InvalidEnvelopeError';
  }
}

export class UnknownKeyIdError extends KnotError {
  constructor(keyId: string) {
    super(`No master key registered with id "${keyId}"`);
    this.name = 'UnknownKeyIdError';
  }
}

export class DecryptionFailedError extends KnotError {
  constructor(message = 'Decryption failed: tenant mismatch, tampered ciphertext, or wrong master key') {
    super(message);
    this.name = 'DecryptionFailedError';
  }
}

export class StrictModeViolationError extends KnotError {
  constructor(message = 'Strict mode: value is not a valid knot envelope') {
    super(message);
    this.name = 'StrictModeViolationError';
  }
}
