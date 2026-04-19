import { describe, test, expect } from 'vitest';
import { encodeEnvelope, decodeEnvelope, isEnvelope, ENVELOPE_VERSION } from '../src/envelope.js';
import { InvalidEnvelopeError } from '../src/errors.js';

function bytes(n: number, fill = 0): Uint8Array {
  return new Uint8Array(n).fill(fill);
}

describe('envelope format v1', () => {
  test('round-trips keyId, nonces, wrapped dek, ciphertext', () => {
    const original = {
      version: ENVELOPE_VERSION,
      keyId: 'primary',
      wrapNonce: bytes(12, 1),
      wrappedDek: bytes(48, 2),
      dataNonce: bytes(12, 3),
      ciphertext: new Uint8Array([9, 8, 7, 6, 5, 4, 3, 2, 1, 0, 255, 254, 253, 252, 251, 250, 99]),
    };
    const s = encodeEnvelope(original);
    expect(s.startsWith('k1.')).toBe(true);
    const parsed = decodeEnvelope(s);
    expect(parsed.keyId).toBe(original.keyId);
    expect([...parsed.wrapNonce]).toEqual([...original.wrapNonce]);
    expect([...parsed.wrappedDek]).toEqual([...original.wrappedDek]);
    expect([...parsed.dataNonce]).toEqual([...original.dataNonce]);
    expect([...parsed.ciphertext]).toEqual([...original.ciphertext]);
  });

  test('isEnvelope discriminates', () => {
    expect(isEnvelope('k1.abcd')).toBe(true);
    expect(isEnvelope('k2.abcd')).toBe(false);
    expect(isEnvelope('plaintext')).toBe(false);
    expect(isEnvelope('')).toBe(false);
    expect(isEnvelope(null)).toBe(false);
    expect(isEnvelope(undefined)).toBe(false);
    expect(isEnvelope(42)).toBe(false);
  });

  test('rejects non-prefixed input', () => {
    expect(() => decodeEnvelope('no-prefix')).toThrow(InvalidEnvelopeError);
  });

  test('rejects unsupported version byte', () => {
    // Craft a base64url payload with version byte = 99
    const payload = new Uint8Array([99, 0, ...bytes(12, 0), ...bytes(48, 0), ...bytes(12, 0), 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
    const b64url = Buffer.from(payload).toString('base64url');
    expect(() => decodeEnvelope('k1.' + b64url)).toThrow(InvalidEnvelopeError);
  });

  test('rejects long keyId on encode', () => {
    const bad = {
      version: ENVELOPE_VERSION,
      keyId: 'x'.repeat(256),
      wrapNonce: bytes(12),
      wrappedDek: bytes(48),
      dataNonce: bytes(12),
      ciphertext: bytes(16),
    };
    expect(() => encodeEnvelope(bad)).toThrow(InvalidEnvelopeError);
  });
});
