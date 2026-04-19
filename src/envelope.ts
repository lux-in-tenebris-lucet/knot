import { toBase64Url, fromBase64Url } from './base64.js';
import { InvalidEnvelopeError, StrictModeViolationError } from './errors.js';
import { NONCE_BYTES, GCM_TAG_BYTES } from './aes.js';

export const ENVELOPE_VERSION = 1;
export const ENVELOPE_PREFIX = 'k1.';
const DEK_BYTES = 32;
const WRAPPED_DEK_BYTES = DEK_BYTES + GCM_TAG_BYTES;

export interface ParsedEnvelope {
  version: number;
  keyId: string;
  wrapNonce: Uint8Array;
  wrappedDek: Uint8Array;
  dataNonce: Uint8Array;
  ciphertext: Uint8Array;
}

export function encodeEnvelope(e: ParsedEnvelope): string {
  const keyIdBytes = new TextEncoder().encode(e.keyId);
  if (keyIdBytes.length > 255) {
    throw new InvalidEnvelopeError('keyId must serialize to <= 255 bytes');
  }
  if (e.wrapNonce.length !== NONCE_BYTES) {
    throw new InvalidEnvelopeError(`wrapNonce must be ${NONCE_BYTES} bytes`);
  }
  if (e.wrappedDek.length !== WRAPPED_DEK_BYTES) {
    throw new InvalidEnvelopeError(`wrappedDek must be ${WRAPPED_DEK_BYTES} bytes`);
  }
  if (e.dataNonce.length !== NONCE_BYTES) {
    throw new InvalidEnvelopeError(`dataNonce must be ${NONCE_BYTES} bytes`);
  }

  const total =
    1 + 1 + keyIdBytes.length + NONCE_BYTES + WRAPPED_DEK_BYTES + NONCE_BYTES + e.ciphertext.length;
  const buf = new Uint8Array(total);
  let o = 0;
  buf[o++] = e.version;
  buf[o++] = keyIdBytes.length;
  buf.set(keyIdBytes, o); o += keyIdBytes.length;
  buf.set(e.wrapNonce, o); o += NONCE_BYTES;
  buf.set(e.wrappedDek, o); o += WRAPPED_DEK_BYTES;
  buf.set(e.dataNonce, o); o += NONCE_BYTES;
  buf.set(e.ciphertext, o);

  return ENVELOPE_PREFIX + toBase64Url(buf);
}

export function decodeEnvelope(serialized: string): ParsedEnvelope {
  if (typeof serialized !== 'string' || !serialized.startsWith(ENVELOPE_PREFIX)) {
    throw new InvalidEnvelopeError('Not a knot envelope');
  }
  const b64 = serialized.slice(ENVELOPE_PREFIX.length);
  let buf: Uint8Array;
  try {
    buf = fromBase64Url(b64);
  } catch {
    throw new InvalidEnvelopeError('Envelope body is not valid base64url');
  }

  let o = 0;
  const needs = (n: number): void => {
    if (o + n > buf.length) throw new InvalidEnvelopeError('Envelope truncated');
  };

  needs(1);
  const version = buf[o++]!;
  if (version !== ENVELOPE_VERSION) {
    throw new InvalidEnvelopeError(`Unsupported envelope version: ${version}`);
  }
  needs(1);
  const keyIdLen = buf[o++]!;
  needs(keyIdLen);
  const keyId = new TextDecoder().decode(buf.slice(o, o + keyIdLen)); o += keyIdLen;
  needs(NONCE_BYTES);
  const wrapNonce = buf.slice(o, o + NONCE_BYTES); o += NONCE_BYTES;
  needs(WRAPPED_DEK_BYTES);
  const wrappedDek = buf.slice(o, o + WRAPPED_DEK_BYTES); o += WRAPPED_DEK_BYTES;
  needs(NONCE_BYTES);
  const dataNonce = buf.slice(o, o + NONCE_BYTES); o += NONCE_BYTES;
  const ciphertext = buf.slice(o);
  if (ciphertext.length < GCM_TAG_BYTES) {
    throw new InvalidEnvelopeError('Envelope ciphertext too short for GCM tag');
  }

  return { version, keyId, wrapNonce, wrappedDek, dataNonce, ciphertext };
}

export function isEnvelope(value: unknown): value is string {
  return typeof value === 'string' && value.startsWith(ENVELOPE_PREFIX);
}

export function assertEnvelope(value: unknown): asserts value is string {
  if (!isEnvelope(value)) {
    throw new StrictModeViolationError();
  }
}
