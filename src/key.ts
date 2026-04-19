import { InvalidMasterKeyError } from './errors.js';
import { fromBase64Url } from './base64.js';

const MIN_KEY_BYTES = 32;

export interface MasterKeySource {
  id: string;
  bytes: Uint8Array;
}

export function parseMasterKey(input: string | Uint8Array): Uint8Array {
  let bytes: Uint8Array;
  if (typeof input === 'string') {
    const isHex = /^[0-9a-fA-F]+$/.test(input) && input.length % 2 === 0 && input.length >= 64;
    const isBase64Url = /^[A-Za-z0-9_-]+$/.test(input) && input.length >= 43;
    if (isHex) {
      bytes = hexToBytes(input);
    } else if (isBase64Url) {
      try {
        bytes = fromBase64Url(input);
      } catch {
        bytes = new TextEncoder().encode(input);
      }
    } else {
      bytes = new TextEncoder().encode(input);
    }
  } else {
    bytes = input;
  }

  if (bytes.length < MIN_KEY_BYTES) {
    throw new InvalidMasterKeyError(
      `Master key must be at least ${MIN_KEY_BYTES} bytes; got ${bytes.length}. ` +
        `Generate one with: npx knot generate-key`
    );
  }
  if (bytes.length > 64) {
    throw new InvalidMasterKeyError(
      `Master key must be at most 64 bytes; got ${bytes.length}`
    );
  }

  assertNotWeak(bytes);
  return bytes;
}

function assertNotWeak(bytes: Uint8Array): void {
  const allZero = bytes.every((b) => b === 0);
  if (allZero) {
    throw new InvalidMasterKeyError('Master key is all-zeros; refusing to initialize.');
  }

  const allSame = bytes.every((b) => b === bytes[0]);
  if (allSame) {
    throw new InvalidMasterKeyError('Master key has no entropy (all bytes identical); refusing to initialize.');
  }

  const unique = new Set(bytes).size;
  if (unique < 8) {
    throw new InvalidMasterKeyError(
      `Master key has very low entropy (${unique} unique bytes out of ${bytes.length}); refusing to initialize. Use npx knot generate-key.`
    );
  }
}

function hexToBytes(hex: string): Uint8Array {
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(hex.substring(i * 2, i * 2 + 2), 16);
  }
  return out;
}
