/**
 * Verifies the implementation in src/ against the fixed vectors in test-vectors.json
 * (repo root). Run standalone with `npm run verify:vectors`; also included in the
 * default `npm test` run since it lives under test/**\/*.test.ts.
 *
 * See test-vectors.json's top-level "generatedFrom.description" for why Knot.encrypt()
 * itself has no fixed-output vectors (random DEK/nonces per call) while everything else
 * (HKDF, blind index, envelope encode/decode, raw AES-GCM, and Knot.decrypt of a fixed
 * envelope) does.
 */
import { describe, test, expect } from 'vitest';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { deriveTenantWrapKey, deriveTenantBlindIndexKey } from '../src/hkdf.js';
import { aesGcmEncrypt, aesGcmDecrypt } from '../src/aes.js';
import { encodeEnvelope, decodeEnvelope } from '../src/envelope.js';
import { BlindIndex } from '../src/blind-index.js';
import { Knot } from '../src/knot.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const te = new TextEncoder();

function fromHex(hex: string): Uint8Array {
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(hex.substring(i * 2, i * 2 + 2), 16);
  return out;
}
function toHex(bytes: Uint8Array): string {
  return Array.from(bytes).map((b) => b.toString(16).padStart(2, '0')).join('');
}

const vectorsPath = path.resolve(__dirname, '../test-vectors.json');
const vectors = JSON.parse(fs.readFileSync(vectorsPath, 'utf8'));
const masterKeys: Record<string, string> = vectors.masterKeys;

describe('test-vectors.json: hkdf.deriveTenantWrapKey', () => {
  for (const v of vectors.hkdf.deriveTenantWrapKey) {
    test(`${v.masterKey}/${v.tenantLabel ?? v.tenantId}/v${v.version}`, async () => {
      const derived = await deriveTenantWrapKey(fromHex(masterKeys[v.masterKey]!), v.tenantId, v.version);
      expect(toHex(derived)).toBe(v.expectedHex);
    });
  }
});

describe('test-vectors.json: hkdf.deriveTenantBlindIndexKey', () => {
  for (const v of vectors.hkdf.deriveTenantBlindIndexKey) {
    test(`${v.masterKey}/${v.tenantLabel ?? v.tenantId}/${v.fieldName}/v${v.version}`, async () => {
      const derived = await deriveTenantBlindIndexKey(fromHex(masterKeys[v.masterKey]!), v.tenantId, v.fieldName, v.version);
      expect(toHex(derived)).toBe(v.expectedHex);
    });
  }
});

describe('test-vectors.json: blindIndex', () => {
  for (const v of vectors.blindIndex) {
    test(`${v.masterKey}/${v.tenantLabel ?? v.tenantId}/${v.fieldName}/${v.valueLabel}/${v.outputBytes}B`, async () => {
      const bi = new BlindIndex({ key: masterKeys[v.masterKey]!, outputBytes: v.outputBytes });
      const out = await bi.compute(v.tenantId, v.fieldName, v.value);
      expect(out).toBe(v.expected);
    });
  }
});

describe('test-vectors.json: envelope.encodeDecode', () => {
  for (const v of vectors.envelope.encodeDecode) {
    test(v.label, () => {
      const encoded = encodeEnvelope({
        version: v.version,
        keyId: v.keyId,
        wrapNonce: fromHex(v.wrapNonceHex),
        wrappedDek: fromHex(v.wrappedDekHex),
        dataNonce: fromHex(v.dataNonceHex),
        ciphertext: fromHex(v.ciphertextHex),
      });
      expect(encoded).toBe(v.expectedEnvelope);

      const decoded = decodeEnvelope(encoded);
      expect(decoded.version).toBe(v.version);
      expect(decoded.keyId).toBe(v.keyId);
      expect(toHex(decoded.wrapNonce)).toBe(v.wrapNonceHex);
      expect(toHex(decoded.wrappedDek)).toBe(v.wrappedDekHex);
      expect(toHex(decoded.dataNonce)).toBe(v.dataNonceHex);
      expect(toHex(decoded.ciphertext)).toBe(v.ciphertextHex);
    });
  }
});

describe('test-vectors.json: envelope.malformed', () => {
  for (const v of vectors.envelope.malformed) {
    test(`${v.label}: ${v.reason}`, () => {
      expect(() => decodeEnvelope(v.input)).toThrow();
      try {
        decodeEnvelope(v.input);
      } catch (e: any) {
        expect(e.name).toBe(v.expectedError);
      }
    });
  }
});

describe('test-vectors.json: aesGcm.encrypt', () => {
  for (const v of vectors.aesGcm.encrypt) {
    test(v.label, async () => {
      const ct = await aesGcmEncrypt(fromHex(v.keyHex), fromHex(v.nonceHex), fromHex(v.plaintextHex), fromHex(v.aadHex));
      expect(toHex(ct)).toBe(v.expectedCiphertextHex);

      const back = await aesGcmDecrypt(fromHex(v.keyHex), fromHex(v.nonceHex), ct, fromHex(v.aadHex));
      expect(toHex(back)).toBe(v.plaintextHex);
    });
  }
});

describe('test-vectors.json: aesGcm.tamperedDecrypt', () => {
  for (const v of vectors.aesGcm.tamperedDecrypt) {
    test(`${v.label}: ${v.reason}`, async () => {
      await expect(
        aesGcmDecrypt(fromHex(v.keyHex), fromHex(v.nonceHex), fromHex(v.ciphertextHex), fromHex(v.aadHex))
      ).rejects.toMatchObject({ name: v.expectedError });
    });
  }
});

describe('test-vectors.json: knotEnvelopes (decrypt of fixed envelopes)', () => {
  for (const v of vectors.knotEnvelopes) {
    test(v.label, async () => {
      const knot = new Knot({ key: masterKeys[v.masterKey]! });
      const decrypted = await knot.decryptBytes(v.tenantId, v.expectedEnvelope, v.aad ? { aad: v.aad } : {});
      expect(toHex(decrypted)).toBe(v.plaintextHex);
    });
  }
});

describe('test-vectors.json: knotMultiKey', () => {
  for (const v of vectors.knotMultiKey) {
    test(v.label, async () => {
      const keys = v.masters.map((m: any) => ({ id: m.id, key: masterKeys[m.masterKey]! }));
      const knot = new Knot({ keys, currentKeyId: v.currentKeyId });
      const decrypted = await knot.decryptBytes(v.tenantId, v.expectedEnvelope);
      expect(toHex(decrypted)).toBe(v.plaintextHex);
    });
  }
});

describe('test-vectors.json: knotFailures', () => {
  for (const v of vectors.knotFailures) {
    test(`${v.label}: ${v.description}`, async () => {
      const knot = new Knot({ key: masterKeys[v.masterKey]! });
      await expect(knot.decrypt(v.tenantId, v.envelope)).rejects.toMatchObject({ name: v.expectedError });
    });
  }
});
