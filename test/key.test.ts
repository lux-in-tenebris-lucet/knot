import { describe, test, expect } from 'vitest';
import { parseMasterKey } from '../src/key.js';
import { InvalidMasterKeyError } from '../src/errors.js';

describe('master key validation', () => {
  test('accepts 32-byte UTF-8 string', () => {
    const k = parseMasterKey('abcdefghijklmnopqrstuvwxyz012345');
    expect(k.length).toBe(32);
  });

  test('accepts base64url 32-byte key', () => {
    // 32 random bytes → base64url is 43 chars
    const b64url = 'YWJjZGVmZ2hpamtsbW5vcHFyc3R1dnd4eXowMTIzNDU';
    const k = parseMasterKey(b64url);
    expect(k.length).toBe(32);
  });

  test('accepts hex-encoded 32-byte key', () => {
    const hex = '00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff';
    const k = parseMasterKey(hex);
    expect(k.length).toBe(32);
  });

  test('rejects short keys', () => {
    expect(() => parseMasterKey('short')).toThrow(InvalidMasterKeyError);
    expect(() => parseMasterKey('12345678901234567890123456789012'.substring(0, 10))).toThrow(
      InvalidMasterKeyError
    );
  });

  test('rejects all-zeros', () => {
    expect(() => parseMasterKey(new Uint8Array(32))).toThrow(InvalidMasterKeyError);
  });

  test('rejects all-same-byte', () => {
    expect(() => parseMasterKey(new Uint8Array(32).fill(0x41))).toThrow(InvalidMasterKeyError);
  });

  test('rejects too long', () => {
    expect(() => parseMasterKey(new Uint8Array(128))).toThrow(InvalidMasterKeyError);
  });

  test('rejects very low entropy (< 8 unique bytes)', () => {
    const bytes = new Uint8Array(32);
    for (let i = 0; i < 32; i++) bytes[i] = i % 4;
    expect(() => parseMasterKey(bytes)).toThrow(InvalidMasterKeyError);
  });
});
