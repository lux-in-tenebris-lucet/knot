export async function hkdf(
  ikm: Uint8Array,
  salt: Uint8Array,
  info: Uint8Array,
  lengthBytes: number
): Promise<Uint8Array> {
  const baseKey = await crypto.subtle.importKey(
    'raw',
    ikm as BufferSource,
    'HKDF',
    false,
    ['deriveBits']
  );
  const derived = await crypto.subtle.deriveBits(
    { name: 'HKDF', hash: 'SHA-256', salt: salt as BufferSource, info: info as BufferSource },
    baseKey,
    lengthBytes * 8
  );
  return new Uint8Array(derived);
}

const te = new TextEncoder();

export async function deriveTenantWrapKey(
  masterKey: Uint8Array,
  tenantId: string,
  version: number = 1
): Promise<Uint8Array> {
  return hkdf(
    masterKey,
    te.encode(`knot:v${version}:tenant-wrap`),
    te.encode(tenantId),
    32
  );
}

export async function deriveTenantBlindIndexKey(
  masterKey: Uint8Array,
  tenantId: string,
  fieldName: string,
  version: number = 1
): Promise<Uint8Array> {
  return hkdf(
    masterKey,
    te.encode(`knot:v${version}:blind-index:${fieldName}`),
    te.encode(tenantId),
    32
  );
}
