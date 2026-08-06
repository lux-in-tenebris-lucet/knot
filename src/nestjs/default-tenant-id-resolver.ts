export interface KnotRequest {
  headers?: Record<string, string | string[] | undefined>;
  [key: string]: unknown;
}

/** Reads the tenant id from the `x-tenant-id` header. */
export function defaultTenantIdResolver(req: KnotRequest): string | undefined {
  const value = req.headers?.['x-tenant-id'];
  return Array.isArray(value) ? value[0] : value;
}
