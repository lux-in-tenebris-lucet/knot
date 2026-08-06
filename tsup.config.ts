import { defineConfig } from 'tsup';

export default defineConfig({
  entry: {
    index: 'src/index.ts',
    cli: 'src/cli.ts',
    'prisma/index': 'src/prisma/index.ts',
    'drizzle/index': 'src/drizzle/index.ts',
    'mongoose/index': 'src/mongoose/index.ts',
  },
  format: ['esm', 'cjs'],
  dts: true,
  splitting: false,
  sourcemap: true,
  clean: true,
  treeshake: true,
  target: 'es2022',
  platform: 'neutral',
  external: ['@prisma/client', 'drizzle-orm', 'mongoose', 'node:crypto'],
});
