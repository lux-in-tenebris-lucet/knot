import { PrismaClient } from '@prisma/client';
import { Knot } from 'knot';
import { knotPrisma } from 'knot/prisma';

export const knot = Knot.fromEnv();

export const db = new PrismaClient().$extends(
  knotPrisma({
    knot,
    models: {
      ApiKey: { tenantIdColumn: 'organizationId', fields: ['value'] },
    },
  })
);
