import { BadRequestException, NotFoundException } from '@nestjs/common';
import { describe, expect, it, vi } from 'vitest';
import type { PrismaService } from '../prisma/prisma.service.js';
import { FileAuthorizationService } from './file-authorization.service.js';

const FILE_ID = '11111111-1111-4111-8111-111111111111';
const OWNER_ID = '22222222-2222-4222-8222-222222222222';
const GRANTEE_ID = '33333333-3333-4333-8333-333333333333';
const STRANGER_ID = '44444444-4444-4444-8444-444444444444';

function makeFile(overrides: Record<string, unknown> = {}) {
  return {
    id: FILE_ID,
    ownerId: OWNER_ID,
    originalName: 'doc.pdf',
    storageKey: 'uploads/secret-key',
    declaredMimeType: 'application/pdf',
    mimeType: 'application/pdf',
    sizeBytes: BigInt(100),
    checksumSha256: null,
    status: 'AVAILABLE',
    failureReason: null,
    completedAt: new Date('2026-12-25T00:00:00.000Z'),
    createdAt: new Date('2026-12-25T00:00:00.000Z'),
    updatedAt: new Date('2026-12-25T00:00:00.000Z'),
    deletedAt: null,
    owner: { isActive: true },
    grants: [],
    ...overrides,
  };
}

describe('FileAuthorizationService', () => {
  it('allows the owner full metadata and download access to their AVAILABLE file', async () => {
    const prisma = { file: { findUnique: vi.fn().mockResolvedValue(makeFile()) } };
    const service = new FileAuthorizationService(prisma as unknown as PrismaService);

    await expect(
      service.authorizeFileAccess(OWNER_ID, FILE_ID, 'read_metadata'),
    ).resolves.toMatchObject({ id: FILE_ID });
    await expect(
      service.authorizeFileAccess(OWNER_ID, FILE_ID, 'download'),
    ).resolves.toMatchObject({ id: FILE_ID });
  });

  it('rejects arbitrary S3 keys and invalid UUIDs with 400', async () => {
    const prisma = { file: { findUnique: vi.fn() } };
    const service = new FileAuthorizationService(prisma as unknown as PrismaService);

    await expect(
      service.authorizeFileAccess(OWNER_ID, 'uploads/some-random-key', 'download'),
    ).rejects.toBeInstanceOf(BadRequestException);
    expect(prisma.file.findUnique).not.toHaveBeenCalled();
  });

  it('allows a user with a valid VIEW, DOWNLOAD, or MANAGE grant', async () => {
    for (const permission of ['VIEW', 'DOWNLOAD', 'MANAGE']) {
      const prisma = {
        file: {
          findUnique: vi.fn().mockResolvedValue(
            makeFile({
              grants: [
                {
                  permission,
                  expiresAt: new Date(Date.now() + 60_000),
                  revokedAt: null,
                },
              ],
            }),
          ),
        },
      };
      const service = new FileAuthorizationService(
        prisma as unknown as PrismaService,
      );
      await expect(
        service.authorizeFileAccess(GRANTEE_ID, FILE_ID, 'download'),
      ).resolves.toMatchObject({ id: FILE_ID });
    }
  });

  it('returns 404 for strangers, expired grants, and revoked grants', async () => {
    const strangerPrisma = {
      file: { findUnique: vi.fn().mockResolvedValue(makeFile({ grants: [] })) },
    };
    const strangerService = new FileAuthorizationService(
      strangerPrisma as unknown as PrismaService,
    );
    await expect(
      strangerService.authorizeFileAccess(STRANGER_ID, FILE_ID, 'read_metadata'),
    ).rejects.toBeInstanceOf(NotFoundException);

    const expiredPrisma = {
      file: {
        findUnique: vi.fn().mockResolvedValue(
          makeFile({
            grants: [
              {
                permission: 'VIEW',
                expiresAt: new Date(Date.now() - 1000),
                revokedAt: null,
              },
            ],
          }),
        ),
      },
    };
    const expiredService = new FileAuthorizationService(
      expiredPrisma as unknown as PrismaService,
    );
    await expect(
      expiredService.authorizeFileAccess(GRANTEE_ID, FILE_ID, 'download'),
    ).rejects.toBeInstanceOf(NotFoundException);

    const revokedPrisma = {
      file: {
        findUnique: vi.fn().mockResolvedValue(
          makeFile({
            grants: [
              {
                permission: 'VIEW',
                expiresAt: null,
                revokedAt: new Date(),
              },
            ],
          }),
        ),
      },
    };
    const revokedService = new FileAuthorizationService(
      revokedPrisma as unknown as PrismaService,
    );
    await expect(
      revokedService.authorizeFileAccess(GRANTEE_ID, FILE_ID, 'download'),
    ).rejects.toBeInstanceOf(NotFoundException);
  });

  it('returns 404 for inactive owners and non-AVAILABLE files', async () => {
    const inactiveOwnerPrisma = {
      file: {
        findUnique: vi.fn().mockResolvedValue(
          makeFile({
            owner: { isActive: false },
            grants: [{ permission: 'VIEW', expiresAt: null, revokedAt: null }],
          }),
        ),
      },
    };
    const inactiveService = new FileAuthorizationService(
      inactiveOwnerPrisma as unknown as PrismaService,
    );
    await expect(
      inactiveService.authorizeFileAccess(GRANTEE_ID, FILE_ID, 'download'),
    ).rejects.toBeInstanceOf(NotFoundException);

    for (const status of ['PENDING', 'FAILED', 'DELETED']) {
      const prisma = {
        file: { findUnique: vi.fn().mockResolvedValue(makeFile({ status })) },
      };
      const service = new FileAuthorizationService(
        prisma as unknown as PrismaService,
      );
      await expect(
        service.authorizeFileAccess(OWNER_ID, FILE_ID, 'download'),
      ).rejects.toBeInstanceOf(NotFoundException);
    }
  });
});
