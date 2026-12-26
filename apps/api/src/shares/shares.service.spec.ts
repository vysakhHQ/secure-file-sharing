import {
  BadRequestException,
  GoneException,
  NotFoundException,
} from '@nestjs/common';
import { SHARE_DEFAULT_TTL_SECONDS } from '@secureshare/shared';
import { describe, expect, it, vi } from 'vitest';
import { sha256Hex } from '../auth/crypto.util.js';
import type { AuditService } from '../audit/audit.service.js';
import { loadAuthConfig } from '../config/auth.config.js';
import type { PrismaService } from '../prisma/prisma.service.js';
import type { S3Service } from '../s3/s3.service.js';
import { isValidShareToken, SharesService } from './shares.service.js';

const FILE_ID = '11111111-1111-4111-8111-111111111111';
const SHARE_ID = '22222222-2222-4222-8222-222222222222';
const OWNER_ID = '33333333-3333-4333-8333-333333333333';
const OTHER_ID = '44444444-4444-4444-8444-444444444444';
const VALID_TOKEN = 'A'.repeat(43);

function makeConfig() {
  return loadAuthConfig({
    NODE_ENV: 'test',
    WEB_ORIGIN: 'https://secureshare.example',
  });
}

function makeFile(overrides: Record<string, unknown> = {}) {
  return {
    id: FILE_ID,
    ownerId: OWNER_ID,
    originalName: 'report.pdf',
    storageKey: 'uploads/secret-key',
    declaredMimeType: 'application/pdf',
    mimeType: 'application/pdf',
    sizeBytes: BigInt(100),
    status: 'AVAILABLE',
    owner: { isActive: true },
    ...overrides,
  };
}

function makeShare(overrides: Record<string, unknown> = {}) {
  return {
    id: SHARE_ID,
    fileId: FILE_ID,
    createdById: OWNER_ID,
    tokenHash: sha256Hex(VALID_TOKEN),
    permission: 'VIEW',
    passwordHash: null,
    maxDownloads: null,
    downloadCount: 0,
    expiresAt: new Date(Date.now() + SHARE_DEFAULT_TTL_SECONDS * 1000),
    revokedAt: null,
    createdAt: new Date('2026-12-25T00:00:00.000Z'),
    file: makeFile(),
    ...overrides,
  };
}

function makeMocks() {
  return {
    prisma: {
      file: { findUnique: vi.fn() },
      shareLink: {
        create: vi.fn(),
        findMany: vi.fn(),
        findFirst: vi.fn(),
        findUnique: vi.fn(),
        findUniqueOrThrow: vi.fn(),
        updateMany: vi.fn(),
      },
    },
    s3: {
      headObject: vi.fn(),
      createPresignedGetUrl: vi.fn(),
    },
    audit: {
      record: vi.fn().mockResolvedValue(undefined),
      recordFailure: vi.fn().mockResolvedValue(undefined),
    },
  };
}

function makeService(mocks: ReturnType<typeof makeMocks>): SharesService {
  return new SharesService(
    mocks.prisma as unknown as PrismaService,
    mocks.s3 as unknown as S3Service,
    makeConfig(),
    mocks.audit as unknown as AuditService,
  );
}

describe('SharesService', () => {
  it('validates share token format strictly', () => {
    expect(isValidShareToken(VALID_TOKEN)).toBe(true);
    expect(isValidShareToken('short')).toBe(false);
    expect(isValidShareToken('A'.repeat(44))).toBe(false);
    expect(isValidShareToken(`${'A'.repeat(42)}$`)).toBe(false);
  });

  it('creates unique 256-bit tokens, stores only SHA-256 hashes, and uses configured WEB_ORIGIN', async () => {
    const mocks = makeMocks();
    const { prisma } = mocks;
    prisma.file.findUnique.mockResolvedValue(makeFile());
    prisma.shareLink.create.mockImplementation(async ({ data }) => ({
      ...makeShare(),
      tokenHash: data.tokenHash,
      expiresAt: data.expiresAt,
    }));

    const service = makeService(mocks);

    const r1 = await service.createShareLink(OWNER_ID, FILE_ID, {});
    const r2 = await service.createShareLink(OWNER_ID, FILE_ID, {
      expiresInSeconds: 3600,
    });

    const token1 = r1.shareUrl.split('/share/')[1] ?? '';
    const token2 = r2.shareUrl.split('/share/')[1] ?? '';
    expect(r1.shareUrl.startsWith('https://secureshare.example/share/')).toBe(
      true,
    );
    expect(token1).toMatch(/^[A-Za-z0-9_-]{43}$/);
    expect(token2).toMatch(/^[A-Za-z0-9_-]{43}$/);
    expect(token1).not.toBe(token2);

    const savedHash = prisma.shareLink.create.mock.calls[0]?.[0]?.data?.tokenHash;
    expect(savedHash).toBe(sha256Hex(token1));
    expect(savedHash).not.toBe(token1);
    expect(r1.share).not.toHaveProperty('tokenHash');
  });

  it('rejects invalid expirations, non-AVAILABLE files, and non-owners', async () => {
    const mocks = makeMocks();
    const { prisma } = mocks;
    const service = makeService(mocks);

    prisma.file.findUnique.mockResolvedValue(makeFile());
    for (const badBody of [
      { expiresInSeconds: 3599 },
      { expiresInSeconds: 2592001 },
      { expiresInSeconds: 100.5 },
      { expiresInSeconds: 3600, expiresAt: new Date(Date.now() + 7200_000).toISOString() },
      { expiresAt: 'not-a-date' },
      { expiresAt: new Date(Date.now() + 60_000).toISOString() },
      { expiresAt: new Date(Date.now() + 40 * 86400_000).toISOString() },
    ]) {
      await expect(
        service.createShareLink(OWNER_ID, FILE_ID, badBody),
      ).rejects.toBeInstanceOf(BadRequestException);
    }

    for (const status of ['PENDING', 'FAILED', 'DELETED']) {
      prisma.file.findUnique.mockResolvedValue(makeFile({ status }));
      await expect(
        service.createShareLink(OWNER_ID, FILE_ID, {}),
      ).rejects.toBeInstanceOf(BadRequestException);
    }

    prisma.file.findUnique.mockResolvedValue(makeFile());
    await expect(
      service.createShareLink(OTHER_ID, FILE_ID, {}),
    ).rejects.toBeInstanceOf(NotFoundException);
    await expect(
      service.listShareLinks(OTHER_ID, FILE_ID),
    ).rejects.toBeInstanceOf(NotFoundException);
    await expect(
      service.revokeShareLink(OTHER_ID, FILE_ID, SHARE_ID),
    ).rejects.toBeInstanceOf(NotFoundException);
  });

  it('rejects malformed, unknown, expired, revoked, inactive-owner, and non-AVAILABLE shares', async () => {
    const mocks = makeMocks();
    const { prisma } = mocks;
    const service = makeService(mocks);

    await expect(service.getPublicShareMetadata('bad')).rejects.toBeInstanceOf(
      BadRequestException,
    );

    prisma.shareLink.findUnique.mockResolvedValueOnce(null);
    await expect(
      service.getPublicShareMetadata(VALID_TOKEN),
    ).rejects.toBeInstanceOf(NotFoundException);

    prisma.shareLink.findUnique.mockResolvedValueOnce(
      makeShare({ revokedAt: new Date() }),
    );
    await expect(
      service.getPublicShareMetadata(VALID_TOKEN),
    ).rejects.toBeInstanceOf(GoneException);

    prisma.shareLink.findUnique.mockResolvedValueOnce(
      makeShare({ expiresAt: new Date(Date.now() - 1000) }),
    );
    await expect(
      service.getPublicShareMetadata(VALID_TOKEN),
    ).rejects.toBeInstanceOf(GoneException);

    prisma.shareLink.findUnique.mockResolvedValueOnce(
      makeShare({ file: makeFile({ owner: { isActive: false } }) }),
    );
    await expect(
      service.getPublicShareMetadata(VALID_TOKEN),
    ).rejects.toBeInstanceOf(NotFoundException);

    prisma.shareLink.findUnique.mockResolvedValueOnce(
      makeShare({ file: makeFile({ status: 'DELETED' }) }),
    );
    await expect(
      service.getPublicShareMetadata(VALID_TOKEN),
    ).rejects.toBeInstanceOf(NotFoundException);
  });

  it('does not issue download URL when S3 object is missing and keeps revocation idempotent', async () => {
    const mocks = makeMocks();
    const { prisma, s3 } = mocks;
    const service = makeService(mocks);

    prisma.shareLink.findUnique.mockResolvedValue(makeShare());
    s3.headObject.mockResolvedValue(null);
    await expect(
      service.createPublicShareDownloadUrl(VALID_TOKEN),
    ).rejects.toBeInstanceOf(NotFoundException);
    expect(s3.createPresignedGetUrl).not.toHaveBeenCalled();

    prisma.file.findUnique.mockResolvedValue(makeFile());
    const revokedAt = new Date('2026-12-25T01:00:00.000Z');
    prisma.shareLink.findFirst.mockResolvedValue(makeShare({ revokedAt }));
    const res = await service.revokeShareLink(OWNER_ID, FILE_ID, SHARE_ID);
    expect(res.status).toBe('REVOKED');
    expect(res.revokedAt).toBe(revokedAt.toISOString());
    expect(prisma.shareLink.updateMany).not.toHaveBeenCalled();
  });
});
