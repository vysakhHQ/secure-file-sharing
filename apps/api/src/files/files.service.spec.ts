import {
  BadRequestException,
  ConflictException,
  ForbiddenException,
  NotFoundException,
  UnprocessableEntityException,
} from '@nestjs/common';
import { describe, expect, it, vi } from 'vitest';
import type { AuditService } from '../audit/audit.service.js';
import type { PrismaService } from '../prisma/prisma.service.js';
import type { S3Service } from '../s3/s3.service.js';
import type { FileAuthorizationService } from './file-authorization.service.js';
import { FilesService } from './files.service.js';

const FILE_ID = '11111111-1111-4111-8111-111111111111';
const OWNER_ID = '22222222-2222-4222-8222-222222222222';
const OTHER_ID = '33333333-3333-4333-8333-333333333333';

function makeFileRecord(overrides: Record<string, unknown> = {}) {
  return {
    id: FILE_ID,
    ownerId: OWNER_ID,
    originalName: 'report.pdf',
    storageKey: 'uploads/abcdef',
    declaredMimeType: 'application/pdf',
    mimeType: 'application/pdf',
    sizeBytes: BigInt(10),
    checksumSha256: null,
    status: 'PENDING',
    failureReason: null,
    completedAt: null,
    createdAt: new Date('2026-12-25T00:00:00.000Z'),
    updatedAt: new Date('2026-12-25T00:00:00.000Z'),
    deletedAt: null,
    ...overrides,
  };
}

function makeMocks() {
  return {
    prisma: {
      file: {
        findMany: vi.fn(),
        findUnique: vi.fn(),
        findUniqueOrThrow: vi.fn(),
        create: vi.fn(),
        updateMany: vi.fn(),
      },
    },
    s3: {
      createPresignedPutUrl: vi.fn(),
      createPresignedGetUrl: vi.fn(),
      headObject: vi.fn(),
      getObjectBytes: vi.fn(),
      withObjectStream: vi.fn(),
      deleteObject: vi.fn().mockResolvedValue(undefined),
    },
    authz: {
      authorizeFileAccess: vi.fn(),
    },
    audit: {
      record: vi.fn().mockResolvedValue(undefined),
      recordFailure: vi.fn().mockResolvedValue(undefined),
    },
  };
}

function makeService(mocks: ReturnType<typeof makeMocks>): FilesService {
  return new FilesService(
    mocks.prisma as unknown as PrismaService,
    mocks.s3 as unknown as S3Service,
    mocks.authz as unknown as FileAuthorizationService,
    mocks.audit as unknown as AuditService,
  );
}

describe('FilesService', () => {
  it('initiates a PENDING upload with a random object key and 120s presigned URL', async () => {
    const mocks = makeMocks();
    const { prisma, s3 } = mocks;
    const expiresAt = new Date(Date.now() + 120_000);
    s3.createPresignedPutUrl.mockResolvedValue({
      uploadUrl: 'https://s3.example/presigned',
      uploadHeaders: {
        'Content-Type': 'application/pdf',
        'If-None-Match': '*',
        'x-amz-server-side-encryption': 'AES256',
      },
      expiresAt,
      expiresInSeconds: 120,
    });
    prisma.file.create.mockResolvedValue({ id: FILE_ID });

    const service = makeService(mocks);

    const res = await service.initiateUpload(OWNER_ID, {
      originalName: 'my-secret-report.pdf',
      contentType: 'application/pdf',
      sizeBytes: 1024,
    });

    const createdData = prisma.file.create.mock.calls[0]?.[0]?.data;
    expect(createdData.status).toBe('PENDING');
    expect(createdData.storageKey).toMatch(/^uploads\/[0-9a-f]{64}$/);
    expect(createdData.storageKey).not.toContain('secret');
    expect(res.fileId).toBe(FILE_ID);
    expect(res.expiresInSeconds).toBe(120);
    expect(res.uploadHeaders['x-amz-server-side-encryption']).toBe('AES256');
  });

  it('keeps file non-AVAILABLE when S3 object is missing', async () => {
    const mocks = makeMocks();
    const { prisma, s3 } = mocks;
    prisma.file.findUnique.mockResolvedValue(makeFileRecord());
    s3.headObject.mockResolvedValue(null);

    const service = makeService(mocks);

    await expect(service.completeUpload(OWNER_ID, FILE_ID)).rejects.toBeInstanceOf(
      BadRequestException,
    );
    expect(prisma.file.updateMany).not.toHaveBeenCalled();
  });

  it('deletes object and marks FAILED when actual size mismatches declared size', async () => {
    const mocks = makeMocks();
    const { prisma, s3 } = mocks;
    prisma.file.findUnique.mockResolvedValue(makeFileRecord({ sizeBytes: BigInt(100) }));
    s3.headObject.mockResolvedValue({ contentLength: 200, contentType: 'application/pdf' });

    const service = makeService(mocks);

    await expect(service.completeUpload(OWNER_ID, FILE_ID)).rejects.toBeInstanceOf(
      UnprocessableEntityException,
    );
    expect(s3.deleteObject).toHaveBeenCalledWith('uploads/abcdef');
    expect(prisma.file.updateMany).toHaveBeenCalledWith({
      where: { id: FILE_ID, status: 'PENDING' },
      data: { status: 'FAILED', failureReason: 'size_mismatch' },
    });
  });

  it('deletes object and marks FAILED on MIME spoofing (PNG bytes declared as PDF)', async () => {
    const mocks = makeMocks();
    const { prisma, s3 } = mocks;
    prisma.file.findUnique.mockResolvedValue(
      makeFileRecord({ declaredMimeType: 'application/pdf', sizeBytes: BigInt(9) }),
    );
    s3.headObject.mockResolvedValue({ contentLength: 9, contentType: 'application/pdf' });
    s3.getObjectBytes.mockResolvedValue(
      Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0x00]),
    );

    const service = makeService(mocks);

    await expect(service.completeUpload(OWNER_ID, FILE_ID)).rejects.toBeInstanceOf(
      UnprocessableEntityException,
    );
    expect(s3.deleteObject).toHaveBeenCalledWith('uploads/abcdef');
    expect(prisma.file.updateMany).toHaveBeenCalledWith({
      where: { id: FILE_ID, status: 'PENDING' },
      data: { status: 'FAILED', failureReason: 'mime_type_mismatch' },
    });
  });

  it('returns existing summary safely on repeated completion of an AVAILABLE file', async () => {
    const mocks = makeMocks();
    const { prisma, s3 } = mocks;
    prisma.file.findUnique.mockResolvedValue(
      makeFileRecord({
        status: 'AVAILABLE',
        completedAt: new Date('2026-12-25T00:05:00.000Z'),
      }),
    );

    const service = makeService(mocks);

    const result = await service.completeUpload(OWNER_ID, FILE_ID);
    expect(result.status).toBe('AVAILABLE');
    expect(s3.headObject).not.toHaveBeenCalled();
  });

  it('rejects another user completing or cancelling someone else’s upload', async () => {
    const mocks = makeMocks();
    const { prisma, s3 } = mocks;
    prisma.file.findUnique.mockResolvedValue(makeFileRecord());

    const service = makeService(mocks);

    await expect(service.completeUpload(OTHER_ID, FILE_ID)).rejects.toBeInstanceOf(
      ForbiddenException,
    );
    await expect(
      service.cancelPendingUpload(OTHER_ID, FILE_ID),
    ).rejects.toBeInstanceOf(ForbiddenException);
    expect(s3.deleteObject).not.toHaveBeenCalled();
  });

  it('rejects cancelling an AVAILABLE file', async () => {
    const mocks = makeMocks();
    const { prisma, s3 } = mocks;
    prisma.file.findUnique.mockResolvedValue(makeFileRecord({ status: 'AVAILABLE' }));

    const service = makeService(mocks);

    await expect(
      service.cancelPendingUpload(OWNER_ID, FILE_ID),
    ).rejects.toBeInstanceOf(ConflictException);
    expect(s3.deleteObject).not.toHaveBeenCalled();
  });

  it('streams full text/plain content and deletes/marks FAILED when invalid bytes appear after 64 KiB', async () => {
    const mocks = makeMocks();
    const { prisma, s3 } = mocks;
    const badContent = Buffer.concat([
      Buffer.alloc(70_000, 0x61),
      Buffer.from([0x00]),
    ]);
    prisma.file.findUnique.mockResolvedValue(
      makeFileRecord({
        originalName: 'notes.txt',
        declaredMimeType: 'text/plain',
        mimeType: 'text/plain',
        sizeBytes: BigInt(badContent.length),
      }),
    );
    s3.headObject.mockResolvedValue({
      contentLength: badContent.length,
      contentType: 'text/plain',
    });
    s3.withObjectStream.mockImplementation(
      async (_key: string, handler: (s: AsyncIterable<Uint8Array>) => Promise<unknown>) =>
        handler(
          (async function* () {
            yield badContent.subarray(0, 32_768);
            yield badContent.subarray(32_768, 65_536);
            yield badContent.subarray(65_536);
          })(),
        ),
    );

    const service = makeService(mocks);

    await expect(service.completeUpload(OWNER_ID, FILE_ID)).rejects.toBeInstanceOf(
      UnprocessableEntityException,
    );
    expect(s3.withObjectStream).toHaveBeenCalledWith('uploads/abcdef', expect.any(Function));
    expect(s3.getObjectBytes).not.toHaveBeenCalled();
    expect(s3.deleteObject).toHaveBeenCalledWith('uploads/abcdef');
    expect(prisma.file.updateMany).toHaveBeenCalledWith({
      where: { id: FILE_ID, status: 'PENDING' },
      data: { status: 'FAILED', failureReason: 'invalid_file_signature' },
    });
  });

  it('does not generate a download URL when S3 object is missing', async () => {
    const mocks = makeMocks();
    mocks.authz.authorizeFileAccess.mockResolvedValue(
      makeFileRecord({ status: 'AVAILABLE' }),
    );
    mocks.s3.headObject.mockResolvedValue(null);

    const service = makeService(mocks);
    await expect(
      service.createDownloadUrl(OWNER_ID, FILE_ID),
    ).rejects.toBeInstanceOf(NotFoundException);
    expect(mocks.s3.createPresignedGetUrl).not.toHaveBeenCalled();
  });

  it('returns safe metadata without internal storageKey', async () => {
    const mocks = makeMocks();
    mocks.authz.authorizeFileAccess.mockResolvedValue(
      makeFileRecord({ status: 'AVAILABLE' }),
    );

    const service = makeService(mocks);
    const metadata = await service.getFileMetadata(OWNER_ID, FILE_ID);
    expect(metadata).toEqual({
      id: FILE_ID,
      originalName: 'report.pdf',
      mimeType: 'application/pdf',
      sizeBytes: 10,
      status: 'AVAILABLE',
      createdAt: '2026-12-25T00:00:00.000Z',
      completedAt: null,
    });
    expect(metadata).not.toHaveProperty('storageKey');
  });
});
