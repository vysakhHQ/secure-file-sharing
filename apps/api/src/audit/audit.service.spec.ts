import { BadRequestException } from '@nestjs/common';
import { AUDIT_ACTIONS } from '@secureshare/shared';
import { describe, expect, it, vi } from 'vitest';
import type { PrismaService } from '../prisma/prisma.service.js';
import { AuditService, sanitizeAuditMetadata } from './audit.service.js';

describe('AuditService', () => {
  it('strips sensitive keys and caps metadata values and count', () => {
    const cleaned = sanitizeAuditMetadata({
      provider: 'google',
      reason: 'invalid_token',
      sizeBytes: 123,
      ok: true,
      password: 'secret',
      accessToken: 'raw-access',
      csrfToken: 'raw-csrf',
      shareUrl: 'https://app/share/abc',
      downloadUrl: 'https://s3/presigned',
      storageKey: 'uploads/123',
      authorization: 'Bearer xyz',
      cookie: 'session=abc',
      codeVerifier: 'pkce',
      nonce: 'n1',
      state: 's1',
      longText: 'x'.repeat(300),
    });

    expect(cleaned).toEqual({
      provider: 'google',
      reason: 'invalid_token',
      sizeBytes: 123,
      ok: true,
      longText: 'x'.repeat(200),
    });
  });

  it('propagates DB failure on record() so callers never falsely claim audited success', async () => {
    const prisma = {
      auditLog: {
        create: vi.fn().mockRejectedValue(new Error('DB write failed')),
      },
    };
    const service = new AuditService(prisma as unknown as PrismaService);

    await expect(
      service.record({
        actorId: 'u1',
        action: AUDIT_ACTIONS.shareCreated,
        outcome: 'SUCCESS',
        targetType: 'share_link',
      }),
    ).rejects.toThrow('DB write failed');
  });

  it('swallows DB failure on recordFailure() so original security error is preserved', async () => {
    const prisma = {
      auditLog: {
        create: vi.fn().mockRejectedValue(new Error('DB write failed')),
      },
    };
    const service = new AuditService(prisma as unknown as PrismaService);

    await expect(
      service.recordFailure({
        actorId: null,
        action: AUDIT_ACTIONS.authLoginFailed,
        outcome: 'FAILURE',
        targetType: 'auth',
      }),
    ).resolves.toBeUndefined();
  });

  it('validates pagination, maximum limit, action, and outcome filters', async () => {
    const prisma = {
      $transaction: vi.fn().mockResolvedValue([0, []]),
      auditLog: {
        count: vi.fn(),
        findMany: vi.fn(),
      },
    };
    const service = new AuditService(prisma as unknown as PrismaService);

    await expect(
      service.listForActor('u1', { limit: '101' }),
    ).rejects.toBeInstanceOf(BadRequestException);
    await expect(
      service.listForActor('u1', { limit: '0' }),
    ).rejects.toBeInstanceOf(BadRequestException);
    await expect(
      service.listForActor('u1', { page: '-1' }),
    ).rejects.toBeInstanceOf(BadRequestException);
    await expect(
      service.listForActor('u1', { action: 'not.a.real.action' }),
    ).rejects.toBeInstanceOf(BadRequestException);
    await expect(
      service.listForActor('u1', { outcome: 'MAYBE' }),
    ).rejects.toBeInstanceOf(BadRequestException);

    const res = await service.listForActor('u1', {
      page: '1',
      limit: '20',
      action: AUDIT_ACTIONS.fileDownloadAuthorized,
      outcome: 'SUCCESS',
    });
    expect(res.pagination).toEqual({
      page: 1,
      limit: 20,
      total: 0,
      totalPages: 0,
    });
  });
});
