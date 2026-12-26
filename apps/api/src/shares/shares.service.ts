import {
  BadRequestException,
  GoneException,
  Inject,
  Injectable,
  NotFoundException,
} from '@nestjs/common';
import {
  AUDIT_ACTIONS,
  SHARE_DEFAULT_TTL_SECONDS,
  SHARE_MAX_TTL_SECONDS,
  SHARE_MIN_TTL_SECONDS,
  type CreateShareLinkResponse,
  type PublicShareDownloadResponse,
  type PublicShareMetadataResponse,
  type ShareLinkStatusDto,
  type ShareLinkSummary,
} from '@secureshare/shared';
import { AuditService } from '../audit/audit.service.js';
import { generateOpaqueToken, sha256Hex } from '../auth/crypto.util.js';
import type { ClientContext } from '../common/request-context.util.js';
import { AUTH_CONFIG, type AuthConfig } from '../config/auth.config.js';
import { isValidUuid } from '../files/file-validation.js';
import type { ShareLink } from '../generated/prisma/client.js';
import { PrismaService } from '../prisma/prisma.service.js';
import { S3Service } from '../s3/s3.service.js';

const SHARE_TOKEN_REGEX = /^[A-Za-z0-9_-]{43}$/;

export function isValidShareToken(token: string): boolean {
  return SHARE_TOKEN_REGEX.test(token);
}

function computeShareStatus(link: ShareLink, nowMs: number): ShareLinkStatusDto {
  if (link.revokedAt !== null) {
    return 'REVOKED';
  }
  if (link.expiresAt !== null && link.expiresAt.getTime() <= nowMs) {
    return 'EXPIRED';
  }
  return 'ACTIVE';
}

export function toShareLinkSummary(
  link: ShareLink,
  nowMs = Date.now(),
): ShareLinkSummary {
  return {
    id: link.id,
    fileId: link.fileId,
    status: computeShareStatus(link, nowMs),
    createdAt: link.createdAt.toISOString(),
    expiresAt: link.expiresAt ? link.expiresAt.toISOString() : null,
    revokedAt: link.revokedAt ? link.revokedAt.toISOString() : null,
  };
}

function parseExpiration(rawBody: unknown, nowMs: number): Date {
  if (rawBody === undefined || rawBody === null) {
    return new Date(nowMs + SHARE_DEFAULT_TTL_SECONDS * 1000);
  }
  if (typeof rawBody !== 'object' || Array.isArray(rawBody)) {
    throw new BadRequestException('Request body must be a JSON object.');
  }

  const record = rawBody as Record<string, unknown>;
  const hasDuration =
    record.expiresInSeconds !== undefined && record.expiresInSeconds !== null;
  const hasTimestamp =
    record.expiresAt !== undefined && record.expiresAt !== null;

  if (hasDuration && hasTimestamp) {
    throw new BadRequestException(
      'Provide either expiresInSeconds or expiresAt, not both.',
    );
  }

  if (!hasDuration && !hasTimestamp) {
    return new Date(nowMs + SHARE_DEFAULT_TTL_SECONDS * 1000);
  }

  if (hasDuration) {
    if (
      typeof record.expiresInSeconds !== 'number' ||
      !Number.isSafeInteger(record.expiresInSeconds)
    ) {
      throw new BadRequestException(
        'expiresInSeconds must be an integer number of seconds.',
      );
    }
    if (
      record.expiresInSeconds < SHARE_MIN_TTL_SECONDS ||
      record.expiresInSeconds > SHARE_MAX_TTL_SECONDS
    ) {
      throw new BadRequestException(
        `Expiration must be between ${SHARE_MIN_TTL_SECONDS} seconds (1 hour) and ${SHARE_MAX_TTL_SECONDS} seconds (30 days).`,
      );
    }
    return new Date(nowMs + record.expiresInSeconds * 1000);
  }

  if (typeof record.expiresAt !== 'string') {
    throw new BadRequestException('expiresAt must be an ISO-8601 timestamp string.');
  }
  const parsedMs = Date.parse(record.expiresAt);
  if (Number.isNaN(parsedMs)) {
    throw new BadRequestException('expiresAt must be a valid ISO-8601 timestamp.');
  }
  const minMs = nowMs + SHARE_MIN_TTL_SECONDS * 1000;
  const maxMs = nowMs + SHARE_MAX_TTL_SECONDS * 1000;
  if (parsedMs < minMs || parsedMs > maxMs) {
    throw new BadRequestException(
      'Expiration timestamp must be between 1 hour and 30 days from now.',
    );
  }
  return new Date(parsedMs);
}

@Injectable()
export class SharesService {
  constructor(
    private readonly prisma: PrismaService,
    private readonly s3: S3Service,
    @Inject(AUTH_CONFIG) private readonly authConfig: AuthConfig,
    private readonly audit: AuditService,
  ) {}

  async createShareLink(
    ownerId: string,
    fileId: string,
    rawBody: unknown,
    client?: ClientContext,
  ): Promise<CreateShareLinkResponse> {
    if (!isValidUuid(fileId)) {
      throw new BadRequestException('Invalid file ID.');
    }

    const file = await this.prisma.file.findUnique({
      where: { id: fileId },
      include: {
        owner: { select: { isActive: true } },
      },
    });

    if (!file || !file.owner.isActive || file.ownerId !== ownerId) {
      await this.audit.recordFailure({
        actorId: ownerId,
        fileId: null,
        action: AUDIT_ACTIONS.fileAccessDenied,
        outcome: 'FAILURE',
        targetType: 'file',
        targetId: fileId,
        client,
        metadata: { operation: 'share_create', reason: 'denied_or_unavailable' },
      });
      throw new NotFoundException('File not found.');
    }

    if (file.status !== 'AVAILABLE') {
      throw new BadRequestException('Only available files can be shared.');
    }

    const nowMs = Date.now();
    const expiresAt = parseExpiration(rawBody, nowMs);
    const rawToken = generateOpaqueToken(32);
    const tokenHash = sha256Hex(rawToken);

    const created = await this.prisma.shareLink.create({
      data: {
        fileId: file.id,
        createdById: ownerId,
        tokenHash,
        permission: 'VIEW',
        expiresAt,
      },
    });

    await this.audit.record({
      actorId: ownerId,
      fileId: file.id,
      action: AUDIT_ACTIONS.shareCreated,
      outcome: 'SUCCESS',
      targetType: 'share_link',
      targetId: created.id,
      client,
      metadata: {
        expiresAt: expiresAt.toISOString(),
      },
    });

    const shareUrl = `${this.authConfig.webOrigin}/share/${rawToken}`;

    return {
      share: toShareLinkSummary(created, nowMs),
      shareUrl,
    };
  }

  async listShareLinks(
    ownerId: string,
    fileId: string,
    client?: ClientContext,
  ): Promise<ShareLinkSummary[]> {
    await this.assertOwnedFile(ownerId, fileId, 'share_list', client);

    const links = await this.prisma.shareLink.findMany({
      where: { fileId },
      orderBy: { createdAt: 'desc' },
    });
    const nowMs = Date.now();
    return links.map((link) => toShareLinkSummary(link, nowMs));
  }

  async revokeShareLink(
    ownerId: string,
    fileId: string,
    shareId: string,
    client?: ClientContext,
  ): Promise<ShareLinkSummary> {
    await this.assertOwnedFile(ownerId, fileId, 'share_revoke', client);

    if (!isValidUuid(shareId)) {
      throw new BadRequestException('Invalid share ID.');
    }

    const existing = await this.prisma.shareLink.findFirst({
      where: { id: shareId, fileId },
    });

    if (!existing) {
      throw new NotFoundException('Share link not found.');
    }

    if (existing.revokedAt !== null) {
      return toShareLinkSummary(existing);
    }

    await this.prisma.shareLink.updateMany({
      where: { id: existing.id, fileId, revokedAt: null },
      data: { revokedAt: new Date() },
    });

    const revoked = await this.prisma.shareLink.findUniqueOrThrow({
      where: { id: existing.id },
    });

    await this.audit.record({
      actorId: ownerId,
      fileId,
      action: AUDIT_ACTIONS.shareRevoked,
      outcome: 'SUCCESS',
      targetType: 'share_link',
      targetId: revoked.id,
      client,
    });

    return toShareLinkSummary(revoked);
  }

  async getPublicShareMetadata(
    rawToken: string,
    client?: ClientContext,
  ): Promise<PublicShareMetadataResponse> {
    const link = await this.resolveValidShare(rawToken, 'metadata', client);

    await this.audit.record({
      actorId: null,
      fileId: link.file.id,
      action: AUDIT_ACTIONS.shareAccessSucceeded,
      outcome: 'SUCCESS',
      targetType: 'share_link',
      targetId: link.id,
      client,
      metadata: {
        mimeType: link.file.mimeType,
        sizeBytes: Number(link.file.sizeBytes),
      },
    });

    return {
      file: {
        originalName: link.file.originalName,
        mimeType: link.file.mimeType,
        sizeBytes: Number(link.file.sizeBytes),
      },
      expiresAt: link.expiresAt ? link.expiresAt.toISOString() : null,
    };
  }

  async createPublicShareDownloadUrl(
    rawToken: string,
    client?: ClientContext,
  ): Promise<PublicShareDownloadResponse> {
    const link = await this.resolveValidShare(rawToken, 'download', client);

    const head = await this.s3.headObject(link.file.storageKey);
    if (!head) {
      await this.audit.recordFailure({
        actorId: null,
        fileId: link.file.id,
        action: AUDIT_ACTIONS.shareDownloadDenied,
        outcome: 'FAILURE',
        targetType: 'share_link',
        targetId: link.id,
        client,
        metadata: { reason: 'object_missing' },
      });
      throw new NotFoundException('Shared file content is unavailable.');
    }

    const presigned = await this.s3.createPresignedGetUrl({
      key: link.file.storageKey,
      originalName: link.file.originalName,
      contentType: link.file.mimeType,
    });

    await this.audit.record({
      actorId: null,
      fileId: link.file.id,
      action: AUDIT_ACTIONS.shareDownloadAuthorized,
      outcome: 'SUCCESS',
      targetType: 'share_link',
      targetId: link.id,
      client,
      metadata: {
        mimeType: link.file.mimeType,
        sizeBytes: Number(link.file.sizeBytes),
        expiresInSeconds: presigned.expiresInSeconds,
      },
    });

    return {
      originalName: link.file.originalName,
      mimeType: link.file.mimeType,
      sizeBytes: Number(link.file.sizeBytes),
      downloadUrl: presigned.downloadUrl,
      expiresAt: presigned.expiresAt.toISOString(),
      expiresInSeconds: presigned.expiresInSeconds,
    };
  }

  private async assertOwnedFile(
    ownerId: string,
    fileId: string,
    operation: string,
    client?: ClientContext,
  ): Promise<void> {
    if (!isValidUuid(fileId)) {
      throw new BadRequestException('Invalid file ID.');
    }

    const file = await this.prisma.file.findUnique({
      where: { id: fileId },
      select: {
        ownerId: true,
        owner: { select: { isActive: true } },
      },
    });

    if (!file || !file.owner.isActive || file.ownerId !== ownerId) {
      await this.audit.recordFailure({
        actorId: ownerId,
        fileId: null,
        action: AUDIT_ACTIONS.fileAccessDenied,
        outcome: 'FAILURE',
        targetType: 'file',
        targetId: fileId,
        client,
        metadata: { operation, reason: 'denied_or_unavailable' },
      });
      throw new NotFoundException('File not found.');
    }
  }

  private async resolveValidShare(
    rawToken: string,
    operation: 'metadata' | 'download',
    client?: ClientContext,
  ) {
    const deniedAction =
      operation === 'download'
        ? AUDIT_ACTIONS.shareDownloadDenied
        : AUDIT_ACTIONS.shareAccessDenied;

    if (!isValidShareToken(rawToken)) {
      await this.audit.recordFailure({
        actorId: null,
        fileId: null,
        action: deniedAction,
        outcome: 'FAILURE',
        targetType: 'share_link',
        client,
        metadata: { reason: 'malformed_token' },
      });
      throw new BadRequestException('Invalid share link token.');
    }

    const tokenHash = sha256Hex(rawToken);
    const link = await this.prisma.shareLink.findUnique({
      where: { tokenHash },
      include: {
        file: {
          include: {
            owner: { select: { isActive: true } },
          },
        },
      },
    });

    if (!link) {
      await this.audit.recordFailure({
        actorId: null,
        fileId: null,
        action: deniedAction,
        outcome: 'FAILURE',
        targetType: 'share_link',
        client,
        metadata: { reason: 'not_found' },
      });
      throw new NotFoundException('Share link not found.');
    }

    if (link.revokedAt !== null) {
      await this.audit.recordFailure({
        actorId: null,
        fileId: link.fileId,
        action: deniedAction,
        outcome: 'FAILURE',
        targetType: 'share_link',
        targetId: link.id,
        client,
        metadata: { reason: 'revoked' },
      });
      throw new GoneException('This share link has been revoked.');
    }

    if (link.expiresAt !== null && link.expiresAt.getTime() <= Date.now()) {
      await this.audit.recordFailure({
        actorId: null,
        fileId: link.fileId,
        action: deniedAction,
        outcome: 'FAILURE',
        targetType: 'share_link',
        targetId: link.id,
        client,
        metadata: { reason: 'expired' },
      });
      throw new GoneException('This share link has expired.');
    }

    if (!link.file.owner.isActive || link.file.status !== 'AVAILABLE') {
      await this.audit.recordFailure({
        actorId: null,
        fileId: link.fileId,
        action: deniedAction,
        outcome: 'FAILURE',
        targetType: 'share_link',
        targetId: link.id,
        client,
        metadata: { reason: 'unavailable' },
      });
      throw new NotFoundException('Shared file is no longer available.');
    }

    return link;
  }
}
