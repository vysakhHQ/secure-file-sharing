import { BadRequestException, Injectable, Logger } from '@nestjs/common';
import {
  AUDIT_DEFAULT_PAGE_SIZE,
  AUDIT_MAX_PAGE_SIZE,
  isAuditAction,
  type AuditAction,
  type AuditLogItem,
  type AuditOutcomeDto,
  type ListAuditLogsResponse,
} from '@secureshare/shared';
import type { ClientContext } from '../common/request-context.util.js';
import type { AuditLog, Prisma } from '../generated/prisma/client.js';
import { PrismaService } from '../prisma/prisma.service.js';

export type AuditPrimitive = string | number | boolean | null;
export type AuditMetadata = Record<string, AuditPrimitive>;

export interface RecordAuditEventInput {
  actorId?: string | null;
  fileId?: string | null;
  action: AuditAction;
  outcome: AuditOutcomeDto;
  targetType: string;
  targetId?: string | null;
  client?: ClientContext;
  metadata?: Record<string, unknown>;
}

const FORBIDDEN_METADATA_KEY_PARTS = [
  'password',
  'secret',
  'token',
  'authorization',
  'cookie',
  'csrf',
  'credential',
  'presigned',
  'uploadurl',
  'downloadurl',
  'shareurl',
  'storagekey',
  'codeverifier',
  'code_verifier',
  'nonce',
  'state',
  'header',
  'body',
];

const MAX_METADATA_KEYS = 16;
const MAX_METADATA_STRING_LENGTH = 200;

export function sanitizeAuditMetadata(
  raw: Record<string, unknown> | undefined,
): AuditMetadata | null {
  if (!raw) {
    return null;
  }

  const sanitized: AuditMetadata = {};
  let count = 0;

  for (const [key, value] of Object.entries(raw)) {
    if (count >= MAX_METADATA_KEYS) {
      break;
    }
    const lowerKey = key.toLowerCase();
    if (FORBIDDEN_METADATA_KEY_PARTS.some((part) => lowerKey.includes(part))) {
      continue;
    }
    if (value === null) {
      sanitized[key] = null;
      count++;
    } else if (typeof value === 'boolean') {
      sanitized[key] = value;
      count++;
    } else if (typeof value === 'number' && Number.isFinite(value)) {
      sanitized[key] = value;
      count++;
    } else if (typeof value === 'string') {
      sanitized[key] = value.slice(0, MAX_METADATA_STRING_LENGTH);
      count++;
    }
  }

  return count > 0 ? sanitized : null;
}

function toAuditLogItem(row: AuditLog): AuditLogItem {
  const metadata =
    row.metadata !== null &&
    typeof row.metadata === 'object' &&
    !Array.isArray(row.metadata)
      ? sanitizeAuditMetadata(row.metadata as Record<string, unknown>)
      : null;

  return {
    id: row.id,
    action: row.action,
    outcome: row.outcome,
    targetType: row.targetType,
    targetId: row.targetId,
    fileId: row.fileId,
    ipAddress: row.ipAddress,
    userAgent: row.userAgent,
    metadata,
    createdAt: row.createdAt.toISOString(),
  };
}

function parseQueryInt(
  name: string,
  raw: unknown,
  defaultValue: number,
  min: number,
  max: number,
): number {
  if (raw === undefined || raw === '') {
    return defaultValue;
  }
  if (typeof raw !== 'string' || !/^\d+$/.test(raw)) {
    throw new BadRequestException(
      `${name} must be an integer between ${min} and ${max}.`,
    );
  }
  const value = Number(raw);
  if (!Number.isSafeInteger(value) || value < min || value > max) {
    throw new BadRequestException(
      `${name} must be an integer between ${min} and ${max}.`,
    );
  }
  return value;
}

@Injectable()
export class AuditService {
  private readonly logger = new Logger(AuditService.name);

  constructor(private readonly prisma: PrismaService) {}

  async record(entry: RecordAuditEventInput): Promise<void> {
    const metadata = sanitizeAuditMetadata(entry.metadata);
    await this.prisma.auditLog.create({
      data: {
        actorId: entry.actorId ?? null,
        fileId: entry.fileId ?? null,
        action: entry.action,
        outcome: entry.outcome,
        targetType: entry.targetType.slice(0, 64),
        targetId: entry.targetId ? entry.targetId.slice(0, 128) : null,
        ipAddress: entry.client?.ipAddress?.slice(0, 128) ?? null,
        userAgent: entry.client?.userAgent?.slice(0, 512) ?? null,
        metadata: (metadata ?? undefined) as Prisma.InputJsonValue | undefined,
      },
    });
  }

  /**
   * Used when logging a FAILURE outcome inside a catch block so the audit write
   * can never mask the original security error or turn a failed request into success.
   */
  async recordFailure(entry: RecordAuditEventInput): Promise<void> {
    try {
      await this.record({ ...entry, outcome: 'FAILURE' });
    } catch {
      this.logger.warn(
        `Failed to persist audit event ${entry.action} for targetType=${entry.targetType}`,
      );
    }
  }

  async listForActor(
    actorId: string,
    rawQuery: Record<string, unknown>,
  ): Promise<ListAuditLogsResponse> {
    const page = parseQueryInt('page', rawQuery.page, 1, 1, 10000);
    const limit = parseQueryInt(
      'limit',
      rawQuery.limit,
      AUDIT_DEFAULT_PAGE_SIZE,
      1,
      AUDIT_MAX_PAGE_SIZE,
    );

    let actionFilter: AuditAction | undefined;
    if (rawQuery.action !== undefined && rawQuery.action !== '') {
      if (
        typeof rawQuery.action !== 'string' ||
        !isAuditAction(rawQuery.action)
      ) {
        throw new BadRequestException('Invalid audit action filter.');
      }
      actionFilter = rawQuery.action;
    }

    let outcomeFilter: AuditOutcomeDto | undefined;
    if (rawQuery.outcome !== undefined && rawQuery.outcome !== '') {
      if (rawQuery.outcome !== 'SUCCESS' && rawQuery.outcome !== 'FAILURE') {
        throw new BadRequestException(
          'outcome must be "SUCCESS" or "FAILURE".',
        );
      }
      outcomeFilter = rawQuery.outcome;
    }

    const where: Prisma.AuditLogWhereInput = {
      actorId,
      ...(actionFilter ? { action: actionFilter } : {}),
      ...(outcomeFilter ? { outcome: outcomeFilter } : {}),
    };

    const [total, rows] = await this.prisma.$transaction([
      this.prisma.auditLog.count({ where }),
      this.prisma.auditLog.findMany({
        where,
        orderBy: [{ createdAt: 'desc' }, { id: 'desc' }],
        skip: (page - 1) * limit,
        take: limit,
      }),
    ]);

    return {
      logs: rows.map(toAuditLogItem),
      pagination: {
        page,
        limit,
        total,
        totalPages: total === 0 ? 0 : Math.ceil(total / limit),
      },
    };
  }
}
