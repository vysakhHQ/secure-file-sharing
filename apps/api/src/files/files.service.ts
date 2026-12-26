import {
  BadRequestException,
  ConflictException,
  ForbiddenException,
  Injectable,
  NotFoundException,
  UnprocessableEntityException,
} from '@nestjs/common';
import {
  AUDIT_ACTIONS,
  MAX_UPLOAD_SIZE_BYTES,
  type CancelUploadResponse,
  type DownloadUrlResponse,
  type FileSummary,
  type InitiateUploadResponse,
} from '@secureshare/shared';
import { AuditService } from '../audit/audit.service.js';
import type { ClientContext } from '../common/request-context.util.js';
import type { File as FileRecord } from '../generated/prisma/client.js';
import { PrismaService } from '../prisma/prisma.service.js';
import { S3Service } from '../s3/s3.service.js';
import { FileAuthorizationService } from './file-authorization.service.js';
import {
  detectMimeTypeFromBytes,
  generateStorageKey,
  INSPECTION_SAMPLE_BYTES,
  isValidUuid,
  validateInitiateUploadInput,
  validatePlainTextStream,
} from './file-validation.js';

export function toFileSummary(file: FileRecord): FileSummary {
  return {
    id: file.id,
    originalName: file.originalName,
    mimeType: file.mimeType,
    sizeBytes: Number(file.sizeBytes),
    status: file.status,
    createdAt: file.createdAt.toISOString(),
    completedAt: file.completedAt ? file.completedAt.toISOString() : null,
  };
}

@Injectable()
export class FilesService {
  constructor(
    private readonly prisma: PrismaService,
    private readonly s3: S3Service,
    private readonly authorization: FileAuthorizationService,
    private readonly audit: AuditService,
  ) {}

  async listAvailableFiles(ownerId: string): Promise<FileSummary[]> {
    const files = await this.prisma.file.findMany({
      where: {
        ownerId,
        status: 'AVAILABLE',
      },
      orderBy: { createdAt: 'desc' },
    });
    return files.map(toFileSummary);
  }

  async getFileMetadata(
    userId: string,
    fileId: string,
    client?: ClientContext,
  ): Promise<FileSummary> {
    let file: FileRecord;
    try {
      file = await this.authorization.authorizeFileAccess(
        userId,
        fileId,
        'read_metadata',
      );
    } catch (error: unknown) {
      if (error instanceof NotFoundException) {
        await this.audit.recordFailure({
          actorId: userId,
          fileId: null,
          action: AUDIT_ACTIONS.fileAccessDenied,
          outcome: 'FAILURE',
          targetType: 'file',
          targetId: isValidUuid(fileId) ? fileId : null,
          client,
          metadata: { operation: 'read_metadata', reason: 'denied_or_unavailable' },
        });
      }
      throw error;
    }

    await this.audit.record({
      actorId: userId,
      fileId: file.id,
      action: AUDIT_ACTIONS.fileMetadataViewed,
      outcome: 'SUCCESS',
      targetType: 'file',
      targetId: file.id,
      client,
    });

    return toFileSummary(file);
  }

  async createDownloadUrl(
    userId: string,
    fileId: string,
    client?: ClientContext,
  ): Promise<DownloadUrlResponse> {
    let file: FileRecord;
    try {
      file = await this.authorization.authorizeFileAccess(
        userId,
        fileId,
        'download',
      );
    } catch (error: unknown) {
      if (error instanceof NotFoundException) {
        await this.audit.recordFailure({
          actorId: userId,
          fileId: null,
          action: AUDIT_ACTIONS.fileAccessDenied,
          outcome: 'FAILURE',
          targetType: 'file',
          targetId: isValidUuid(fileId) ? fileId : null,
          client,
          metadata: { operation: 'download', reason: 'denied_or_unavailable' },
        });
      }
      throw error;
    }

    const head = await this.s3.headObject(file.storageKey);
    if (!head) {
      await this.audit.recordFailure({
        actorId: userId,
        fileId: file.id,
        action: AUDIT_ACTIONS.fileAccessDenied,
        outcome: 'FAILURE',
        targetType: 'file',
        targetId: file.id,
        client,
        metadata: { operation: 'download', reason: 'object_missing' },
      });
      throw new NotFoundException('File content is unavailable.');
    }

    const presigned = await this.s3.createPresignedGetUrl({
      key: file.storageKey,
      originalName: file.originalName,
      contentType: file.mimeType,
    });

    await this.audit.record({
      actorId: userId,
      fileId: file.id,
      action: AUDIT_ACTIONS.fileDownloadAuthorized,
      outcome: 'SUCCESS',
      targetType: 'file',
      targetId: file.id,
      client,
      metadata: {
        mimeType: file.mimeType,
        sizeBytes: Number(file.sizeBytes),
        expiresInSeconds: presigned.expiresInSeconds,
      },
    });

    return {
      fileId: file.id,
      originalName: file.originalName,
      mimeType: file.mimeType,
      sizeBytes: Number(file.sizeBytes),
      downloadUrl: presigned.downloadUrl,
      expiresAt: presigned.expiresAt.toISOString(),
      expiresInSeconds: presigned.expiresInSeconds,
    };
  }

  async initiateUpload(
    ownerId: string,
    rawInput: unknown,
    client?: ClientContext,
  ): Promise<InitiateUploadResponse> {
    const parsed = validateInitiateUploadInput(rawInput);
    if (!parsed.ok) {
      throw new BadRequestException(parsed.message);
    }

    const storageKey = generateStorageKey();
    const presigned = await this.s3.createPresignedPutUrl({
      key: storageKey,
      contentType: parsed.value.contentType,
      contentLength: parsed.value.sizeBytes,
    });

    const record = await this.prisma.file.create({
      data: {
        ownerId,
        originalName: parsed.value.originalName,
        storageKey,
        declaredMimeType: parsed.value.contentType,
        mimeType: parsed.value.contentType,
        sizeBytes: BigInt(parsed.value.sizeBytes),
        status: 'PENDING',
      },
      select: { id: true },
    });

    await this.audit.record({
      actorId: ownerId,
      fileId: record.id,
      action: AUDIT_ACTIONS.fileUploadInitiated,
      outcome: 'SUCCESS',
      targetType: 'file',
      targetId: record.id,
      client,
      metadata: {
        mimeType: parsed.value.contentType,
        sizeBytes: parsed.value.sizeBytes,
        expiresInSeconds: presigned.expiresInSeconds,
      },
    });

    return {
      fileId: record.id,
      uploadUrl: presigned.uploadUrl,
      uploadMethod: 'PUT',
      uploadHeaders: presigned.uploadHeaders,
      expiresAt: presigned.expiresAt.toISOString(),
      expiresInSeconds: presigned.expiresInSeconds,
    };
  }

  async completeUpload(
    ownerId: string,
    fileId: string,
    client?: ClientContext,
  ): Promise<FileSummary> {
    const file = await this.findOwnedFile(ownerId, fileId, 'complete_upload', client);

    if (file.status === 'AVAILABLE') {
      return toFileSummary(file);
    }

    if (file.status !== 'PENDING') {
      throw new ConflictException(
        'Upload cannot be completed in its current state.',
      );
    }

    const head = await this.s3.headObject(file.storageKey);
    if (!head) {
      await this.audit.recordFailure({
        actorId: ownerId,
        fileId: file.id,
        action: AUDIT_ACTIONS.fileUploadFailed,
        outcome: 'FAILURE',
        targetType: 'file',
        targetId: file.id,
        client,
        metadata: { reason: 'object_missing' },
      });
      throw new BadRequestException('Uploaded object was not found in storage.');
    }

    const expectedSize = Number(file.sizeBytes);
    if (
      head.contentLength <= 0 ||
      head.contentLength > MAX_UPLOAD_SIZE_BYTES ||
      head.contentLength !== expectedSize
    ) {
      await this.failAndDeleteObject(file.id, file.storageKey, 'size_mismatch');
      await this.audit.recordFailure({
        actorId: ownerId,
        fileId: file.id,
        action: AUDIT_ACTIONS.fileUploadFailed,
        outcome: 'FAILURE',
        targetType: 'file',
        targetId: file.id,
        client,
        metadata: { reason: 'size_mismatch' },
      });
      throw new UnprocessableEntityException(
        'Uploaded file size does not match declared size.',
      );
    }

    let detectedMimeType: string;
    if (file.declaredMimeType === 'text/plain') {
      const validation = await this.s3.withObjectStream(
        file.storageKey,
        (stream) => validatePlainTextStream(stream, head.contentLength),
      );
      if (!validation.ok) {
        await this.failAndDeleteObject(
          file.id,
          file.storageKey,
          validation.reason,
        );
        await this.audit.recordFailure({
          actorId: ownerId,
          fileId: file.id,
          action: AUDIT_ACTIONS.fileUploadFailed,
          outcome: 'FAILURE',
          targetType: 'file',
          targetId: file.id,
          client,
          metadata: { reason: validation.reason },
        });
        if (validation.reason === 'size_mismatch') {
          throw new UnprocessableEntityException(
            'Uploaded file size does not match declared size.',
          );
        }
        if (validation.reason === 'mime_type_mismatch') {
          throw new UnprocessableEntityException(
            'Detected file type does not match declared content type.',
          );
        }
        throw new UnprocessableEntityException(
          'Uploaded file content is invalid or unsupported.',
        );
      }
      detectedMimeType = 'text/plain';
    } else {
      const inspectLen = Math.min(head.contentLength, INSPECTION_SAMPLE_BYTES);
      const bytes = await this.s3.getObjectBytes(file.storageKey, inspectLen);
      const detection = detectMimeTypeFromBytes(bytes, head.contentLength);

      if (!detection.detectedMimeType) {
        await this.failAndDeleteObject(
          file.id,
          file.storageKey,
          'invalid_file_signature',
        );
        await this.audit.recordFailure({
          actorId: ownerId,
          fileId: file.id,
          action: AUDIT_ACTIONS.fileUploadFailed,
          outcome: 'FAILURE',
          targetType: 'file',
          targetId: file.id,
          client,
          metadata: { reason: 'invalid_file_signature' },
        });
        throw new UnprocessableEntityException(
          'Uploaded file content is invalid or unsupported.',
        );
      }

      if (detection.detectedMimeType !== file.declaredMimeType) {
        await this.failAndDeleteObject(
          file.id,
          file.storageKey,
          'mime_type_mismatch',
        );
        await this.audit.recordFailure({
          actorId: ownerId,
          fileId: file.id,
          action: AUDIT_ACTIONS.fileUploadFailed,
          outcome: 'FAILURE',
          targetType: 'file',
          targetId: file.id,
          client,
          metadata: { reason: 'mime_type_mismatch' },
        });
        throw new UnprocessableEntityException(
          'Detected file type does not match declared content type.',
        );
      }
      detectedMimeType = detection.detectedMimeType;
    }

    const now = new Date();
    const updated = await this.prisma.file.updateMany({
      where: {
        id: file.id,
        ownerId,
        status: 'PENDING',
      },
      data: {
        status: 'AVAILABLE',
        mimeType: detectedMimeType,
        sizeBytes: BigInt(head.contentLength),
        failureReason: null,
        completedAt: now,
      },
    });

    if (updated.count !== 1) {
      const reloaded = await this.prisma.file.findUnique({
        where: { id: file.id },
      });
      if (reloaded && reloaded.ownerId === ownerId && reloaded.status === 'AVAILABLE') {
        return toFileSummary(reloaded);
      }
      throw new ConflictException(
        'Upload cannot be completed in its current state.',
      );
    }

    const completed = await this.prisma.file.findUniqueOrThrow({
      where: { id: file.id },
    });

    await this.audit.record({
      actorId: ownerId,
      fileId: completed.id,
      action: AUDIT_ACTIONS.fileUploadCompleted,
      outcome: 'SUCCESS',
      targetType: 'file',
      targetId: completed.id,
      client,
      metadata: {
        mimeType: completed.mimeType,
        sizeBytes: Number(completed.sizeBytes),
      },
    });

    return toFileSummary(completed);
  }

  async cancelPendingUpload(
    ownerId: string,
    fileId: string,
    client?: ClientContext,
  ): Promise<CancelUploadResponse> {
    const file = await this.findOwnedFile(ownerId, fileId, 'cancel_upload', client);

    if (file.status !== 'PENDING') {
      throw new ConflictException('Only pending uploads can be cancelled.');
    }

    await this.s3.deleteObject(file.storageKey);

    const cancelled = await this.prisma.file.updateMany({
      where: {
        id: file.id,
        ownerId,
        status: 'PENDING',
      },
      data: {
        status: 'DELETED',
        deletedAt: new Date(),
      },
    });

    if (cancelled.count !== 1) {
      throw new ConflictException('Only pending uploads can be cancelled.');
    }

    await this.audit.record({
      actorId: ownerId,
      fileId: file.id,
      action: AUDIT_ACTIONS.fileUploadCancelled,
      outcome: 'SUCCESS',
      targetType: 'file',
      targetId: file.id,
      client,
    });

    return { status: 'ok', fileId: file.id };
  }

  private async findOwnedFile(
    ownerId: string,
    fileId: string,
    operation: string,
    client?: ClientContext,
  ): Promise<FileRecord> {
    if (!isValidUuid(fileId)) {
      throw new BadRequestException('Invalid file ID.');
    }

    const file = await this.prisma.file.findUnique({
      where: { id: fileId },
    });

    if (!file) {
      throw new NotFoundException('File not found.');
    }

    if (file.ownerId !== ownerId) {
      await this.audit.recordFailure({
        actorId: ownerId,
        fileId: file.id,
        action: AUDIT_ACTIONS.fileAccessDenied,
        outcome: 'FAILURE',
        targetType: 'file',
        targetId: file.id,
        client,
        metadata: { operation, reason: 'not_owner' },
      });
      throw new ForbiddenException('You do not have access to this upload.');
    }

    return file;
  }

  private async failAndDeleteObject(
    fileId: string,
    storageKey: string,
    reason: string,
  ): Promise<void> {
    try {
      await this.s3.deleteObject(storageKey);
    } finally {
      await this.prisma.file.updateMany({
        where: { id: fileId, status: 'PENDING' },
        data: {
          status: 'FAILED',
          failureReason: reason,
        },
      });
    }
  }
}
