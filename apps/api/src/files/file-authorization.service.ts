import {
  BadRequestException,
  Injectable,
  NotFoundException,
} from '@nestjs/common';
import type {
  File as FileRecord,
  FilePermission,
} from '../generated/prisma/client.js';
import { PrismaService } from '../prisma/prisma.service.js';
import { isValidUuid } from './file-validation.js';

export type FileAccessAction = 'read_metadata' | 'download';

const PERMITTED_VIEW_PERMISSIONS = new Set<FilePermission>([
  'VIEW',
  'DOWNLOAD',
  'MANAGE',
]);

@Injectable()
export class FileAuthorizationService {
  constructor(private readonly prisma: PrismaService) {}

  async authorizeFileAccess(
    userId: string,
    fileId: string,
    action: FileAccessAction,
  ): Promise<FileRecord> {
    if (!isValidUuid(fileId)) {
      throw new BadRequestException('Invalid file ID.');
    }

    const file = await this.prisma.file.findUnique({
      where: { id: fileId },
      include: {
        owner: {
          select: { isActive: true },
        },
        grants: {
          where: {
            granteeId: userId,
            revokedAt: null,
          },
          select: {
            permission: true,
            expiresAt: true,
            revokedAt: true,
          },
        },
      },
    });

    if (!file || !file.owner.isActive || file.status !== 'AVAILABLE') {
      throw new NotFoundException('File not found.');
    }

    if (file.ownerId === userId) {
      return file;
    }

    const nowMs = Date.now();
    const hasValidGrant = file.grants.some((grant) => {
      if (grant.revokedAt !== null) {
        return false;
      }
      if (grant.expiresAt !== null && grant.expiresAt.getTime() <= nowMs) {
        return false;
      }
      // Valid VIEW, DOWNLOAD, and MANAGE grants authorize metadata viewing and downloading.
      if (action === 'read_metadata' || action === 'download') {
        return PERMITTED_VIEW_PERMISSIONS.has(grant.permission);
      }
      return false;
    });

    if (!hasValidGrant) {
      throw new NotFoundException('File not found.');
    }

    return file;
  }
}
