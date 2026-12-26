import { Inject, Injectable } from '@nestjs/common';
import type { AuthUser } from '@secureshare/shared';
import { AUTH_CONFIG, type AuthConfig } from '../config/auth.config.js';
import type { User } from '../generated/prisma/client.js';
import { PrismaService } from '../prisma/prisma.service.js';
import { generateOpaqueToken, sha256Hex } from './crypto.util.js';
import type { RequestAuthContext } from './auth.types.js';

export interface CreateSessionInput {
  userId: string;
  ipAddress: string | null;
  userAgent: string | null;
  previousRawToken?: string | null;
}

export interface CreatedSessionResult {
  rawSessionToken: string;
  csrfToken: string;
  sessionId: string;
  expiresAt: Date;
}

export function toSafeAuthUser(user: User): AuthUser {
  return {
    id: user.id,
    email: user.email,
    displayName: user.displayName,
    avatarUrl: user.avatarUrl,
    createdAt: user.createdAt.toISOString(),
    lastLoginAt: user.lastLoginAt ? user.lastLoginAt.toISOString() : null,
  };
}

@Injectable()
export class SessionService {
  constructor(
    private readonly prisma: PrismaService,
    @Inject(AUTH_CONFIG) private readonly config: AuthConfig,
  ) {}

  async createSession(input: CreateSessionInput): Promise<CreatedSessionResult> {
    const rawSessionToken = generateOpaqueToken(32);
    const tokenHash = sha256Hex(rawSessionToken);
    const csrfToken = generateOpaqueToken(32);
    const now = new Date();
    const expiresAt = new Date(
      now.getTime() + this.config.sessionTtlSeconds * 1000,
    );

    const created = await this.prisma.$transaction(async (tx) => {
      if (input.previousRawToken) {
        const previousHash = sha256Hex(input.previousRawToken);
        await tx.session.updateMany({
          where: {
            tokenHash: previousHash,
            revokedAt: null,
          },
          data: {
            revokedAt: now,
          },
        });
      }

      return tx.session.create({
        data: {
          userId: input.userId,
          tokenHash,
          csrfToken,
          expiresAt,
          ipAddress: input.ipAddress?.slice(0, 128) ?? null,
          userAgent: input.userAgent?.slice(0, 512) ?? null,
        },
        select: {
          id: true,
          expiresAt: true,
        },
      });
    });

    return {
      rawSessionToken,
      csrfToken,
      sessionId: created.id,
      expiresAt: created.expiresAt,
    };
  }

  async findValidSession(rawToken: string): Promise<RequestAuthContext | null> {
    if (!rawToken || rawToken.length > 256) {
      return null;
    }

    const tokenHash = sha256Hex(rawToken);
    const session = await this.prisma.session.findUnique({
      where: { tokenHash },
      include: { user: true },
    });

    if (!session) {
      return null;
    }

    const now = new Date();
    if (session.revokedAt !== null) {
      return null;
    }

    if (session.expiresAt.getTime() <= now.getTime()) {
      await this.prisma.session.updateMany({
        where: { id: session.id, revokedAt: null },
        data: { revokedAt: now },
      });
      return null;
    }

    if (!session.user.isActive) {
      return null;
    }

    return {
      sessionId: session.id,
      user: toSafeAuthUser(session.user),
      csrfToken: session.csrfToken,
      rawSessionToken: rawToken,
    };
  }

  async revokeSession(rawToken: string): Promise<void> {
    if (!rawToken || rawToken.length > 256) {
      return;
    }
    const tokenHash = sha256Hex(rawToken);
    await this.prisma.session.updateMany({
      where: { tokenHash, revokedAt: null },
      data: { revokedAt: new Date() },
    });
  }
}
