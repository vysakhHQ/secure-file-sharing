import { Inject, Injectable } from '@nestjs/common';
import { AUTH_CONFIG, type AuthConfig } from '../config/auth.config.js';
import { Prisma, type User } from '../generated/prisma/client.js';
import { PrismaService } from '../prisma/prisma.service.js';
import { AuthFlowError, type OidcVerifiedIdentity } from './auth.types.js';
import {
  generateOpaqueToken,
  sha256Hex,
  timingSafeEqualStrings,
} from './crypto.util.js';
import { OidcService } from './oidc.service.js';
import {
  SessionService,
  type CreatedSessionResult,
} from './session.service.js';

export interface StartGoogleLoginResult {
  authorizationUrl: string;
  bindingToken: string;
  expiresAt: Date;
}

export interface HandleGoogleCallbackInput {
  callbackUrl: URL;
  state: string | null;
  bindingToken: string | null;
  oauthError: string | null;
  code: string | null;
  ipAddress: string | null;
  userAgent: string | null;
  previousRawSessionToken: string | null;
}

export interface HandleGoogleCallbackResult {
  user: User;
  session: CreatedSessionResult;
}

@Injectable()
export class AuthService {
  constructor(
    private readonly prisma: PrismaService,
    private readonly oidc: OidcService,
    private readonly sessions: SessionService,
    @Inject(AUTH_CONFIG) private readonly config: AuthConfig,
  ) {}

  async startGoogleLogin(): Promise<StartGoogleLoginResult> {
    if (!this.oidc.isConfigured()) {
      throw new AuthFlowError(
        'auth_unavailable',
        'Google OIDC authentication is not configured.',
      );
    }

    const request = await this.oidc.createAuthorizationRequest();
    const bindingToken = generateOpaqueToken(32);
    const now = new Date();
    const expiresAt = new Date(
      now.getTime() + this.config.oidcStateTtlSeconds * 1000,
    );

    await this.prisma.oidcAuthAttempt.deleteMany({
      where: {
        expiresAt: { lt: now },
      },
    });

    await this.prisma.oidcAuthAttempt.create({
      data: {
        stateHash: sha256Hex(request.state),
        bindingTokenHash: sha256Hex(bindingToken),
        nonce: request.nonce,
        codeVerifier: request.codeVerifier,
        expiresAt,
      },
    });

    return {
      authorizationUrl: request.authorizationUrl.toString(),
      bindingToken,
      expiresAt,
    };
  }

  async handleGoogleCallback(
    input: HandleGoogleCallbackInput,
  ): Promise<HandleGoogleCallbackResult> {
    if (!this.oidc.isConfigured()) {
      throw new AuthFlowError(
        'auth_unavailable',
        'Google OIDC authentication is not configured.',
      );
    }

    if (!input.state || !input.bindingToken) {
      throw new AuthFlowError(
        'invalid_state',
        'Missing OIDC state or browser binding cookie.',
      );
    }

    const now = new Date();
    const stateHash = sha256Hex(input.state);
    const attempt = await this.prisma.oidcAuthAttempt.findUnique({
      where: { stateHash },
    });

    if (!attempt) {
      throw new AuthFlowError('invalid_state', 'Unknown OIDC state.');
    }

    const providedBindingHash = sha256Hex(input.bindingToken);
    if (!timingSafeEqualStrings(attempt.bindingTokenHash, providedBindingHash)) {
      throw new AuthFlowError(
        'invalid_state',
        'OIDC browser binding check failed.',
      );
    }

    if (attempt.consumedAt !== null) {
      throw new AuthFlowError(
        'invalid_state',
        'OIDC authentication state has already been used.',
      );
    }

    if (attempt.expiresAt.getTime() <= now.getTime()) {
      await this.prisma.oidcAuthAttempt.updateMany({
        where: { id: attempt.id, consumedAt: null },
        data: { consumedAt: now },
      });
      throw new AuthFlowError(
        'expired_auth',
        'OIDC authentication attempt has expired.',
      );
    }

    const consumed = await this.prisma.oidcAuthAttempt.updateMany({
      where: {
        id: attempt.id,
        consumedAt: null,
        expiresAt: { gt: now },
      },
      data: {
        consumedAt: now,
      },
    });

    if (consumed.count !== 1) {
      throw new AuthFlowError(
        'invalid_state',
        'OIDC authentication state could not be consumed.',
      );
    }

    if (input.oauthError) {
      if (input.oauthError === 'access_denied') {
        throw new AuthFlowError(
          'access_denied',
          'Google sign-in was denied by the user.',
        );
      }
      throw new AuthFlowError(
        'invalid_request',
        'Google returned an authentication error.',
      );
    }

    if (!input.code) {
      throw new AuthFlowError(
        'invalid_request',
        'Missing authorization code in OIDC callback.',
      );
    }

    const identity = await this.oidc.exchangeAndVerifyCallback({
      callbackUrl: input.callbackUrl,
      expectedState: input.state,
      expectedNonce: attempt.nonce,
      codeVerifier: attempt.codeVerifier,
    });

    if (!identity.emailVerified) {
      throw new AuthFlowError(
        'unverified_email',
        'Google account email must be verified.',
      );
    }

    const user = await this.upsertUserByGoogleSub(identity, now);

    if (!user.isActive) {
      throw new AuthFlowError('account_inactive', 'User account is disabled.');
    }

    const session = await this.sessions.createSession({
      userId: user.id,
      ipAddress: input.ipAddress,
      userAgent: input.userAgent,
      previousRawToken: input.previousRawSessionToken,
    });

    return { user, session };
  }

  private async upsertUserByGoogleSub(
    identity: OidcVerifiedIdentity,
    now: Date,
  ): Promise<User> {
    const normalizedEmail = identity.email.trim().toLowerCase();

    const existing = await this.prisma.user.findUnique({
      where: { googleSub: identity.sub },
    });

    if (existing) {
      try {
        return await this.prisma.user.update({
          where: { id: existing.id },
          data: {
            email: normalizedEmail,
            displayName: identity.displayName,
            avatarUrl: identity.avatarUrl,
            lastLoginAt: now,
          },
        });
      } catch (error: unknown) {
        if (this.isUniqueConstraintError(error)) {
          throw new AuthFlowError(
            'account_conflict',
            'Email address is already associated with another account.',
          );
        }
        throw error;
      }
    }

    try {
      return await this.prisma.user.create({
        data: {
          googleSub: identity.sub,
          email: normalizedEmail,
          displayName: identity.displayName,
          avatarUrl: identity.avatarUrl,
          lastLoginAt: now,
        },
      });
    } catch (error: unknown) {
      if (!this.isUniqueConstraintError(error)) {
        throw error;
      }

      // If a concurrent login for the exact same google_sub won the insert race,
      // re-read by google_sub and update its profile. Never match/link by email.
      const concurrent = await this.prisma.user.findUnique({
        where: { googleSub: identity.sub },
      });

      if (concurrent) {
        try {
          return await this.prisma.user.update({
            where: { id: concurrent.id },
            data: {
              email: normalizedEmail,
              displayName: identity.displayName,
              avatarUrl: identity.avatarUrl,
              lastLoginAt: now,
            },
          });
        } catch (updateError: unknown) {
          if (this.isUniqueConstraintError(updateError)) {
            throw new AuthFlowError(
              'account_conflict',
              'Email address is already associated with another account.',
            );
          }
          throw updateError;
        }
      }

      throw new AuthFlowError(
        'account_conflict',
        'An account with this email already exists and cannot be linked automatically.',
      );
    }
  }

  private isUniqueConstraintError(error: unknown): boolean {
    return (
      error instanceof Prisma.PrismaClientKnownRequestError &&
      error.code === 'P2002'
    );
  }
}
