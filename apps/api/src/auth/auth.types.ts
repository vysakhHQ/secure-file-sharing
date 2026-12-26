import type { AuthErrorCode, AuthUser } from '@secureshare/shared';

export interface RequestAuthContext {
  sessionId: string;
  user: AuthUser;
  csrfToken: string;
  rawSessionToken: string;
}

export interface OidcVerifiedIdentity {
  sub: string;
  email: string;
  emailVerified: boolean;
  displayName: string;
  avatarUrl: string | null;
}

export class AuthFlowError extends Error {
  constructor(
    public readonly code: AuthErrorCode,
    message: string,
  ) {
    super(message);
    this.name = 'AuthFlowError';
  }
}

declare module 'express-serve-static-core' {
  interface Request {
    auth?: RequestAuthContext;
  }
}
