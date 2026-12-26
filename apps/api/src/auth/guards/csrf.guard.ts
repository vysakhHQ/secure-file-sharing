import {
  CanActivate,
  ExecutionContext,
  ForbiddenException,
  Inject,
  Injectable,
  UnauthorizedException,
} from '@nestjs/common';
import { CSRF_HEADER_NAME } from '@secureshare/shared';
import type { Request } from 'express';
import { AUTH_CONFIG, type AuthConfig } from '../../config/auth.config.js';
import { timingSafeEqualStrings } from '../crypto.util.js';

const SAFE_METHODS = new Set(['GET', 'HEAD', 'OPTIONS']);

function extractOrigin(rawHeader: string | undefined): string | null {
  if (!rawHeader) {
    return null;
  }
  try {
    return new URL(rawHeader).origin;
  } catch {
    return null;
  }
}

@Injectable()
export class CsrfGuard implements CanActivate {
  constructor(@Inject(AUTH_CONFIG) private readonly config: AuthConfig) {}

  canActivate(context: ExecutionContext): boolean {
    const req = context.switchToHttp().getRequest<Request>();

    if (SAFE_METHODS.has(req.method.toUpperCase())) {
      return true;
    }

    const originHeader = req.header('origin');
    if (originHeader !== undefined) {
      const origin = extractOrigin(originHeader);
      if (!origin || !this.config.allowedOrigins.includes(origin)) {
        throw new ForbiddenException('Invalid request origin.');
      }
    } else {
      const refererHeader = req.header('referer');
      if (refererHeader !== undefined) {
        const refererOrigin = extractOrigin(refererHeader);
        if (
          !refererOrigin ||
          !this.config.allowedOrigins.includes(refererOrigin)
        ) {
          throw new ForbiddenException('Invalid request origin.');
        }
      }
    }

    const auth = req.auth;
    if (!auth) {
      throw new UnauthorizedException('Authentication required.');
    }

    const providedToken = req.header(CSRF_HEADER_NAME);
    if (
      typeof providedToken !== 'string' ||
      providedToken.length === 0 ||
      !timingSafeEqualStrings(providedToken, auth.csrfToken)
    ) {
      throw new ForbiddenException('Invalid or missing CSRF token.');
    }

    return true;
  }
}
