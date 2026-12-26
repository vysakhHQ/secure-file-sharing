import {
  CanActivate,
  ExecutionContext,
  HttpException,
  HttpStatus,
  Inject,
  Injectable,
} from '@nestjs/common';
import type { Request, Response } from 'express';
import { extractClientContext } from '../common/request-context.util.js';
import {
  SECURITY_CONFIG,
  type SecurityConfig,
} from '../config/security.config.js';
import { RateLimitService } from './rate-limit.service.js';

function hasSessionCookie(req: Request, cookieName: string): boolean {
  const cookies = req.cookies as Record<string, unknown> | undefined;
  const value = cookies?.[cookieName];
  return typeof value === 'string' && value.length > 0 && value.length <= 256;
}

/**
 * Runs before SessionAuthGuard on session-protected routes so unauthenticated
 * requests (missing or forged cookies) are IP-rate-limited in Redis before
 * hitting PostgreSQL session lookup or returning 401.
 *
 * - No session cookie: stricter `unauthenticatedIp` quota (default 30/60s).
 * - Cookie present: generous NAT-safe `preAuthIp` ceiling (default 300/60s)
 *   to block forged-cookie floods while letting Stage 2 (`RateLimitGuard`)
 *   enforce independent user-scoped quotas after session verification.
 */
@Injectable()
export class PreAuthRateLimitGuard implements CanActivate {
  constructor(
    private readonly rateLimitService: RateLimitService,
    @Inject(SECURITY_CONFIG) private readonly securityConfig: SecurityConfig,
  ) {}

  async canActivate(context: ExecutionContext): Promise<boolean> {
    const req = context.switchToHttp().getRequest<Request>();
    const res = context.switchToHttp().getResponse<Response>();
    const { ipAddress } = extractClientContext(req);
    const cookiePresent = hasSessionCookie(
      req,
      this.securityConfig.sessionCookieName,
    );

    const policy = cookiePresent ? 'preAuthIp' : 'unauthenticatedIp';
    const decision = await this.rateLimitService.consume(
      policy,
      'ip',
      `ip:${ipAddress ?? 'unknown'}`,
    );

    res.setHeader('X-RateLimit-Limit', String(decision.limit));
    res.setHeader('X-RateLimit-Remaining', String(decision.remaining));
    res.setHeader('X-RateLimit-Reset', String(decision.resetEpochSeconds));

    if (!decision.allowed) {
      res.setHeader('Retry-After', String(decision.retryAfterSeconds));
      throw new HttpException(
        'Too many requests. Please try again later.',
        HttpStatus.TOO_MANY_REQUESTS,
      );
    }

    return true;
  }
}
