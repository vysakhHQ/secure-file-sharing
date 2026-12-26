import {
  Controller,
  Get,
  HttpCode,
  HttpStatus,
  Inject,
  Post,
  Req,
  Res,
  ServiceUnavailableException,
  UseGuards,
} from '@nestjs/common';
import {
  AUDIT_ACTIONS,
  type AuthErrorCode,
  type AuthMeResponse,
  type AuthUser,
  type CsrfTokenResponse,
  type LogoutResponse,
} from '@secureshare/shared';
import type { Request, Response } from 'express';
import { AuditService } from '../audit/audit.service.js';
import { extractClientContext } from '../common/request-context.util.js';
import {
  AUTH_CONFIG,
  buildClearOidcBindingCookieOptions,
  buildClearSessionCookieOptions,
  buildOidcBindingCookieOptions,
  buildSessionCookieOptions,
  type AuthConfig,
} from '../config/auth.config.js';
import { PreAuthRateLimitGuard } from '../rate-limit/pre-auth-rate-limit.guard.js';
import { RateLimit } from '../rate-limit/rate-limit.decorator.js';
import { RateLimitGuard } from '../rate-limit/rate-limit.guard.js';
import { AuthService } from './auth.service.js';
import { AuthFlowError, type RequestAuthContext } from './auth.types.js';
import { CurrentAuth, CurrentUser } from './decorators/auth.decorators.js';
import { CsrfGuard } from './guards/csrf.guard.js';
import { SessionAuthGuard } from './guards/session-auth.guard.js';
import { SessionService } from './session.service.js';

function readCookie(req: Request, name: string): string | null {
  const cookies = req.cookies as Record<string, unknown> | undefined;
  const value = cookies?.[name];
  if (typeof value !== 'string' || value.length === 0 || value.length > 256) {
    return null;
  }
  return value;
}

function readSingleQueryParam(req: Request, key: string): string | null {
  const raw = req.query[key];
  return typeof raw === 'string' && raw.length > 0 ? raw : null;
}

@Controller('auth')
export class AuthController {
  constructor(
    private readonly authService: AuthService,
    private readonly sessionService: SessionService,
    private readonly auditService: AuditService,
    @Inject(AUTH_CONFIG) private readonly config: AuthConfig,
  ) {}

  @Get('google')
  @UseGuards(RateLimitGuard)
  @RateLimit('authStart', 'ip')
  async initiateGoogleLogin(@Res() res: Response): Promise<void> {
    try {
      const result = await this.authService.startGoogleLogin();
      res.setHeader('Cache-Control', 'no-store');
      res.cookie(
        this.config.oidcCallbackCookieName,
        result.bindingToken,
        buildOidcBindingCookieOptions(this.config, result.expiresAt),
      );
      res.redirect(HttpStatus.FOUND, result.authorizationUrl);
    } catch (error: unknown) {
      if (error instanceof AuthFlowError && error.code === 'auth_unavailable') {
        throw new ServiceUnavailableException(
          'Google authentication is not configured.',
        );
      }
      this.redirectWithError(res, 'auth_failed');
    }
  }

  @Get('google/callback')
  @UseGuards(RateLimitGuard)
  @RateLimit('authCallback', 'ip')
  async handleGoogleCallback(
    @Req() req: Request,
    @Res() res: Response,
  ): Promise<void> {
    res.setHeader('Cache-Control', 'no-store');
    res.clearCookie(
      this.config.oidcCallbackCookieName,
      buildClearOidcBindingCookieOptions(this.config),
    );

    const client = extractClientContext(req);

    if (!this.config.google) {
      await this.auditService.recordFailure({
        actorId: null,
        action: AUDIT_ACTIONS.authLoginFailed,
        outcome: 'FAILURE',
        targetType: 'auth',
        client,
        metadata: { reason: 'auth_unavailable' },
      });
      this.redirectWithError(res, 'auth_unavailable');
      return;
    }

    const queryIndex = req.originalUrl.indexOf('?');
    const rawSearch = queryIndex >= 0 ? req.originalUrl.slice(queryIndex) : '';
    const callbackUrl = new URL(this.config.google.redirectUri);
    callbackUrl.search = rawSearch;

    let result;
    try {
      result = await this.authService.handleGoogleCallback({
        callbackUrl,
        state: readSingleQueryParam(req, 'state'),
        bindingToken: readCookie(req, this.config.oidcCallbackCookieName),
        oauthError: readSingleQueryParam(req, 'error'),
        code: readSingleQueryParam(req, 'code'),
        ipAddress: client.ipAddress,
        userAgent: client.userAgent,
        previousRawSessionToken: readCookie(req, this.config.sessionCookieName),
      });
    } catch (error: unknown) {
      const code: AuthErrorCode =
        error instanceof AuthFlowError ? error.code : 'auth_failed';
      await this.auditService.recordFailure({
        actorId: null,
        action: AUDIT_ACTIONS.authLoginFailed,
        outcome: 'FAILURE',
        targetType: 'auth',
        client,
        metadata: { provider: 'google', reason: code },
      });
      this.redirectWithError(res, code);
      return;
    }

    await this.auditService.record({
      actorId: result.user.id,
      action: AUDIT_ACTIONS.authLoginSucceeded,
      outcome: 'SUCCESS',
      targetType: 'user',
      targetId: result.user.id,
      client,
      metadata: { provider: 'google' },
    });

    res.cookie(
      this.config.sessionCookieName,
      result.session.rawSessionToken,
      buildSessionCookieOptions(this.config, result.session.expiresAt),
    );
    res.redirect(HttpStatus.FOUND, `${this.config.webOrigin}/`);
  }

  @Get('me')
  @UseGuards(PreAuthRateLimitGuard, SessionAuthGuard, RateLimitGuard)
  @RateLimit('authSession', 'user-or-ip')
  getMe(
    @CurrentUser() user: AuthUser,
    @Res({ passthrough: true }) res: Response,
  ): AuthMeResponse {
    res.setHeader('Cache-Control', 'no-store');
    return { user };
  }

  @Get('csrf')
  @UseGuards(PreAuthRateLimitGuard, SessionAuthGuard, RateLimitGuard)
  @RateLimit('authSession', 'user-or-ip')
  getCsrfToken(
    @CurrentAuth() auth: RequestAuthContext,
    @Res({ passthrough: true }) res: Response,
  ): CsrfTokenResponse {
    res.setHeader('Cache-Control', 'no-store');
    return { csrfToken: auth.csrfToken };
  }

  @Post('logout')
  @HttpCode(HttpStatus.OK)
  @UseGuards(PreAuthRateLimitGuard, SessionAuthGuard, RateLimitGuard, CsrfGuard)
  @RateLimit('authSession', 'user-or-ip')
  async logout(
    @CurrentAuth() auth: RequestAuthContext,
    @Req() req: Request,
    @Res({ passthrough: true }) res: Response,
  ): Promise<LogoutResponse> {
    await this.sessionService.revokeSession(auth.rawSessionToken);
    await this.auditService.record({
      actorId: auth.user.id,
      action: AUDIT_ACTIONS.authLogoutSucceeded,
      outcome: 'SUCCESS',
      targetType: 'session',
      targetId: auth.sessionId,
      client: extractClientContext(req),
    });
    res.setHeader('Cache-Control', 'no-store');
    res.clearCookie(
      this.config.sessionCookieName,
      buildClearSessionCookieOptions(this.config),
    );
    return { status: 'ok' };
  }

  private redirectWithError(res: Response, code: AuthErrorCode): void {
    const target = new URL(`${this.config.webOrigin}/`);
    target.searchParams.set('auth_error', code);
    res.redirect(HttpStatus.FOUND, target.toString());
  }
}
