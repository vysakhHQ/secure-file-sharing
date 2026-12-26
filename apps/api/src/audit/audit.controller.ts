import { Controller, Get, Query, Res, UseGuards } from '@nestjs/common';
import type { AuthUser, ListAuditLogsResponse } from '@secureshare/shared';
import type { Response } from 'express';
import { CurrentUser } from '../auth/decorators/auth.decorators.js';
import { SessionAuthGuard } from '../auth/guards/session-auth.guard.js';
import { PreAuthRateLimitGuard } from '../rate-limit/pre-auth-rate-limit.guard.js';
import { RateLimit } from '../rate-limit/rate-limit.decorator.js';
import { RateLimitGuard } from '../rate-limit/rate-limit.guard.js';
import { AuditService } from './audit.service.js';

@Controller('audit-logs')
@UseGuards(PreAuthRateLimitGuard, SessionAuthGuard, RateLimitGuard)
export class AuditController {
  constructor(private readonly auditService: AuditService) {}

  @Get()
  @RateLimit('auditLogs', 'user-or-ip')
  async listAuditLogs(
    @CurrentUser() user: AuthUser,
    @Query() query: Record<string, unknown>,
    @Res({ passthrough: true }) res: Response,
  ): Promise<ListAuditLogsResponse> {
    res.setHeader('Cache-Control', 'no-store');
    return this.auditService.listForActor(user.id, query);
  }
}
