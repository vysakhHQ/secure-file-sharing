import {
  Body,
  Controller,
  Delete,
  Get,
  HttpCode,
  HttpStatus,
  Param,
  Post,
  Req,
  Res,
  UseGuards,
} from '@nestjs/common';
import type {
  AuthUser,
  CreateShareLinkResponse,
  ListShareLinksResponse,
  RevokeShareLinkResponse,
} from '@secureshare/shared';
import type { Request, Response } from 'express';
import { CurrentUser } from '../auth/decorators/auth.decorators.js';
import { CsrfGuard } from '../auth/guards/csrf.guard.js';
import { SessionAuthGuard } from '../auth/guards/session-auth.guard.js';
import { extractClientContext } from '../common/request-context.util.js';
import { PreAuthRateLimitGuard } from '../rate-limit/pre-auth-rate-limit.guard.js';
import { RateLimit } from '../rate-limit/rate-limit.decorator.js';
import { RateLimitGuard } from '../rate-limit/rate-limit.guard.js';
import { SharesService } from './shares.service.js';

@Controller('files/:id/shares')
@UseGuards(PreAuthRateLimitGuard, SessionAuthGuard, RateLimitGuard)
export class FileSharesController {
  constructor(private readonly sharesService: SharesService) {}

  @Post()
  @HttpCode(HttpStatus.CREATED)
  @UseGuards(CsrfGuard)
  @RateLimit('shareCreate', 'user-or-ip')
  async createShareLink(
    @CurrentUser() user: AuthUser,
    @Param('id') fileId: string,
    @Body() body: unknown,
    @Req() req: Request,
    @Res({ passthrough: true }) res: Response,
  ): Promise<CreateShareLinkResponse> {
    res.setHeader('Cache-Control', 'no-store');
    return this.sharesService.createShareLink(
      user.id,
      fileId,
      body,
      extractClientContext(req),
    );
  }

  @Get()
  @RateLimit('shareList', 'user-or-ip')
  async listShareLinks(
    @CurrentUser() user: AuthUser,
    @Param('id') fileId: string,
    @Req() req: Request,
    @Res({ passthrough: true }) res: Response,
  ): Promise<ListShareLinksResponse> {
    res.setHeader('Cache-Control', 'no-store');
    const shares = await this.sharesService.listShareLinks(
      user.id,
      fileId,
      extractClientContext(req),
    );
    return { shares };
  }

  @Delete(':shareId')
  @HttpCode(HttpStatus.OK)
  @UseGuards(CsrfGuard)
  @RateLimit('shareRevoke', 'user-or-ip')
  async revokeShareLink(
    @CurrentUser() user: AuthUser,
    @Param('id') fileId: string,
    @Param('shareId') shareId: string,
    @Req() req: Request,
    @Res({ passthrough: true }) res: Response,
  ): Promise<RevokeShareLinkResponse> {
    res.setHeader('Cache-Control', 'no-store');
    const share = await this.sharesService.revokeShareLink(
      user.id,
      fileId,
      shareId,
      extractClientContext(req),
    );
    return { share };
  }
}
