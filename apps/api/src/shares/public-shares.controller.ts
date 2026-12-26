import { Controller, Get, Param, Req, Res, UseGuards } from '@nestjs/common';
import type {
  PublicShareDownloadResponse,
  PublicShareMetadataResponse,
} from '@secureshare/shared';
import type { Request, Response } from 'express';
import { extractClientContext } from '../common/request-context.util.js';
import { RateLimit } from '../rate-limit/rate-limit.decorator.js';
import { RateLimitGuard } from '../rate-limit/rate-limit.guard.js';
import { SharesService } from './shares.service.js';

@Controller('shares')
@UseGuards(RateLimitGuard)
export class PublicSharesController {
  constructor(private readonly sharesService: SharesService) {}

  @Get(':token')
  @RateLimit('publicShareMeta', 'ip')
  async getPublicShareMetadata(
    @Param('token') token: string,
    @Req() req: Request,
    @Res({ passthrough: true }) res: Response,
  ): Promise<PublicShareMetadataResponse> {
    res.setHeader('Cache-Control', 'no-store');
    return this.sharesService.getPublicShareMetadata(
      token,
      extractClientContext(req),
    );
  }

  @Get(':token/download')
  @RateLimit('publicShareDownload', 'ip')
  async downloadSharedFile(
    @Param('token') token: string,
    @Req() req: Request,
    @Res({ passthrough: true }) res: Response,
  ): Promise<PublicShareDownloadResponse> {
    res.setHeader('Cache-Control', 'no-store');
    return this.sharesService.createPublicShareDownloadUrl(
      token,
      extractClientContext(req),
    );
  }
}
