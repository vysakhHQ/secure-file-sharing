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
  CancelUploadResponse,
  CompleteUploadResponse,
  DownloadUrlResponse,
  FileMetadataResponse,
  InitiateUploadResponse,
  ListFilesResponse,
} from '@secureshare/shared';
import type { Request, Response } from 'express';
import { CurrentUser } from '../auth/decorators/auth.decorators.js';
import { CsrfGuard } from '../auth/guards/csrf.guard.js';
import { SessionAuthGuard } from '../auth/guards/session-auth.guard.js';
import { extractClientContext } from '../common/request-context.util.js';
import { PreAuthRateLimitGuard } from '../rate-limit/pre-auth-rate-limit.guard.js';
import { RateLimit } from '../rate-limit/rate-limit.decorator.js';
import { RateLimitGuard } from '../rate-limit/rate-limit.guard.js';
import { FilesService } from './files.service.js';

@Controller('files')
@UseGuards(PreAuthRateLimitGuard, SessionAuthGuard, RateLimitGuard)
export class FilesController {
  constructor(private readonly filesService: FilesService) {}

  @Get()
  @RateLimit('fileRead', 'user-or-ip')
  async listFiles(
    @CurrentUser() user: AuthUser,
    @Res({ passthrough: true }) res: Response,
  ): Promise<ListFilesResponse> {
    res.setHeader('Cache-Control', 'no-store');
    const files = await this.filesService.listAvailableFiles(user.id);
    return { files };
  }

  @Get(':id')
  @RateLimit('fileRead', 'user-or-ip')
  async getFileMetadata(
    @CurrentUser() user: AuthUser,
    @Param('id') id: string,
    @Req() req: Request,
    @Res({ passthrough: true }) res: Response,
  ): Promise<FileMetadataResponse> {
    res.setHeader('Cache-Control', 'no-store');
    const file = await this.filesService.getFileMetadata(
      user.id,
      id,
      extractClientContext(req),
    );
    return { file };
  }

  @Get(':id/download')
  @RateLimit('fileDownload', 'user-or-ip')
  async downloadFile(
    @CurrentUser() user: AuthUser,
    @Param('id') id: string,
    @Req() req: Request,
    @Res({ passthrough: true }) res: Response,
  ): Promise<DownloadUrlResponse> {
    res.setHeader('Cache-Control', 'no-store');
    return this.filesService.createDownloadUrl(
      user.id,
      id,
      extractClientContext(req),
    );
  }

  @Post('uploads/initiate')
  @HttpCode(HttpStatus.CREATED)
  @UseGuards(CsrfGuard)
  @RateLimit('uploadInitiate', 'user-or-ip')
  async initiateUpload(
    @CurrentUser() user: AuthUser,
    @Body() body: unknown,
    @Req() req: Request,
    @Res({ passthrough: true }) res: Response,
  ): Promise<InitiateUploadResponse> {
    res.setHeader('Cache-Control', 'no-store');
    return this.filesService.initiateUpload(
      user.id,
      body,
      extractClientContext(req),
    );
  }

  @Post('uploads/:id/complete')
  @HttpCode(HttpStatus.OK)
  @UseGuards(CsrfGuard)
  @RateLimit('uploadComplete', 'user-or-ip')
  async completeUpload(
    @CurrentUser() user: AuthUser,
    @Param('id') id: string,
    @Req() req: Request,
    @Res({ passthrough: true }) res: Response,
  ): Promise<CompleteUploadResponse> {
    res.setHeader('Cache-Control', 'no-store');
    const file = await this.filesService.completeUpload(
      user.id,
      id,
      extractClientContext(req),
    );
    return { file };
  }

  @Delete('uploads/:id')
  @HttpCode(HttpStatus.OK)
  @UseGuards(CsrfGuard)
  @RateLimit('uploadCancel', 'user-or-ip')
  async cancelUpload(
    @CurrentUser() user: AuthUser,
    @Param('id') id: string,
    @Req() req: Request,
    @Res({ passthrough: true }) res: Response,
  ): Promise<CancelUploadResponse> {
    res.setHeader('Cache-Control', 'no-store');
    return this.filesService.cancelPendingUpload(
      user.id,
      id,
      extractClientContext(req),
    );
  }
}
