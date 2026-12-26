import { Controller, Get, HttpStatus, Res } from '@nestjs/common';
import type { HealthResponse } from '@secureshare/shared';
import type { Response } from 'express';
import { PrismaService } from '../prisma/prisma.service.js';

@Controller('health')
export class HealthController {
  constructor(private readonly prisma: PrismaService) {}

  @Get()
  async getHealth(
    @Res({ passthrough: true }) res: Response,
  ): Promise<HealthResponse> {
    const databaseUp = await this.prisma.ping();

    if (!databaseUp) {
      res.status(HttpStatus.SERVICE_UNAVAILABLE);
    } else {
      res.status(HttpStatus.OK);
    }

    return {
      status: databaseUp ? 'ok' : 'error',
      service: 'secureshare-api',
      database: databaseUp ? 'up' : 'down',
      timestamp: new Date().toISOString(),
    };
  }
}
