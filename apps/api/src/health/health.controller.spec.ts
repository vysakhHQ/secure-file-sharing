import { Test } from '@nestjs/testing';
import { HttpStatus } from '@nestjs/common';
import type { Response } from 'express';
import { describe, expect, it, vi } from 'vitest';
import { PrismaService } from '../prisma/prisma.service.js';
import { HealthController } from './health.controller.js';

function createMockResponse(): { res: Response; status: ReturnType<typeof vi.fn> } {
  const status = vi.fn().mockReturnThis();
  return {
    res: { status } as unknown as Response,
    status,
  };
}

describe('HealthController', () => {
  it('returns ok and HTTP 200 when database ping succeeds', async () => {
    const moduleRef = await Test.createTestingModule({
      controllers: [HealthController],
      providers: [
        {
          provide: PrismaService,
          useValue: { ping: vi.fn().mockResolvedValue(true) },
        },
      ],
    }).compile();

    const controller = moduleRef.get(HealthController);
    const { res, status } = createMockResponse();

    const result = await controller.getHealth(res);

    expect(status).toHaveBeenCalledWith(HttpStatus.OK);
    expect(result.status).toBe('ok');
    expect(result.service).toBe('secureshare-api');
    expect(result.database).toBe('up');
    expect(Number.isNaN(Date.parse(result.timestamp))).toBe(false);
  });

  it('returns error and HTTP 503 when database ping fails', async () => {
    const moduleRef = await Test.createTestingModule({
      controllers: [HealthController],
      providers: [
        {
          provide: PrismaService,
          useValue: { ping: vi.fn().mockResolvedValue(false) },
        },
      ],
    }).compile();

    const controller = moduleRef.get(HealthController);
    const { res, status } = createMockResponse();

    const result = await controller.getHealth(res);

    expect(status).toHaveBeenCalledWith(HttpStatus.SERVICE_UNAVAILABLE);
    expect(result.status).toBe('error');
    expect(result.service).toBe('secureshare-api');
    expect(result.database).toBe('down');
  });
});
