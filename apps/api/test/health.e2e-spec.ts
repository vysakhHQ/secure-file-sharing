import 'reflect-metadata';
import { resolve } from 'node:path';
import { config } from 'dotenv';
import { INestApplication } from '@nestjs/common';
import { Test } from '@nestjs/testing';
import { API_PREFIX, HEALTH_ENDPOINT } from '@secureshare/shared';
import request from 'supertest';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { AppModule } from '../src/app.module.js';

config({ path: resolve(import.meta.dirname, '../../../.env') });

describe('Health endpoint (e2e)', () => {
  let app: INestApplication;

  beforeAll(async () => {
    const moduleRef = await Test.createTestingModule({
      imports: [AppModule],
    }).compile();

    app = moduleRef.createNestApplication();
    app.setGlobalPrefix(API_PREFIX);
    await app.init();
  });

  afterAll(async () => {
    await app.close();
  });

  it(`GET ${HEALTH_ENDPOINT} returns 200 with healthy database status`, async () => {
    const response = await request(app.getHttpServer())
      .get(HEALTH_ENDPOINT)
      .expect(200);

    expect(response.body).toMatchObject({
      status: 'ok',
      service: 'secureshare-api',
      database: 'up',
    });
    expect(typeof response.body.timestamp).toBe('string');
  });
});
