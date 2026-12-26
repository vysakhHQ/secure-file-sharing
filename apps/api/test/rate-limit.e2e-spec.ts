import 'reflect-metadata';
import { resolve } from 'node:path';
import { config } from 'dotenv';
import { INestApplication } from '@nestjs/common';
import { Test } from '@nestjs/testing';
import {
  API_PREFIX,
  AUDIT_LOGS_ENDPOINT,
  AUTH_ENDPOINTS,
  FILES_ENDPOINTS,
  HEALTH_ENDPOINT,
  SHARE_ENDPOINTS,
} from '@secureshare/shared';
import cookieParser from 'cookie-parser';
import { Redis } from 'ioredis';
import request from 'supertest';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { AppModule } from '../src/app.module.js';
import { SessionService } from '../src/auth/session.service.js';
import {
  loadRedisConfig,
  loadSecurityConfig,
  REDIS_CONFIG,
  SECURITY_CONFIG,
} from '../src/config/security.config.js';
import { PrismaService } from '../src/prisma/prisma.service.js';
import { RateLimitService } from '../src/rate-limit/rate-limit.service.js';

config({ path: resolve(import.meta.dirname, '../../../.env') });

describe('Redis Rate Limiting (real Redis integration)', () => {
  const runPrefix = `rl-e2e-${Date.now()}`;
  const redisPrefix = `secureshare-rl-test-${runPrefix}`;
  const redisUrl = process.env.REDIS_URL ?? 'redis://127.0.0.1:6379';

  let app: INestApplication;
  let prisma: PrismaService;
  let sessions: SessionService;
  let cleanupRedis: Redis;

  let userAId: string;
  let userACookie: string;
  let userBId: string;
  let userBCookie: string;

  beforeAll(async () => {
    cleanupRedis = new Redis(redisUrl);

    const redisCfg = loadRedisConfig({
      REDIS_URL: redisUrl,
      REDIS_KEY_PREFIX: redisPrefix,
    });
    const secCfg = loadSecurityConfig({
      TRUST_PROXY: 'false',
      RATE_LIMIT_UNAUTHENTICATED_IP_MAX: '3',
      RATE_LIMIT_UNAUTHENTICATED_IP_WINDOW_SECONDS: '2',
      RATE_LIMIT_PRE_AUTH_IP_MAX: '10',
      RATE_LIMIT_PRE_AUTH_IP_WINDOW_SECONDS: '2',
      RATE_LIMIT_AUTH_SESSION_MAX: '2',
      RATE_LIMIT_AUTH_SESSION_WINDOW_SECONDS: '1',
      RATE_LIMIT_PUBLIC_SHARE_META_MAX: '3',
      RATE_LIMIT_PUBLIC_SHARE_META_WINDOW_SECONDS: '2',
    });

    const moduleRef = await Test.createTestingModule({
      imports: [AppModule],
    })
      .overrideProvider(REDIS_CONFIG)
      .useValue(redisCfg)
      .overrideProvider(SECURITY_CONFIG)
      .useValue(secCfg)
      .compile();

    app = moduleRef.createNestApplication();
    app.use(cookieParser());
    app.setGlobalPrefix(API_PREFIX);
    await app.init();

    prisma = app.get(PrismaService);
    sessions = app.get(SessionService);

    const a = await prisma.user.create({
      data: {
        email: `${runPrefix}-a@example.com`,
        googleSub: `${runPrefix}-sub-a`,
        displayName: 'RL User A',
      },
    });
    userAId = a.id;
    const sa = await sessions.createSession({
      userId: a.id,
      ipAddress: '127.0.0.1',
      userAgent: 'vitest',
    });
    userACookie = `secureshare_session=${sa.rawSessionToken}`;

    const b = await prisma.user.create({
      data: {
        email: `${runPrefix}-b@example.com`,
        googleSub: `${runPrefix}-sub-b`,
        displayName: 'RL User B',
      },
    });
    userBId = b.id;
    const sb = await sessions.createSession({
      userId: b.id,
      ipAddress: '127.0.0.1',
      userAgent: 'vitest',
    });
    userBCookie = `secureshare_session=${sb.rawSessionToken}`;
  });

  afterAll(async () => {
    if (prisma) {
      await prisma.auditLog.deleteMany({
        where: {
          OR: [
            { actorId: { in: [userAId, userBId] } },
            {
              targetType: 'share_link',
              action: 'share.access.denied',
              metadata: { path: ['reason'], equals: 'malformed_token' },
            },
          ],
        },
      });
      await prisma.user.deleteMany({
        where: { id: { in: [userAId, userBId] } },
      });
    }
    if (app) {
      await app.close();
    }
    if (cleanupRedis) {
      const keys = await cleanupRedis.keys(`${redisPrefix}:*`);
      if (keys.length > 0) {
        await cleanupRedis.del(...keys);
      }
      cleanupRedis.disconnect();
    }
  });

  it('enforces per-user quotas, returns 429 with Retry-After, and resets after window expiry', async () => {
    // User A: 2 requests succeed
    const r1 = await request(app.getHttpServer())
      .get(AUTH_ENDPOINTS.me)
      .set('Cookie', [userACookie])
      .expect(200);
    expect(r1.headers['x-ratelimit-limit']).toBe('2');
    expect(r1.headers['x-ratelimit-remaining']).toBe('1');

    await request(app.getHttpServer())
      .get(AUTH_ENDPOINTS.me)
      .set('Cookie', [userACookie])
      .expect(200);

    // 3rd request for User A -> 429 with Retry-After and no Redis internals
    const r3 = await request(app.getHttpServer())
      .get(AUTH_ENDPOINTS.me)
      .set('Cookie', [userACookie])
      .expect(429);
    const retryAfter = Number(r3.headers['retry-after']);
    expect(retryAfter).toBeGreaterThanOrEqual(1);
    expect(JSON.stringify(r3.body).toLowerCase()).not.toContain('redis');

    // User B still has an independent quota
    await request(app.getHttpServer())
      .get(AUTH_ENDPOINTS.me)
      .set('Cookie', [userBCookie])
      .expect(200);

    // Health check is NOT rate-limited
    for (let i = 0; i < 5; i++) {
      await request(app.getHttpServer()).get(HEALTH_ENDPOINT).expect(200);
    }

    // Window resets after 1s
    await new Promise((r) => setTimeout(r, 1150));
    await request(app.getHttpServer())
      .get(AUTH_ENDPOINTS.me)
      .set('Cookie', [userACookie])
      .expect(200);
  });

  it('rate-limits public endpoints and ignores spoofed X-Forwarded-For when trust proxy is disabled', async () => {
    for (let i = 0; i < 3; i++) {
      await request(app.getHttpServer())
        .get(SHARE_ENDPOINTS.publicMetadata('bad-token'))
        .set('X-Forwarded-For', `203.0.113.${i + 1}`)
        .expect(400);
    }

    // 4th request with a different spoofed IP still hits 429
    const blocked = await request(app.getHttpServer())
      .get(SHARE_ENDPOINTS.publicMetadata('bad-token'))
      .set('X-Forwarded-For', '198.51.100.99')
      .expect(429);
    expect(Number(blocked.headers['retry-after'])).toBeGreaterThanOrEqual(1);
  });

  it('enforces atomic quota across concurrent requests and multiple service instances sharing Redis', async () => {
    const sharedPrefix = `${redisPrefix}-multi`;
    const cfg = loadRedisConfig({
      REDIS_URL: redisUrl,
      REDIS_KEY_PREFIX: sharedPrefix,
    });
    const secCfg = loadSecurityConfig({
      RATE_LIMIT_AUTH_START_MAX: '5',
      RATE_LIMIT_AUTH_START_WINDOW_SECONDS: '30',
    });

    const instance1 = new RateLimitService(cfg, secCfg);
    const instance2 = new RateLimitService(cfg, secCfg);
    try {
      await Promise.all([
        instance1.waitUntilReady(),
        instance2.waitUntilReady(),
      ]);
      const results = await Promise.all(
        Array.from({ length: 12 }, (_, idx) =>
          (idx % 2 === 0 ? instance1 : instance2).consume(
            'authStart',
            'ip',
            'ip:203.0.113.50',
          ),
        ),
      );
      const allowedCount = results.filter((item) => item.allowed).length;
      const blockedCount = results.filter((item) => !item.allowed).length;
      expect(allowedCount).toBe(5);
      expect(blockedCount).toBe(7);
    } finally {
      instance1.onModuleDestroy();
      instance2.onModuleDestroy();
      const keys = await cleanupRedis.keys(`${sharedPrefix}:*`);
      if (keys.length > 0) {
        await cleanupRedis.del(...keys);
      }
    }
  });

  it('fails closed with 503 when Redis is unavailable while keeping health check up', async () => {
    const downRedisCfg = loadRedisConfig({
      REDIS_URL: 'redis://127.0.0.1:1',
      REDIS_KEY_PREFIX: `${redisPrefix}-down`,
      REDIS_CONNECT_TIMEOUT_MS: '200',
      REDIS_COMMAND_TIMEOUT_MS: '200',
    });
    const downModuleRef = await Test.createTestingModule({
      imports: [AppModule],
    })
      .overrideProvider(REDIS_CONFIG)
      .useValue(downRedisCfg)
      .compile();

    const downApp = downModuleRef.createNestApplication();
    downApp.use(cookieParser());
    downApp.setGlobalPrefix(API_PREFIX);
    await downApp.init();

    try {
      await request(downApp.getHttpServer()).get(HEALTH_ENDPOINT).expect(200);
      const res = await request(downApp.getHttpServer())
        .get(SHARE_ENDPOINTS.publicMetadata('bad-token'))
        .expect(503);
      expect(JSON.stringify(res.body).toLowerCase()).not.toContain('redis');
      expect(JSON.stringify(res.body)).not.toContain('127.0.0.1:1');

      // Protected routes also fail closed (503) before SessionAuthGuard when Redis is down
      await request(downApp.getHttpServer())
        .get(FILES_ENDPOINTS.list)
        .expect(503);
      await request(downApp.getHttpServer())
        .get(AUDIT_LOGS_ENDPOINT)
        .expect(503);
    } finally {
      await downApp.close();
    }
  });

  it('rate-limits repeated unauthenticated requests to /files/* and /audit-logs before 401 and ignores spoofed headers', async () => {
    // Wait for prior pre-auth window from test 1 to clear
    await new Promise((r) => setTimeout(r, 2100));

    // Shared unauthenticatedIp quota of 3 across /files/* and /audit-logs
    await request(app.getHttpServer())
      .get(FILES_ENDPOINTS.list)
      .set('X-Forwarded-For', '203.0.113.10')
      .expect(401);

    await request(app.getHttpServer())
      .post(FILES_ENDPOINTS.initiateUpload)
      .set('X-Forwarded-For', '203.0.113.11')
      .expect(401);

    await request(app.getHttpServer())
      .get(AUDIT_LOGS_ENDPOINT)
      .set('X-Forwarded-For', '203.0.113.12')
      .expect(401);

    const filesBlocked = await request(app.getHttpServer())
      .get(FILES_ENDPOINTS.metadata('11111111-1111-4111-8111-111111111111'))
      .set('X-Forwarded-For', '198.51.100.200')
      .expect(429);
    expect(Number(filesBlocked.headers['retry-after'])).toBeGreaterThanOrEqual(1);

    const auditBlocked = await request(app.getHttpServer())
      .get(AUDIT_LOGS_ENDPOINT)
      .set('X-Forwarded-For', '198.51.100.201')
      .expect(429);
    expect(Number(auditBlocked.headers['retry-after'])).toBeGreaterThanOrEqual(1);
  });

  it('also rate-limits forged session-cookie floods via preAuthIp before hitting session validation', async () => {
    await new Promise((r) => setTimeout(r, 2100));

    for (let i = 0; i < 10; i++) {
      await request(app.getHttpServer())
        .get(FILES_ENDPOINTS.list)
        .set('Cookie', [`secureshare_session=forged-token-${i}`])
        .set('X-Forwarded-For', `203.0.113.${i + 1}`)
        .expect(401);
    }

    const blocked = await request(app.getHttpServer())
      .get(AUDIT_LOGS_ENDPOINT)
      .set('Cookie', ['secureshare_session=forged-token-final'])
      .set('X-Forwarded-For', '198.51.100.250')
      .expect(429);
    expect(Number(blocked.headers['retry-after'])).toBeGreaterThanOrEqual(1);
  });
});
