import 'reflect-metadata';
import { resolve } from 'node:path';
import { config } from 'dotenv';
import { INestApplication } from '@nestjs/common';
import { Test } from '@nestjs/testing';
import {
  API_PREFIX,
  AUDIT_ACTIONS,
  AUDIT_LOGS_ENDPOINT,
  CSRF_HEADER_NAME,
  FILES_ENDPOINTS,
  SHARE_ENDPOINTS,
  type CreateShareLinkResponse,
  type InitiateUploadResponse,
  type ListAuditLogsResponse,
} from '@secureshare/shared';
import cookieParser from 'cookie-parser';
import { Redis } from 'ioredis';
import request from 'supertest';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { AppModule } from '../src/app.module.js';
import { SessionService } from '../src/auth/session.service.js';
import { REDIS_CONFIG, loadRedisConfig } from '../src/config/security.config.js';
import { PrismaService } from '../src/prisma/prisma.service.js';
import { S3Service } from '../src/s3/s3.service.js';

config({ path: resolve(import.meta.dirname, '../../../.env') });

const PDF_BYTES = Buffer.from(
  '%PDF-1.7\n%SecureShare audit integration test\n%%EOF\n',
  'ascii',
);

describe('Audit Logs (PostgreSQL + MinIO + Redis integration)', () => {
  const webOrigin = process.env.WEB_ORIGIN ?? 'http://localhost:5173';
  const runPrefix = `audit-e2e-${Date.now()}`;
  const redisPrefix = `secureshare-test-${runPrefix}`;

  let app: INestApplication;
  let prisma: PrismaService;
  let s3: S3Service;
  let sessions: SessionService;
  let redis: Redis;

  let userAId: string;
  let userACookie: string;
  let userACsrf: string;

  let userBId: string;
  let userBCookie: string;
  let userBCsrf: string;

  const createdKeys: string[] = [];
  const createdFileIds: string[] = [];

  beforeAll(async () => {
    const redisCfg = loadRedisConfig({
      REDIS_URL: process.env.REDIS_URL,
      REDIS_KEY_PREFIX: redisPrefix,
    });
    redis = new Redis(redisCfg.url);

    const moduleRef = await Test.createTestingModule({
      imports: [AppModule],
    })
      .overrideProvider(REDIS_CONFIG)
      .useValue(redisCfg)
      .compile();

    app = moduleRef.createNestApplication();
    app.use(cookieParser());
    app.setGlobalPrefix(API_PREFIX);
    await app.init();

    prisma = app.get(PrismaService);
    s3 = app.get(S3Service);
    sessions = app.get(SessionService);

    const a = await prisma.user.create({
      data: {
        email: `${runPrefix}-a@example.com`,
        googleSub: `${runPrefix}-sub-a`,
        displayName: 'Audit User A',
      },
    });
    userAId = a.id;
    const sa = await sessions.createSession({
      userId: a.id,
      ipAddress: '127.0.0.1',
      userAgent: 'audit-test-agent',
    });
    userACookie = `secureshare_session=${sa.rawSessionToken}`;
    userACsrf = sa.csrfToken;

    const b = await prisma.user.create({
      data: {
        email: `${runPrefix}-b@example.com`,
        googleSub: `${runPrefix}-sub-b`,
        displayName: 'Audit User B',
      },
    });
    userBId = b.id;
    const sb = await sessions.createSession({
      userId: b.id,
      ipAddress: '127.0.0.1',
      userAgent: 'audit-test-agent',
    });
    userBCookie = `secureshare_session=${sb.rawSessionToken}`;
    userBCsrf = sb.csrfToken;
  });

  afterAll(async () => {
    for (const key of createdKeys) {
      try {
        await s3.deleteObject(key);
      } catch {
        // Ignore already-deleted objects
      }
    }
    if (prisma) {
      await prisma.auditLog.deleteMany({
        where: {
          OR: [
            { actorId: { in: [userAId, userBId] } },
            { fileId: { in: createdFileIds } },
            { targetType: 'share_link', metadata: { path: ['reason'], equals: 'malformed_token' } },
          ],
        },
      });
      await prisma.shareLink.deleteMany({
        where: { createdById: { in: [userAId, userBId] } },
      });
      await prisma.file.deleteMany({
        where: { ownerId: { in: [userAId, userBId] } },
      });
      await prisma.user.deleteMany({
        where: { id: { in: [userAId, userBId] } },
      });
    }
    if (app) {
      await app.close();
    }
    if (redis) {
      const keys = await redis.keys(`${redisPrefix}:*`);
      if (keys.length > 0) {
        await redis.del(...keys);
      }
      redis.disconnect();
    }
  });

  it('rejects unauthenticated audit log requests and records sanitized lifecycle events', async () => {
    await request(app.getHttpServer()).get(AUDIT_LOGS_ENDPOINT).expect(401);

    // Upload initiate + PUT + complete
    const initRes = await request(app.getHttpServer())
      .post(FILES_ENDPOINTS.initiateUpload)
      .set('Origin', webOrigin)
      .set('Cookie', [userACookie])
      .set(CSRF_HEADER_NAME, userACsrf)
      .set('User-Agent', 'audit-test-agent')
      .send({
        originalName: 'audited.pdf',
        contentType: 'application/pdf',
        sizeBytes: PDF_BYTES.length,
      })
      .expect(201);
    const init = initRes.body as InitiateUploadResponse;
    createdFileIds.push(init.fileId);
    const dbFile = await prisma.file.findUniqueOrThrow({
      where: { id: init.fileId },
    });
    createdKeys.push(dbFile.storageKey);

    expect(
      (
        await fetch(init.uploadUrl, {
          method: 'PUT',
          headers: init.uploadHeaders,
          body: new Uint8Array(PDF_BYTES),
        })
      ).ok,
    ).toBe(true);

    await request(app.getHttpServer())
      .post(FILES_ENDPOINTS.completeUpload(init.fileId))
      .set('Origin', webOrigin)
      .set('Cookie', [userACookie])
      .set(CSRF_HEADER_NAME, userACsrf)
      .expect(200);

    // Metadata view + download authorization
    await request(app.getHttpServer())
      .get(FILES_ENDPOINTS.metadata(init.fileId))
      .set('Cookie', [userACookie])
      .expect(200);
    await request(app.getHttpServer())
      .get(FILES_ENDPOINTS.download(init.fileId))
      .set('Cookie', [userACookie])
      .expect(200);

    // Denied access by User B
    await request(app.getHttpServer())
      .get(FILES_ENDPOINTS.download(init.fileId))
      .set('Cookie', [userBCookie])
      .expect(404);

    // Share create + public access + public download + malformed access + revoke
    const shareRes = await request(app.getHttpServer())
      .post(SHARE_ENDPOINTS.fileShares(init.fileId))
      .set('Origin', webOrigin)
      .set('Cookie', [userACookie])
      .set(CSRF_HEADER_NAME, userACsrf)
      .send({ expiresInSeconds: 3600 })
      .expect(201);
    const createdShare = shareRes.body as CreateShareLinkResponse;
    const rawToken = createdShare.shareUrl.split('/share/')[1] ?? '';

    await request(app.getHttpServer())
      .get(SHARE_ENDPOINTS.publicMetadata(rawToken))
      .expect(200);
    await request(app.getHttpServer())
      .get(SHARE_ENDPOINTS.publicDownload(rawToken))
      .expect(200);
    await request(app.getHttpServer())
      .get(SHARE_ENDPOINTS.publicMetadata('bad-token'))
      .expect(400);

    await request(app.getHttpServer())
      .delete(SHARE_ENDPOINTS.revokeShare(init.fileId, createdShare.share.id))
      .set('Origin', webOrigin)
      .set('Cookie', [userACookie])
      .set(CSRF_HEADER_NAME, userACsrf)
      .expect(200);

    // Verify public share audit rows exist and never contain raw bearer token
    const shareAuditRows = await prisma.auditLog.findMany({
      where: {
        fileId: init.fileId,
        actorId: null,
      },
    });
    expect(shareAuditRows.map((r) => r.action)).toEqual(
      expect.arrayContaining([
        AUDIT_ACTIONS.shareAccessSucceeded,
        AUDIT_ACTIONS.shareDownloadAuthorized,
      ]),
    );
    expect(JSON.stringify(shareAuditRows)).not.toContain(rawToken);
    expect(JSON.stringify(shareAuditRows)).not.toContain(dbFile.storageKey);

    // Verify User A's audit log endpoint returns newest first, no secrets, and NO User B logs
    const listARes = await request(app.getHttpServer())
      .get(`${AUDIT_LOGS_ENDPOINT}?page=1&limit=20`)
      .set('Cookie', [userACookie])
      .expect(200);
    expect(listARes.headers['cache-control']).toBe('no-store');
    const bodyA = listARes.body as ListAuditLogsResponse;
    const actionsA = bodyA.logs.map((item) => item.action);
    expect(actionsA).toEqual(
      expect.arrayContaining([
        AUDIT_ACTIONS.fileUploadInitiated,
        AUDIT_ACTIONS.fileUploadCompleted,
        AUDIT_ACTIONS.fileMetadataViewed,
        AUDIT_ACTIONS.fileDownloadAuthorized,
        AUDIT_ACTIONS.shareCreated,
        AUDIT_ACTIONS.shareRevoked,
      ]),
    );
    expect(actionsA).not.toContain(AUDIT_ACTIONS.fileAccessDenied);
    expect(JSON.stringify(bodyA)).not.toContain(rawToken);
    expect(JSON.stringify(bodyA)).not.toContain(dbFile.storageKey);
    if (process.env.S3_SECRET_ACCESS_KEY) {
      expect(JSON.stringify(bodyA)).not.toContain(
        process.env.S3_SECRET_ACCESS_KEY,
      );
    }

    // Verify newest-first ordering
    for (let i = 1; i < bodyA.logs.length; i++) {
      const prev = Date.parse(bodyA.logs[i - 1]!.createdAt);
      const curr = Date.parse(bodyA.logs[i]!.createdAt);
      expect(prev).toBeGreaterThanOrEqual(curr);
    }

    // Verify User B only sees User B's denied access event
    const listBRes = await request(app.getHttpServer())
      .get(AUDIT_LOGS_ENDPOINT)
      .set('Cookie', [userBCookie])
      .expect(200);
    const bodyB = listBRes.body as ListAuditLogsResponse;
    expect(bodyB.logs).toHaveLength(1);
    expect(bodyB.logs[0]).toMatchObject({
      action: AUDIT_ACTIONS.fileAccessDenied,
      outcome: 'FAILURE',
    });

    // Pagination & strict max limit validation
    const page1 = await request(app.getHttpServer())
      .get(`${AUDIT_LOGS_ENDPOINT}?page=1&limit=2`)
      .set('Cookie', [userACookie])
      .expect(200);
    expect(page1.body.logs).toHaveLength(2);
    expect(page1.body.pagination.total).toBeGreaterThanOrEqual(6);

    await request(app.getHttpServer())
      .get(`${AUDIT_LOGS_ENDPOINT}?limit=101`)
      .set('Cookie', [userACookie])
      .expect(400);
    await request(app.getHttpServer())
      .get(`${AUDIT_LOGS_ENDPOINT}?page=0`)
      .set('Cookie', [userACookie])
      .expect(400);
    await request(app.getHttpServer())
      .get(`${AUDIT_LOGS_ENDPOINT}?action=invalid`)
      .set('Cookie', [userACookie])
      .expect(400);

    // Logout records audit event
    await request(app.getHttpServer())
      .post('/api/v1/auth/logout')
      .set('Origin', webOrigin)
      .set('Cookie', [userBCookie])
      .set(CSRF_HEADER_NAME, userBCsrf)
      .expect(200);
    const logoutEvent = await prisma.auditLog.findFirst({
      where: {
        actorId: userBId,
        action: AUDIT_ACTIONS.authLogoutSucceeded,
      },
    });
    expect(logoutEvent).not.toBeNull();
    expect(logoutEvent?.outcome).toBe('SUCCESS');
  });
});
