import 'reflect-metadata';
import { resolve } from 'node:path';
import { config } from 'dotenv';
import { INestApplication } from '@nestjs/common';
import { Test } from '@nestjs/testing';
import {
  API_PREFIX,
  CSRF_HEADER_NAME,
  FILES_ENDPOINTS,
  SHARE_ENDPOINTS,
  type CreateShareLinkResponse,
  type InitiateUploadResponse,
  type PublicShareDownloadResponse,
} from '@secureshare/shared';
import cookieParser from 'cookie-parser';
import request from 'supertest';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { AppModule } from '../src/app.module.js';
import { sha256Hex } from '../src/auth/crypto.util.js';
import { SessionService } from '../src/auth/session.service.js';
import { PrismaService } from '../src/prisma/prisma.service.js';
import { S3Service } from '../src/s3/s3.service.js';

config({ path: resolve(import.meta.dirname, '../../../.env') });

const PDF_BYTES = Buffer.from(
  '%PDF-1.7\n%SecureShare share-link integration test\n%%EOF\n',
  'ascii',
);

describe('Share Links (PostgreSQL + MinIO integration)', () => {
  const webOrigin = process.env.WEB_ORIGIN ?? 'http://localhost:5173';
  const runPrefix = `share-e2e-${Date.now()}`;

  let app: INestApplication;
  let prisma: PrismaService;
  let s3: S3Service;
  let sessions: SessionService;

  let ownerId: string;
  let ownerCookie: string;
  let ownerCsrf: string;

  let otherId: string;
  let otherCookie: string;
  let otherCsrf: string;

  let fileId: string;
  let storageKey: string;
  const createdKeys: string[] = [];

  beforeAll(async () => {
    const moduleRef = await Test.createTestingModule({
      imports: [AppModule],
    }).compile();

    app = moduleRef.createNestApplication();
    app.use(cookieParser());
    app.setGlobalPrefix(API_PREFIX);
    await app.init();

    prisma = app.get(PrismaService);
    s3 = app.get(S3Service);
    sessions = app.get(SessionService);

    const owner = await prisma.user.create({
      data: {
        email: `${runPrefix}-owner@example.com`,
        googleSub: `${runPrefix}-sub-owner`,
        displayName: 'Share Owner',
      },
    });
    ownerId = owner.id;
    const s1 = await sessions.createSession({
      userId: owner.id,
      ipAddress: '127.0.0.1',
      userAgent: 'vitest',
    });
    ownerCookie = `secureshare_session=${s1.rawSessionToken}`;
    ownerCsrf = s1.csrfToken;

    const other = await prisma.user.create({
      data: {
        email: `${runPrefix}-other@example.com`,
        googleSub: `${runPrefix}-sub-other`,
        displayName: 'Other User',
      },
    });
    otherId = other.id;
    const s2 = await sessions.createSession({
      userId: other.id,
      ipAddress: '127.0.0.1',
      userAgent: 'vitest',
    });
    otherCookie = `secureshare_session=${s2.rawSessionToken}`;
    otherCsrf = s2.csrfToken;

    // Upload real PDF to MinIO
    const initRes = await request(app.getHttpServer())
      .post(FILES_ENDPOINTS.initiateUpload)
      .set('Origin', webOrigin)
      .set('Cookie', [ownerCookie])
      .set(CSRF_HEADER_NAME, ownerCsrf)
      .send({
        originalName: 'public-share.pdf',
        contentType: 'application/pdf',
        sizeBytes: PDF_BYTES.length,
      })
      .expect(201);
    const init = initRes.body as InitiateUploadResponse;
    fileId = init.fileId;
    const dbFile = await prisma.file.findUniqueOrThrow({ where: { id: fileId } });
    storageKey = dbFile.storageKey;
    createdKeys.push(storageKey);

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
      .post(FILES_ENDPOINTS.completeUpload(fileId))
      .set('Origin', webOrigin)
      .set('Cookie', [ownerCookie])
      .set(CSRF_HEADER_NAME, ownerCsrf)
      .expect(200);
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
            { actorId: { in: [ownerId, otherId] } },
            { fileId },
            {
              actorId: null,
              targetType: 'share_link',
              fileId: null,
            },
          ],
        },
      });
      await prisma.shareLink.deleteMany({
        where: { createdById: { in: [ownerId, otherId] } },
      });
      await prisma.file.deleteMany({
        where: { ownerId: { in: [ownerId, otherId] } },
      });
      await prisma.user.deleteMany({
        where: { id: { in: [ownerId, otherId] } },
      });
    }
    if (app) {
      await app.close();
    }
  });

  it('requires authentication, CSRF, ownership, and AVAILABLE status for share management', async () => {
    await request(app.getHttpServer())
      .post(SHARE_ENDPOINTS.fileShares(fileId))
      .set('Origin', webOrigin)
      .send({})
      .expect(401);
    await request(app.getHttpServer())
      .get(SHARE_ENDPOINTS.fileShares(fileId))
      .expect(401);
    await request(app.getHttpServer())
      .delete(
        SHARE_ENDPOINTS.revokeShare(
          fileId,
          '11111111-1111-4111-8111-111111111111',
        ),
      )
      .set('Origin', webOrigin)
      .expect(401);

    await request(app.getHttpServer())
      .post(SHARE_ENDPOINTS.fileShares(fileId))
      .set('Origin', webOrigin)
      .set('Cookie', [ownerCookie])
      .send({})
      .expect(403);

    await request(app.getHttpServer())
      .post(SHARE_ENDPOINTS.fileShares(fileId))
      .set('Origin', webOrigin)
      .set('Cookie', [ownerCookie])
      .set(CSRF_HEADER_NAME, 'wrong-csrf')
      .send({})
      .expect(403);

    // Other user cannot create or list share links
    await request(app.getHttpServer())
      .post(SHARE_ENDPOINTS.fileShares(fileId))
      .set('Origin', webOrigin)
      .set('Cookie', [otherCookie])
      .set(CSRF_HEADER_NAME, otherCsrf)
      .send({})
      .expect(404);
    await request(app.getHttpServer())
      .get(SHARE_ENDPOINTS.fileShares(fileId))
      .set('Cookie', [otherCookie])
      .expect(404);

    // Non-AVAILABLE files cannot be shared
    for (const status of ['PENDING', 'FAILED', 'DELETED'] as const) {
      const row = await prisma.file.create({
        data: {
          ownerId,
          originalName: `${status.toLowerCase()}.pdf`,
          storageKey: `uploads/${runPrefix}-${status.toLowerCase()}-${Date.now()}`,
          declaredMimeType: 'application/pdf',
          mimeType: 'application/pdf',
          sizeBytes: BigInt(10),
          status,
        },
      });
      await request(app.getHttpServer())
        .post(SHARE_ENDPOINTS.fileShares(row.id))
        .set('Origin', webOrigin)
        .set('Cookie', [ownerCookie])
        .set(CSRF_HEADER_NAME, ownerCsrf)
        .send({})
        .expect(400);
    }
  });

  it('creates hashed share link, serves public metadata & MinIO download, handles expiry/inactive owner/revocation, and preserves owner download', async () => {
    // Spoofed Host header must not affect generated shareUrl
    const createRes = await request(app.getHttpServer())
      .post(SHARE_ENDPOINTS.fileShares(fileId))
      .set('Origin', webOrigin)
      .set('Host', 'evil.example')
      .set('Cookie', [ownerCookie])
      .set(CSRF_HEADER_NAME, ownerCsrf)
      .send({ expiresInSeconds: 3600 })
      .expect(201);

    expect(createRes.headers['cache-control']).toBe('no-store');
    const created = createRes.body as CreateShareLinkResponse;
    expect(created.shareUrl.startsWith(`${webOrigin}/share/`)).toBe(true);
    expect(created.share).not.toHaveProperty('tokenHash');

    const rawToken = created.shareUrl.split('/share/')[1] ?? '';
    expect(rawToken).toMatch(/^[A-Za-z0-9_-]{43}$/);

    const dbLink = await prisma.shareLink.findUniqueOrThrow({
      where: { id: created.share.id },
    });
    expect(dbLink.tokenHash).toBe(sha256Hex(rawToken));
    expect(dbLink.tokenHash).not.toBe(rawToken);

    // Listing exposes safe metadata only
    const listRes = await request(app.getHttpServer())
      .get(SHARE_ENDPOINTS.fileShares(fileId))
      .set('Cookie', [ownerCookie])
      .expect(200);
    expect(listRes.headers['cache-control']).toBe('no-store');
    expect(listRes.body.shares[0]).not.toHaveProperty('tokenHash');
    expect(JSON.stringify(listRes.body)).not.toContain(rawToken);

    // Public unauthenticated metadata endpoint
    const pubMetaRes = await request(app.getHttpServer())
      .get(SHARE_ENDPOINTS.publicMetadata(rawToken))
      .expect(200);
    expect(pubMetaRes.headers['cache-control']).toBe('no-store');
    expect(pubMetaRes.body.file).toEqual({
      originalName: 'public-share.pdf',
      mimeType: 'application/pdf',
      sizeBytes: PDF_BYTES.length,
    });
    expect(JSON.stringify(pubMetaRes.body)).not.toContain(storageKey);
    expect(JSON.stringify(pubMetaRes.body)).not.toContain(dbLink.tokenHash);

    // Public unauthenticated download endpoint returns real MinIO bytes
    const pubDlRes = await request(app.getHttpServer())
      .get(SHARE_ENDPOINTS.publicDownload(rawToken))
      .expect(200);
    expect(pubDlRes.headers['cache-control']).toBe('no-store');
    const pubDl = pubDlRes.body as PublicShareDownloadResponse;
    expect(pubDl.expiresInSeconds).toBeGreaterThanOrEqual(60);
    expect(pubDl.expiresInSeconds).toBeLessThanOrEqual(120);
    expect(pubDl).not.toHaveProperty('storageKey');
    expect(pubDl).not.toHaveProperty('bucket');
    expect(pubDl).not.toHaveProperty('tokenHash');
    expect(JSON.stringify(pubDl)).not.toContain(dbLink.tokenHash);
    expect(JSON.stringify(pubDl)).not.toContain(rawToken);
    if (process.env.S3_SECRET_ACCESS_KEY) {
      expect(JSON.stringify(pubDl)).not.toContain(
        process.env.S3_SECRET_ACCESS_KEY,
      );
    }

    const minioRes = await fetch(pubDl.downloadUrl);
    expect(minioRes.status).toBe(200);
    expect(minioRes.headers.get('content-type')).toBe('application/pdf');
    expect(minioRes.headers.get('content-disposition')).toContain('attachment;');
    expect(Buffer.from(await minioRes.arrayBuffer()).equals(PDF_BYTES)).toBe(
      true,
    );

    // Malformed & unknown tokens
    await request(app.getHttpServer())
      .get(SHARE_ENDPOINTS.publicMetadata('malformed-token'))
      .expect(400);
    await request(app.getHttpServer())
      .get(SHARE_ENDPOINTS.publicMetadata('Z'.repeat(43)))
      .expect(404);

    // Inactive owner disables share access
    await prisma.user.update({ where: { id: ownerId }, data: { isActive: false } });
    await request(app.getHttpServer())
      .get(SHARE_ENDPOINTS.publicDownload(rawToken))
      .expect(404);
    await prisma.user.update({ where: { id: ownerId }, data: { isActive: true } });

    // Other user cannot revoke owner's share link
    await request(app.getHttpServer())
      .delete(SHARE_ENDPOINTS.revokeShare(fileId, created.share.id))
      .set('Origin', webOrigin)
      .set('Cookie', [otherCookie])
      .set(CSRF_HEADER_NAME, otherCsrf)
      .expect(404);

    // Revoke requires CSRF
    await request(app.getHttpServer())
      .delete(SHARE_ENDPOINTS.revokeShare(fileId, created.share.id))
      .set('Origin', webOrigin)
      .set('Cookie', [ownerCookie])
      .expect(403);

    // Owner revokes -> immediate 410 on public endpoints
    const revokeRes = await request(app.getHttpServer())
      .delete(SHARE_ENDPOINTS.revokeShare(fileId, created.share.id))
      .set('Origin', webOrigin)
      .set('Cookie', [ownerCookie])
      .set(CSRF_HEADER_NAME, ownerCsrf)
      .expect(200);
    expect(revokeRes.body.share.status).toBe('REVOKED');

    // Repeated revocation is idempotent
    await request(app.getHttpServer())
      .delete(SHARE_ENDPOINTS.revokeShare(fileId, created.share.id))
      .set('Origin', webOrigin)
      .set('Cookie', [ownerCookie])
      .set(CSRF_HEADER_NAME, ownerCsrf)
      .expect(200);

    await request(app.getHttpServer())
      .get(SHARE_ENDPOINTS.publicMetadata(rawToken))
      .expect(410);
    await request(app.getHttpServer())
      .get(SHARE_ENDPOINTS.publicDownload(rawToken))
      .expect(410);

    // Expired link is rejected and stays unusable
    const secondRes = await request(app.getHttpServer())
      .post(SHARE_ENDPOINTS.fileShares(fileId))
      .set('Origin', webOrigin)
      .set('Cookie', [ownerCookie])
      .set(CSRF_HEADER_NAME, ownerCsrf)
      .send({})
      .expect(201);
    const second = secondRes.body as CreateShareLinkResponse;
    const secondToken = second.shareUrl.split('/share/')[1] ?? '';
    await prisma.shareLink.update({
      where: { id: second.share.id },
      data: { expiresAt: new Date(Date.now() - 60_000) },
    });
    await request(app.getHttpServer())
      .get(SHARE_ENDPOINTS.publicMetadata(secondToken))
      .expect(410);
    await request(app.getHttpServer())
      .get(SHARE_ENDPOINTS.publicDownload(secondToken))
      .expect(410);

    // Existing authenticated owner download continues working
    const ownerDl = await request(app.getHttpServer())
      .get(FILES_ENDPOINTS.download(fileId))
      .set('Cookie', [ownerCookie])
      .expect(200);
    expect(ownerDl.body.downloadUrl).toBeTruthy();

    // Missing S3 object produces 404 and no downloadUrl for active share link
    const thirdRes = await request(app.getHttpServer())
      .post(SHARE_ENDPOINTS.fileShares(fileId))
      .set('Origin', webOrigin)
      .set('Cookie', [ownerCookie])
      .set(CSRF_HEADER_NAME, ownerCsrf)
      .send({})
      .expect(201);
    const thirdToken =
      (thirdRes.body as CreateShareLinkResponse).shareUrl.split('/share/')[1] ??
      '';
    await s3.deleteObject(storageKey);
    const missingRes = await request(app.getHttpServer())
      .get(SHARE_ENDPOINTS.publicDownload(thirdToken))
      .expect(404);
    expect(missingRes.body).not.toHaveProperty('downloadUrl');
  });
});
