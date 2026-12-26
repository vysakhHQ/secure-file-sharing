import 'reflect-metadata';
import { resolve } from 'node:path';
import { config } from 'dotenv';
import { INestApplication } from '@nestjs/common';
import { Test } from '@nestjs/testing';
import {
  API_PREFIX,
  CSRF_HEADER_NAME,
  FILES_ENDPOINTS,
  type DownloadUrlResponse,
  type InitiateUploadResponse,
} from '@secureshare/shared';
import cookieParser from 'cookie-parser';
import request from 'supertest';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { AppModule } from '../src/app.module.js';
import { SessionService } from '../src/auth/session.service.js';
import { PrismaService } from '../src/prisma/prisma.service.js';
import { S3Service } from '../src/s3/s3.service.js';

config({ path: resolve(import.meta.dirname, '../../../.env') });

const PDF_BYTES = Buffer.from(
  '%PDF-1.7\n%SecureShare download integration test\n%%EOF\n',
  'ascii',
);

describe('File Authorization & Downloads (PostgreSQL + MinIO integration)', () => {
  const webOrigin = process.env.WEB_ORIGIN ?? 'http://localhost:5173';
  const runPrefix = `download-e2e-${Date.now()}`;

  let app: INestApplication;
  let prisma: PrismaService;
  let s3: S3Service;
  let sessions: SessionService;

  let ownerId: string;
  let ownerCookie: string;
  let ownerCsrf: string;

  let otherId: string;
  let otherCookie: string;

  let uploadedFileId: string;
  let uploadedStorageKey: string;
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
        displayName: 'Download Owner',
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
        displayName: 'Download Grantee',
      },
    });
    otherId = other.id;
    const s2 = await sessions.createSession({
      userId: other.id,
      ipAddress: '127.0.0.1',
      userAgent: 'vitest',
    });
    otherCookie = `secureshare_session=${s2.rawSessionToken}`;

    // Upload a real PDF via the real upload pipeline to MinIO
    const initRes = await request(app.getHttpServer())
      .post(FILES_ENDPOINTS.initiateUpload)
      .set('Origin', webOrigin)
      .set('Cookie', [ownerCookie])
      .set(CSRF_HEADER_NAME, ownerCsrf)
      .send({
        originalName: 'shared-report.pdf',
        contentType: 'application/pdf',
        sizeBytes: PDF_BYTES.length,
      })
      .expect(201);

    const init = initRes.body as InitiateUploadResponse;
    uploadedFileId = init.fileId;
    const dbRow = await prisma.file.findUniqueOrThrow({
      where: { id: uploadedFileId },
    });
    uploadedStorageKey = dbRow.storageKey;
    createdKeys.push(uploadedStorageKey);

    const putRes = await fetch(init.uploadUrl, {
      method: 'PUT',
      headers: init.uploadHeaders,
      body: new Uint8Array(PDF_BYTES),
    });
    expect(putRes.ok).toBe(true);

    await request(app.getHttpServer())
      .post(FILES_ENDPOINTS.completeUpload(uploadedFileId))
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
        // Ignore already deleted objects
      }
    }
    if (prisma) {
      await prisma.auditLog.deleteMany({
        where: { actorId: { in: [ownerId, otherId] } },
      });
      await prisma.fileGrant.deleteMany({
        where: {
          OR: [{ granteeId: otherId }, { grantedById: ownerId }],
        },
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

  it('rejects unauthenticated metadata and download requests with 401', async () => {
    await request(app.getHttpServer())
      .get(FILES_ENDPOINTS.metadata(uploadedFileId))
      .expect(401);
    await request(app.getHttpServer())
      .get(FILES_ENDPOINTS.download(uploadedFileId))
      .expect(401);
  });

  it('allows owner to retrieve safe metadata and download real bytes from MinIO with safe headers', async () => {
    const metaRes = await request(app.getHttpServer())
      .get(FILES_ENDPOINTS.metadata(uploadedFileId))
      .set('Cookie', [ownerCookie])
      .expect(200);

    expect(metaRes.headers['cache-control']).toBe('no-store');
    expect(metaRes.body.file).toMatchObject({
      id: uploadedFileId,
      originalName: 'shared-report.pdf',
      mimeType: 'application/pdf',
      sizeBytes: PDF_BYTES.length,
      status: 'AVAILABLE',
    });
    expect(metaRes.body.file).not.toHaveProperty('storageKey');
    expect(metaRes.body.file).not.toHaveProperty('bucket');

    const dlRes = await request(app.getHttpServer())
      .get(FILES_ENDPOINTS.download(uploadedFileId))
      .set('Cookie', [ownerCookie])
      .expect(200);

    expect(dlRes.headers['cache-control']).toBe('no-store');
    const payload = dlRes.body as DownloadUrlResponse;
    expect(payload.expiresInSeconds).toBeGreaterThanOrEqual(60);
    expect(payload.expiresInSeconds).toBeLessThanOrEqual(120);
    expect(payload).not.toHaveProperty('storageKey');
    expect(payload).not.toHaveProperty('bucket');

    // Unsigned GET must remain denied (private bucket)
    const unsignedUrl = payload.downloadUrl.split('?')[0] ?? '';
    expect((await fetch(unsignedUrl)).status).toBe(403);

    // Real GET via short-lived presigned URL returns exact content and safe headers
    const fileRes = await fetch(payload.downloadUrl);
    expect(fileRes.status).toBe(200);
    expect(fileRes.headers.get('content-type')).toBe('application/pdf');
    expect(fileRes.headers.get('content-disposition')).toContain('attachment;');
    expect(fileRes.headers.get('content-disposition')).toContain(
      'shared-report.pdf',
    );
    const downloadedBytes = Buffer.from(await fileRes.arrayBuffer());
    expect(downloadedBytes.equals(PDF_BYTES)).toBe(true);
  });

  it('denies unrelated users with 404 and allows valid VIEW grant, rejecting expired/revoked grants and inactive owners', async () => {
    // No grant -> 404 (does not reveal file existence)
    await request(app.getHttpServer())
      .get(FILES_ENDPOINTS.metadata(uploadedFileId))
      .set('Cookie', [otherCookie])
      .expect(404);
    await request(app.getHttpServer())
      .get(FILES_ENDPOINTS.download(uploadedFileId))
      .set('Cookie', [otherCookie])
      .expect(404);

    // Valid VIEW grant -> allowed
    const grant = await prisma.fileGrant.create({
      data: {
        fileId: uploadedFileId,
        granteeId: otherId,
        grantedById: ownerId,
        permission: 'VIEW',
        expiresAt: new Date(Date.now() + 300_000),
      },
    });

    await request(app.getHttpServer())
      .get(FILES_ENDPOINTS.metadata(uploadedFileId))
      .set('Cookie', [otherCookie])
      .expect(200);

    const grantedDl = await request(app.getHttpServer())
      .get(FILES_ENDPOINTS.download(uploadedFileId))
      .set('Cookie', [otherCookie])
      .expect(200);
    const grantedBytes = Buffer.from(
      await (await fetch(grantedDl.body.downloadUrl as string)).arrayBuffer(),
    );
    expect(grantedBytes.equals(PDF_BYTES)).toBe(true);

    // Inactive owner -> denied (404)
    await prisma.user.update({
      where: { id: ownerId },
      data: { isActive: false },
    });
    await request(app.getHttpServer())
      .get(FILES_ENDPOINTS.download(uploadedFileId))
      .set('Cookie', [otherCookie])
      .expect(404);
    await prisma.user.update({
      where: { id: ownerId },
      data: { isActive: true },
    });

    // Expired grant -> denied (404)
    await prisma.fileGrant.update({
      where: { id: grant.id },
      data: { expiresAt: new Date(Date.now() - 60_000) },
    });
    await request(app.getHttpServer())
      .get(FILES_ENDPOINTS.download(uploadedFileId))
      .set('Cookie', [otherCookie])
      .expect(404);

    // Revoked grant -> denied (404)
    await prisma.fileGrant.update({
      where: { id: grant.id },
      data: { expiresAt: null, revokedAt: new Date() },
    });
    await request(app.getHttpServer())
      .get(FILES_ENDPOINTS.download(uploadedFileId))
      .set('Cookie', [otherCookie])
      .expect(404);
  });

  it('rejects arbitrary S3 keys and non-AVAILABLE files (PENDING, FAILED, DELETED)', async () => {
    await request(app.getHttpServer())
      .get(FILES_ENDPOINTS.download(encodeURIComponent(uploadedStorageKey)))
      .set('Cookie', [ownerCookie])
      .expect(400);

    await request(app.getHttpServer())
      .get(FILES_ENDPOINTS.download('not-a-uuid'))
      .set('Cookie', [ownerCookie])
      .expect(400);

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
        .get(FILES_ENDPOINTS.metadata(row.id))
        .set('Cookie', [ownerCookie])
        .expect(404);
      await request(app.getHttpServer())
        .get(FILES_ENDPOINTS.download(row.id))
        .set('Cookie', [ownerCookie])
        .expect(404);
    }
  });

  it('sanitizes malicious filenames on real MinIO Content-Disposition headers and rejects missing S3 objects', async () => {
    const evilName = 'bad\r\nX-Injected: yes"; evil.pdf';
    await prisma.file.update({
      where: { id: uploadedFileId },
      data: { originalName: evilName },
    });

    const dlRes = await request(app.getHttpServer())
      .get(FILES_ENDPOINTS.download(uploadedFileId))
      .set('Cookie', [ownerCookie])
      .expect(200);

    const fileRes = await fetch(dlRes.body.downloadUrl as string);
    expect(fileRes.status).toBe(200);
    expect(fileRes.headers.get('x-injected')).toBeNull();
    const disposition = fileRes.headers.get('content-disposition') ?? '';
    expect(disposition.startsWith('attachment; filename="')).toBe(true);
    expect(disposition).not.toMatch(/[\r\n]/);

    // Delete underlying MinIO object -> API must fail safely with 404 and no downloadUrl
    await s3.deleteObject(uploadedStorageKey);
    const missingRes = await request(app.getHttpServer())
      .get(FILES_ENDPOINTS.download(uploadedFileId))
      .set('Cookie', [ownerCookie])
      .expect(404);
    expect(missingRes.body).not.toHaveProperty('downloadUrl');
  });
});
