import 'reflect-metadata';
import { resolve } from 'node:path';
import { config } from 'dotenv';
import { INestApplication } from '@nestjs/common';
import { Test } from '@nestjs/testing';
import {
  API_PREFIX,
  CSRF_HEADER_NAME,
  FILES_ENDPOINTS,
  MAX_UPLOAD_SIZE_BYTES,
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

const PDF_BYTES = Buffer.from('%PDF-1.7\n%SecureShare integration test\n%%EOF\n', 'ascii');
const PNG_BYTES = Buffer.from([
  0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a,
  0x00, 0x00, 0x00, 0x0d, 0x49, 0x48, 0x44, 0x52,
]);
const ELF_BYTES = Buffer.from([0x7f, 0x45, 0x4c, 0x46, 0x02, 0x01, 0x01, 0x00]);

describe('File Uploads (PostgreSQL + MinIO integration)', () => {
  const webOrigin = process.env.WEB_ORIGIN ?? 'http://localhost:5173';
  const runPrefix = `upload-e2e-${Date.now()}`;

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
        displayName: 'Upload Owner',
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
        where: { actorId: { in: [ownerId, otherId] } },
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

  async function initiate(
    cookie: string,
    csrf: string,
    body: { originalName: string; contentType: string; sizeBytes: number },
  ): Promise<InitiateUploadResponse> {
    const res = await request(app.getHttpServer())
      .post(FILES_ENDPOINTS.initiateUpload)
      .set('Origin', webOrigin)
      .set('Cookie', [cookie])
      .set(CSRF_HEADER_NAME, csrf)
      .send(body)
      .expect(201);

    const payload = res.body as InitiateUploadResponse;
    const dbRow = await prisma.file.findUniqueOrThrow({
      where: { id: payload.fileId },
    });
    createdKeys.push(dbRow.storageKey);
    return payload;
  }

  async function putToPresignedUrl(
    uploadUrl: string,
    headers: Record<string, string>,
    body: Buffer,
  ): Promise<Response> {
    return fetch(uploadUrl, {
      method: 'PUT',
      headers,
      body: new Uint8Array(body),
    });
  }

  it('rejects unauthenticated and CSRF-invalid upload requests', async () => {
    await request(app.getHttpServer()).get(FILES_ENDPOINTS.list).expect(401);
    await request(app.getHttpServer())
      .post(FILES_ENDPOINTS.initiateUpload)
      .set('Origin', webOrigin)
      .send({
        originalName: 'a.pdf',
        contentType: 'application/pdf',
        sizeBytes: 10,
      })
      .expect(401);

    await request(app.getHttpServer())
      .post(FILES_ENDPOINTS.initiateUpload)
      .set('Origin', webOrigin)
      .set('Cookie', [ownerCookie])
      .send({
        originalName: 'a.pdf',
        contentType: 'application/pdf',
        sizeBytes: 10,
      })
      .expect(403);

    await request(app.getHttpServer())
      .post(FILES_ENDPOINTS.initiateUpload)
      .set('Origin', webOrigin)
      .set('Cookie', [ownerCookie])
      .set(CSRF_HEADER_NAME, 'wrong-csrf')
      .send({
        originalName: 'a.pdf',
        contentType: 'application/pdf',
        sizeBytes: 10,
      })
      .expect(403);
  });

  it('rejects unsupported types, oversized files, and invalid filenames', async () => {
    await request(app.getHttpServer())
      .post(FILES_ENDPOINTS.initiateUpload)
      .set('Origin', webOrigin)
      .set('Cookie', [ownerCookie])
      .set(CSRF_HEADER_NAME, ownerCsrf)
      .send({
        originalName: 'script.exe',
        contentType: 'application/x-msdownload',
        sizeBytes: 100,
      })
      .expect(400);

    await request(app.getHttpServer())
      .post(FILES_ENDPOINTS.initiateUpload)
      .set('Origin', webOrigin)
      .set('Cookie', [ownerCookie])
      .set(CSRF_HEADER_NAME, ownerCsrf)
      .send({
        originalName: 'huge.pdf',
        contentType: 'application/pdf',
        sizeBytes: MAX_UPLOAD_SIZE_BYTES + 1,
      })
      .expect(400);

    await request(app.getHttpServer())
      .post(FILES_ENDPOINTS.initiateUpload)
      .set('Origin', webOrigin)
      .set('Cookie', [ownerCookie])
      .set(CSRF_HEADER_NAME, ownerCsrf)
      .send({
        originalName: '../../etc/passwd',
        contentType: 'text/plain',
        sizeBytes: 10,
      })
      .expect(400);
  });

  it('uploads PDF directly to MinIO, blocks overwrite, verifies signature, keeps bucket private, and handles idempotent completion', async () => {
    const initiated = await initiate(ownerCookie, ownerCsrf, {
      originalName: 'confidential-report.pdf',
      contentType: 'application/pdf',
      sizeBytes: PDF_BYTES.length,
    });

    expect(initiated.uploadMethod).toBe('PUT');
    expect(initiated.expiresInSeconds).toBe(120);

    const dbPending = await prisma.file.findUniqueOrThrow({
      where: { id: initiated.fileId },
    });
    expect(dbPending.status).toBe('PENDING');
    expect(dbPending.storageKey).toMatch(/^uploads\/[0-9a-f]{64}$/);
    expect(dbPending.storageKey).not.toContain('confidential');

    // PENDING file must not appear in list
    const pendingList = await request(app.getHttpServer())
      .get(FILES_ENDPOINTS.list)
      .set('Cookie', [ownerCookie])
      .expect(200);
    expect(pendingList.body.files).toHaveLength(0);

    // Real direct PUT to MinIO
    const putRes = await putToPresignedUrl(
      initiated.uploadUrl,
      initiated.uploadHeaders,
      PDF_BYTES,
    );
    expect(putRes.ok).toBe(true);

    // Overwrite attempt with If-None-Match: * must fail
    const overwriteRes = await putToPresignedUrl(
      initiated.uploadUrl,
      initiated.uploadHeaders,
      PDF_BYTES,
    );
    expect(overwriteRes.status).toBe(412);

    // Private bucket: anonymous GET without signature must be rejected
    const unsignedObjectUrl = initiated.uploadUrl.split('?')[0] ?? '';
    const anonRes = await fetch(unsignedObjectUrl);
    expect(anonRes.status).toBe(403);

    // Another user cannot complete or cancel owner's upload
    await request(app.getHttpServer())
      .post(FILES_ENDPOINTS.completeUpload(initiated.fileId))
      .set('Origin', webOrigin)
      .set('Cookie', [otherCookie])
      .set(CSRF_HEADER_NAME, otherCsrf)
      .expect(403);

    await request(app.getHttpServer())
      .delete(FILES_ENDPOINTS.cancelUpload(initiated.fileId))
      .set('Origin', webOrigin)
      .set('Cookie', [otherCookie])
      .set(CSRF_HEADER_NAME, otherCsrf)
      .expect(403);

    // Owner completes upload
    const completeRes = await request(app.getHttpServer())
      .post(FILES_ENDPOINTS.completeUpload(initiated.fileId))
      .set('Origin', webOrigin)
      .set('Cookie', [ownerCookie])
      .set(CSRF_HEADER_NAME, ownerCsrf)
      .expect(200);

    expect(completeRes.body.file).toMatchObject({
      id: initiated.fileId,
      originalName: 'confidential-report.pdf',
      mimeType: 'application/pdf',
      sizeBytes: PDF_BYTES.length,
      status: 'AVAILABLE',
    });
    expect(completeRes.body.file).not.toHaveProperty('storageKey');

    // Repeated completion is idempotent
    const repeatRes = await request(app.getHttpServer())
      .post(FILES_ENDPOINTS.completeUpload(initiated.fileId))
      .set('Origin', webOrigin)
      .set('Cookie', [ownerCookie])
      .set(CSRF_HEADER_NAME, ownerCsrf)
      .expect(200);
    expect(repeatRes.body.file.id).toBe(initiated.fileId);

    // Appears for owner, not for other user
    const ownerList = await request(app.getHttpServer())
      .get(FILES_ENDPOINTS.list)
      .set('Cookie', [ownerCookie])
      .expect(200);
    expect(ownerList.body.files).toHaveLength(1);
    expect(ownerList.body.files[0]).not.toHaveProperty('storageKey');

    const otherList = await request(app.getHttpServer())
      .get(FILES_ENDPOINTS.list)
      .set('Cookie', [otherCookie])
      .expect(200);
    expect(otherList.body.files).toHaveLength(0);

    // General deletion of AVAILABLE file is rejected
    await request(app.getHttpServer())
      .delete(FILES_ENDPOINTS.cancelUpload(initiated.fileId))
      .set('Origin', webOrigin)
      .set('Cookie', [ownerCookie])
      .set(CSRF_HEADER_NAME, ownerCsrf)
      .expect(409);
  });

  it('rejects MIME spoofing and invalid signatures, deleting invalid objects from MinIO', async () => {
    // PNG bytes spoofed as PDF
    const spoofed = await initiate(ownerCookie, ownerCsrf, {
      originalName: 'fake.pdf',
      contentType: 'application/pdf',
      sizeBytes: PNG_BYTES.length,
    });
    const spoofDb = await prisma.file.findUniqueOrThrow({
      where: { id: spoofed.fileId },
    });
    const putSpoof = await putToPresignedUrl(
      spoofed.uploadUrl,
      spoofed.uploadHeaders,
      PNG_BYTES,
    );
    expect(putSpoof.ok).toBe(true);

    await request(app.getHttpServer())
      .post(FILES_ENDPOINTS.completeUpload(spoofed.fileId))
      .set('Origin', webOrigin)
      .set('Cookie', [ownerCookie])
      .set(CSRF_HEADER_NAME, ownerCsrf)
      .expect(422);

    expect(await s3.headObject(spoofDb.storageKey)).toBeNull();
    const failedSpoof = await prisma.file.findUniqueOrThrow({
      where: { id: spoofed.fileId },
    });
    expect(failedSpoof.status).toBe('FAILED');
    expect(failedSpoof.failureReason).toBe('mime_type_mismatch');

    // ELF binary spoofed as plain text
    const invalid = await initiate(ownerCookie, ownerCsrf, {
      originalName: 'notes.txt',
      contentType: 'text/plain',
      sizeBytes: ELF_BYTES.length,
    });
    const invalidDb = await prisma.file.findUniqueOrThrow({
      where: { id: invalid.fileId },
    });
    const putInvalid = await putToPresignedUrl(
      invalid.uploadUrl,
      invalid.uploadHeaders,
      ELF_BYTES,
    );
    expect(putInvalid.ok).toBe(true);

    await request(app.getHttpServer())
      .post(FILES_ENDPOINTS.completeUpload(invalid.fileId))
      .set('Origin', webOrigin)
      .set('Cookie', [ownerCookie])
      .set(CSRF_HEADER_NAME, ownerCsrf)
      .expect(422);

    expect(await s3.headObject(invalidDb.storageKey)).toBeNull();
    const failedInvalid = await prisma.file.findUniqueOrThrow({
      where: { id: invalid.fileId },
    });
    expect(failedInvalid.status).toBe('FAILED');
    expect(failedInvalid.failureReason).toBe('invalid_file_signature');
  });

  it('rejects missing objects and allows owner to cancel a pending upload', async () => {
    const missing = await initiate(ownerCookie, ownerCsrf, {
      originalName: 'never-uploaded.txt',
      contentType: 'text/plain',
      sizeBytes: 12,
    });
    await request(app.getHttpServer())
      .post(FILES_ENDPOINTS.completeUpload(missing.fileId))
      .set('Origin', webOrigin)
      .set('Cookie', [ownerCookie])
      .set(CSRF_HEADER_NAME, ownerCsrf)
      .expect(400);

    const stillPending = await prisma.file.findUniqueOrThrow({
      where: { id: missing.fileId },
    });
    expect(stillPending.status).toBe('PENDING');

    const cancelBytes = Buffer.from('cancel me', 'utf8');
    const toCancel = await initiate(ownerCookie, ownerCsrf, {
      originalName: 'cancel.txt',
      contentType: 'text/plain',
      sizeBytes: cancelBytes.length,
    });
    const cancelDb = await prisma.file.findUniqueOrThrow({
      where: { id: toCancel.fileId },
    });
    const putRes = await putToPresignedUrl(
      toCancel.uploadUrl,
      toCancel.uploadHeaders,
      cancelBytes,
    );
    expect(putRes.ok).toBe(true);

    await request(app.getHttpServer())
      .delete(FILES_ENDPOINTS.cancelUpload(toCancel.fileId))
      .set('Origin', webOrigin)
      .set('Cookie', [ownerCookie])
      .set(CSRF_HEADER_NAME, ownerCsrf)
      .expect(200);

    expect(await s3.headObject(cancelDb.storageKey)).toBeNull();
    const cancelledRow = await prisma.file.findUniqueOrThrow({
      where: { id: toCancel.fileId },
    });
    expect(cancelledRow.status).toBe('DELETED');
  });

  it('streams and validates full text/plain files larger than 64 KiB against MinIO', async () => {
    // 1. Valid UTF-8 text > 64 KiB with multibyte character right across the 65536-byte boundary
    const prefix = Buffer.alloc(65535, 0x61); // 'a' up to byte 65534
    const multiByte = Buffer.from('🚀 café € ✓\n', 'utf8'); // 4-byte emoji starts at 65535
    const suffix = Buffer.from('end-of-file\n'.repeat(1000), 'utf8');
    const validLargeText = Buffer.concat([prefix, multiByte, suffix]);
    expect(validLargeText.length).toBeGreaterThan(70_000);

    const validInit = await initiate(ownerCookie, ownerCsrf, {
      originalName: 'large-valid.txt',
      contentType: 'text/plain',
      sizeBytes: validLargeText.length,
    });
    expect(
      (
        await putToPresignedUrl(
          validInit.uploadUrl,
          validInit.uploadHeaders,
          validLargeText,
        )
      ).ok,
    ).toBe(true);

    const validComplete = await request(app.getHttpServer())
      .post(FILES_ENDPOINTS.completeUpload(validInit.fileId))
      .set('Origin', webOrigin)
      .set('Cookie', [ownerCookie])
      .set(CSRF_HEADER_NAME, ownerCsrf)
      .expect(200);
    expect(validComplete.body.file).toMatchObject({
      id: validInit.fileId,
      mimeType: 'text/plain',
      sizeBytes: validLargeText.length,
      status: 'AVAILABLE',
    });

    // 2. Invalid UTF-8 appearing after 64 KiB must fail, delete object, and mark FAILED
    const invalidUtf8Large = Buffer.concat([
      Buffer.alloc(66_000, 0x62),
      Buffer.from([0xff, 0xfe]),
      Buffer.from('\ntail', 'utf8'),
    ]);
    const badUtf8Init = await initiate(ownerCookie, ownerCsrf, {
      originalName: 'bad-utf8-late.txt',
      contentType: 'text/plain',
      sizeBytes: invalidUtf8Large.length,
    });
    const badUtf8Db = await prisma.file.findUniqueOrThrow({
      where: { id: badUtf8Init.fileId },
    });
    expect(
      (
        await putToPresignedUrl(
          badUtf8Init.uploadUrl,
          badUtf8Init.uploadHeaders,
          invalidUtf8Large,
        )
      ).ok,
    ).toBe(true);

    await request(app.getHttpServer())
      .post(FILES_ENDPOINTS.completeUpload(badUtf8Init.fileId))
      .set('Origin', webOrigin)
      .set('Cookie', [ownerCookie])
      .set(CSRF_HEADER_NAME, ownerCsrf)
      .expect(422);

    expect(await s3.headObject(badUtf8Db.storageKey)).toBeNull();
    const badUtf8Row = await prisma.file.findUniqueOrThrow({
      where: { id: badUtf8Init.fileId },
    });
    expect(badUtf8Row.status).toBe('FAILED');
    expect(badUtf8Row.failureReason).toBe('invalid_file_signature');

    // 3. Binary/NUL byte appearing after 64 KiB must fail, delete object, and mark FAILED
    const lateNulLarge = Buffer.concat([
      Buffer.alloc(68_000, 0x63),
      Buffer.from([0x00]),
      Buffer.from('after-nul', 'utf8'),
    ]);
    const badNulInit = await initiate(ownerCookie, ownerCsrf, {
      originalName: 'late-nul.txt',
      contentType: 'text/plain',
      sizeBytes: lateNulLarge.length,
    });
    const badNulDb = await prisma.file.findUniqueOrThrow({
      where: { id: badNulInit.fileId },
    });
    expect(
      (
        await putToPresignedUrl(
          badNulInit.uploadUrl,
          badNulInit.uploadHeaders,
          lateNulLarge,
        )
      ).ok,
    ).toBe(true);

    await request(app.getHttpServer())
      .post(FILES_ENDPOINTS.completeUpload(badNulInit.fileId))
      .set('Origin', webOrigin)
      .set('Cookie', [ownerCookie])
      .set(CSRF_HEADER_NAME, ownerCsrf)
      .expect(422);

    expect(await s3.headObject(badNulDb.storageKey)).toBeNull();
    const badNulRow = await prisma.file.findUniqueOrThrow({
      where: { id: badNulInit.fileId },
    });
    expect(badNulRow.status).toBe('FAILED');
    expect(badNulRow.failureReason).toBe('invalid_file_signature');

    // 4. Disallowed control byte after 64 KiB must fail, delete object, and mark FAILED
    const lateCtrlLarge = Buffer.concat([
      Buffer.alloc(66_500, 0x64),
      Buffer.from([0x07]),
      Buffer.from('after-ctrl', 'utf8'),
    ]);
    const badCtrlInit = await initiate(ownerCookie, ownerCsrf, {
      originalName: 'late-ctrl.txt',
      contentType: 'text/plain',
      sizeBytes: lateCtrlLarge.length,
    });
    const badCtrlDb = await prisma.file.findUniqueOrThrow({
      where: { id: badCtrlInit.fileId },
    });
    expect(
      (
        await putToPresignedUrl(
          badCtrlInit.uploadUrl,
          badCtrlInit.uploadHeaders,
          lateCtrlLarge,
        )
      ).ok,
    ).toBe(true);

    await request(app.getHttpServer())
      .post(FILES_ENDPOINTS.completeUpload(badCtrlInit.fileId))
      .set('Origin', webOrigin)
      .set('Cookie', [ownerCookie])
      .set(CSRF_HEADER_NAME, ownerCsrf)
      .expect(422);

    expect(await s3.headObject(badCtrlDb.storageKey)).toBeNull();
    const badCtrlRow = await prisma.file.findUniqueOrThrow({
      where: { id: badCtrlInit.fileId },
    });
    expect(badCtrlRow.status).toBe('FAILED');
    expect(badCtrlRow.failureReason).toBe('invalid_file_signature');
  });
});
