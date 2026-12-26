import 'reflect-metadata';
import { createHash, generateKeyPairSync, sign } from 'node:crypto';
import { createServer, type Server } from 'node:http';
import type { AddressInfo } from 'node:net';
import { resolve } from 'node:path';
import { config } from 'dotenv';
import { INestApplication } from '@nestjs/common';
import { Test } from '@nestjs/testing';
import { API_PREFIX, AUTH_ENDPOINTS, CSRF_HEADER_NAME } from '@secureshare/shared';
import cookieParser from 'cookie-parser';
import { Redis } from 'ioredis';
import request from 'supertest';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { AppModule } from '../src/app.module.js';
import { sha256Hex } from '../src/auth/crypto.util.js';
import { OidcService } from '../src/auth/oidc.service.js';
import { AUTH_CONFIG, loadAuthConfig } from '../src/config/auth.config.js';
import { loadRedisConfig, REDIS_CONFIG } from '../src/config/security.config.js';
import { PrismaService } from '../src/prisma/prisma.service.js';

config({ path: resolve(import.meta.dirname, '../../../.env') });

function base64urlJson(value: unknown): string {
  return Buffer.from(JSON.stringify(value), 'utf8').toString('base64url');
}

function getSetCookies(res: request.Response): string[] {
  const header = res.headers['set-cookie'];
  if (!header) {
    return [];
  }
  return Array.isArray(header) ? header : [header];
}

function findCookiePair(setCookies: string[], name: string): {
  rawHeader: string;
  cookiePair: string;
  value: string;
} {
  const rawHeader = setCookies.find((entry) => entry.startsWith(`${name}=`));
  if (!rawHeader) {
    throw new Error(`Cookie "${name}" not found in Set-Cookie: ${setCookies.join('; ')}`);
  }
  const cookiePair = rawHeader.split(';')[0] ?? '';
  const value = cookiePair.slice(name.length + 1);
  return { rawHeader, cookiePair, value };
}

describe('Authentication & Sessions (PostgreSQL e2e)', () => {
  const rsaKey = generateKeyPairSync('rsa', { modulusLength: 2048 });
  const publicJwk = rsaKey.publicKey.export({ format: 'jwk' });
  const kid = 'e2e-key-1';
  const clientId = 'e2e-google-client';
  const clientSecret = 'e2e-google-secret';
  const webOrigin = 'http://localhost:5173';
  const redirectUri = `${webOrigin}${AUTH_ENDPOINTS.googleCallback}`;
  const runPrefix = `e2e-${Date.now()}`;
  const redisPrefix = `secureshare-auth-test-${runPrefix}`;

  let oidcServer: Server;
  let issuer: string;
  let app: INestApplication;
  let prisma: PrismaService;
  let cleanupRedis: Redis;
  const challengeByState = new Map<string, string>();
  let nextIdentity = {
    sub: `${runPrefix}-sub-1`,
    email: `${runPrefix}-alice@example.com`,
    email_verified: true,
    name: 'Alice Initial',
    picture: 'https://lh3.googleusercontent.com/a/alice-initial',
  };

  function signIdToken(claims: Record<string, unknown>): string {
    const header = base64urlJson({ alg: 'RS256', typ: 'JWT', kid });
    const payload = base64urlJson(claims);
    const data = `${header}.${payload}`;
    const signature = sign(
      'RSA-SHA256',
      Buffer.from(data, 'utf8'),
      rsaKey.privateKey,
    ).toString('base64url');
    return `${data}.${signature}`;
  }

  beforeAll(async () => {
    oidcServer = createServer((req, res) => {
      const reqUrl = new URL(req.url ?? '/', issuer);
      res.setHeader('Content-Type', 'application/json');

      if (reqUrl.pathname === '/.well-known/openid-configuration') {
        res.end(
          JSON.stringify({
            issuer,
            authorization_endpoint: `${issuer}/auth`,
            token_endpoint: `${issuer}/token`,
            jwks_uri: `${issuer}/jwks`,
            response_types_supported: ['code'],
            subject_types_supported: ['public'],
            id_token_signing_alg_values_supported: ['RS256'],
            code_challenge_methods_supported: ['S256'],
          }),
        );
        return;
      }

      if (reqUrl.pathname === '/jwks') {
        res.end(
          JSON.stringify({
            keys: [{ ...publicJwk, kid, use: 'sig', alg: 'RS256' }],
          }),
        );
        return;
      }

      if (reqUrl.pathname === '/token' && req.method === 'POST') {
        let body = '';
        req.on('data', (chunk: Buffer) => {
          body += chunk.toString('utf8');
        });
        req.on('end', () => {
          const params = new URLSearchParams(body);
          const code = params.get('code') ?? '';
          const [state, nonce] = code.split('::');
          const verifier = params.get('code_verifier') ?? '';
          const expectedChallenge = state ? challengeByState.get(state) : undefined;
          const computed = createHash('sha256')
            .update(verifier, 'ascii')
            .digest('base64url');

          if (!expectedChallenge || computed !== expectedChallenge) {
            res.statusCode = 400;
            res.end(JSON.stringify({ error: 'invalid_grant' }));
            return;
          }

          const now = Math.floor(Date.now() / 1000);
          res.end(
            JSON.stringify({
              access_token: 'mock-access-token',
              token_type: 'Bearer',
              expires_in: 300,
              id_token: signIdToken({
                iss: issuer,
                aud: clientId,
                nonce,
                iat: now,
                exp: now + 300,
                ...nextIdentity,
              }),
            }),
          );
        });
        return;
      }

      res.statusCode = 404;
      res.end(JSON.stringify({ error: 'not_found' }));
    });

    await new Promise<void>((resolve) =>
      oidcServer.listen(0, '127.0.0.1', resolve),
    );
    const addr = oidcServer.address() as AddressInfo;
    issuer = `http://127.0.0.1:${addr.port}`;

    const authConfig = loadAuthConfig({
      NODE_ENV: 'test',
      WEB_ORIGIN: webOrigin,
      GOOGLE_OIDC_ISSUER: issuer,
      GOOGLE_CLIENT_ID: clientId,
      GOOGLE_CLIENT_SECRET: clientSecret,
      GOOGLE_REDIRECT_URI: redirectUri,
      SESSION_COOKIE_SECURE: 'false',
    });

    const redisCfg = loadRedisConfig({
      REDIS_URL: process.env.REDIS_URL,
      REDIS_KEY_PREFIX: redisPrefix,
    });
    cleanupRedis = new Redis(redisCfg.url);

    const moduleRef = await Test.createTestingModule({
      imports: [AppModule],
    })
      .overrideProvider(AUTH_CONFIG)
      .useValue(authConfig)
      .overrideProvider(REDIS_CONFIG)
      .useValue(redisCfg)
      .overrideProvider(OidcService)
      .useValue(new OidcService(authConfig, { allowInsecureRequests: true }))
      .compile();

    app = moduleRef.createNestApplication();
    app.use(cookieParser());
    app.setGlobalPrefix(API_PREFIX);
    await app.init();

    prisma = app.get(PrismaService);
  });

  afterAll(async () => {
    if (prisma) {
      const users = await prisma.user.findMany({
        where: { email: { startsWith: runPrefix } },
        select: { id: true },
      });
      const userIds = users.map((u) => u.id);
      await prisma.auditLog.deleteMany({
        where: {
          OR: [
            ...(userIds.length > 0 ? [{ actorId: { in: userIds } }] : []),
            { actorId: null, action: 'auth.login.failed' },
          ],
        },
      });
      await prisma.user.deleteMany({
        where: { email: { startsWith: runPrefix } },
      });
      await prisma.oidcAuthAttempt.deleteMany({});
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
    await new Promise<void>((resolve, reject) =>
      oidcServer.close((err) => (err ? reject(err) : resolve())),
    );
  });

  async function beginLogin() {
    const startRes = await request(app.getHttpServer())
      .get(AUTH_ENDPOINTS.google)
      .expect(302);

    const authUrl = new URL(startRes.headers.location ?? '');
    const state = authUrl.searchParams.get('state') ?? '';
    const nonce = authUrl.searchParams.get('nonce') ?? '';
    const challenge = authUrl.searchParams.get('code_challenge') ?? '';
    expect(authUrl.searchParams.get('code_challenge_method')).toBe('S256');
    challengeByState.set(state, challenge);

    const bindingCookie = findCookiePair(
      getSetCookies(startRes),
      'secureshare_oidc_tx',
    );
    expect(bindingCookie.rawHeader).toContain('HttpOnly');
    expect(bindingCookie.rawHeader).toContain('SameSite=Lax');
    expect(bindingCookie.rawHeader).toContain('Path=/api/v1/auth/google/callback');

    return { state, nonce, bindingCookie };
  }

  it('rejects unauthenticated access to protected auth endpoints with 401', async () => {
    await request(app.getHttpServer()).get(AUTH_ENDPOINTS.me).expect(401);
    await request(app.getHttpServer()).get(AUTH_ENDPOINTS.csrf).expect(401);
    await request(app.getHttpServer())
      .post(AUTH_ENDPOINTS.logout)
      .set('Origin', webOrigin)
      .expect(401);
  });

  it('completes full login, stores hashed session, prevents replay, rotates session, enforces CSRF, and logs out', async () => {
    // 1. First-time login
    const first = await beginLogin();
    const callbackPath = `${AUTH_ENDPOINTS.googleCallback}?code=${encodeURIComponent(`${first.state}::${first.nonce}`)}&state=${encodeURIComponent(first.state)}`;

    const attemptInDb = await prisma.oidcAuthAttempt.findUnique({
      where: { stateHash: sha256Hex(first.state) },
    });
    expect(attemptInDb).not.toBeNull();
    expect(attemptInDb?.bindingTokenHash).toBe(sha256Hex(first.bindingCookie.value));

    const cbRes = await request(app.getHttpServer())
      .get(callbackPath)
      .set('Cookie', [first.bindingCookie.cookiePair])
      .expect(302);

    expect(cbRes.headers.location).toBe(`${webOrigin}/`);

    const firstCookie = findCookiePair(
      getSetCookies(cbRes),
      'secureshare_session',
    );
    expect(firstCookie.rawHeader).toContain('HttpOnly');
    expect(firstCookie.rawHeader).toContain('SameSite=Lax');
    expect(firstCookie.rawHeader).toContain('Path=/api/v1');
    expect(firstCookie.rawHeader).toContain('Max-Age=');
    expect(firstCookie.rawHeader).toContain('Expires=');

    const dbSession1 = await prisma.session.findUnique({
      where: { tokenHash: sha256Hex(firstCookie.value) },
    });
    expect(dbSession1).not.toBeNull();
    expect(dbSession1?.tokenHash).not.toBe(firstCookie.value);
    expect(dbSession1?.revokedAt).toBeNull();

    // 2. Replaying the same callback URL fails
    const replayRes = await request(app.getHttpServer())
      .get(callbackPath)
      .set('Cookie', [first.bindingCookie.cookiePair])
      .expect(302);
    expect(replayRes.headers.location).toBe(`${webOrigin}/?auth_error=invalid_state`);

    // Verify login success and failure audit logs contain no sensitive values
    const loginSuccess = await prisma.auditLog.findFirst({
      where: { action: 'auth.login.succeeded' },
      orderBy: { createdAt: 'desc' },
    });
    expect(loginSuccess).not.toBeNull();
    expect(loginSuccess?.outcome).toBe('SUCCESS');
    expect(JSON.stringify(loginSuccess)).not.toContain(firstCookie.value);
    expect(JSON.stringify(loginSuccess)).not.toContain(first.nonce);

    const loginFailure = await prisma.auditLog.findFirst({
      where: { action: 'auth.login.failed' },
      orderBy: { createdAt: 'desc' },
    });
    expect(loginFailure).not.toBeNull();
    expect(loginFailure?.outcome).toBe('FAILURE');
    expect(JSON.stringify(loginFailure)).not.toContain(first.state);
    expect(JSON.stringify(loginFailure)).not.toContain(first.nonce);
    expect(JSON.stringify(loginFailure)).not.toContain(first.bindingCookie.value);

    // 3. /auth/me returns safe user fields only
    const meRes = await request(app.getHttpServer())
      .get(AUTH_ENDPOINTS.me)
      .set('Cookie', [firstCookie.cookiePair])
      .expect(200);

    expect(meRes.headers['cache-control']).toBe('no-store');
    expect(meRes.body.user).toMatchObject({
      email: nextIdentity.email,
      displayName: 'Alice Initial',
      avatarUrl: nextIdentity.picture,
    });
    expect(meRes.body.user).not.toHaveProperty('googleSub');
    expect(meRes.body.user).not.toHaveProperty('passwordHash');
    expect(meRes.body.user).not.toHaveProperty('tokenHash');

    // 4. Returning-user login updates profile and rotates session
    nextIdentity = {
      ...nextIdentity,
      name: 'Alice Updated',
    };
    const second = await beginLogin();
    const cbRes2 = await request(app.getHttpServer())
      .get(
        `${AUTH_ENDPOINTS.googleCallback}?code=${encodeURIComponent(`${second.state}::${second.nonce}`)}&state=${encodeURIComponent(second.state)}`,
      )
      .set('Cookie', [second.bindingCookie.cookiePair, firstCookie.cookiePair])
      .expect(302);

    const secondCookie = findCookiePair(
      getSetCookies(cbRes2),
      'secureshare_session',
    );
    expect(secondCookie.value).not.toBe(firstCookie.value);

    // Old session must now be revoked
    await request(app.getHttpServer())
      .get(AUTH_ENDPOINTS.me)
      .set('Cookie', [firstCookie.cookiePair])
      .expect(401);

    const meRes2 = await request(app.getHttpServer())
      .get(AUTH_ENDPOINTS.me)
      .set('Cookie', [secondCookie.cookiePair])
      .expect(200);
    expect(meRes2.body.user.displayName).toBe('Alice Updated');

    // 5. CSRF protection on logout
    await request(app.getHttpServer())
      .post(AUTH_ENDPOINTS.logout)
      .set('Origin', webOrigin)
      .set('Cookie', [secondCookie.cookiePair])
      .expect(403);

    await request(app.getHttpServer())
      .post(AUTH_ENDPOINTS.logout)
      .set('Origin', webOrigin)
      .set('Cookie', [secondCookie.cookiePair])
      .set(CSRF_HEADER_NAME, 'invalid-csrf')
      .expect(403);

    const csrfRes = await request(app.getHttpServer())
      .get(AUTH_ENDPOINTS.csrf)
      .set('Cookie', [secondCookie.cookiePair])
      .expect(200);
    expect(csrfRes.headers['cache-control']).toBe('no-store');
    const csrfToken = csrfRes.body.csrfToken as string;
    expect(csrfToken.length).toBeGreaterThan(20);

    await request(app.getHttpServer())
      .post(AUTH_ENDPOINTS.logout)
      .set('Origin', 'https://evil.example')
      .set('Cookie', [secondCookie.cookiePair])
      .set(CSRF_HEADER_NAME, csrfToken)
      .expect(403);

    // Session must still be active after rejected CSRF attempts
    await request(app.getHttpServer())
      .get(AUTH_ENDPOINTS.me)
      .set('Cookie', [secondCookie.cookiePair])
      .expect(200);

    const logoutRes = await request(app.getHttpServer())
      .post(AUTH_ENDPOINTS.logout)
      .set('Origin', webOrigin)
      .set('Cookie', [secondCookie.cookiePair])
      .set(CSRF_HEADER_NAME, csrfToken)
      .expect(200);
    expect(logoutRes.body).toEqual({ status: 'ok' });

    const revokedRow = await prisma.session.findUnique({
      where: { tokenHash: sha256Hex(secondCookie.value) },
    });
    expect(revokedRow?.revokedAt).not.toBeNull();

    await request(app.getHttpServer())
      .get(AUTH_ENDPOINTS.me)
      .set('Cookie', [secondCookie.cookiePair])
      .expect(401);
  });

  it('rejects expired sessions persisted in PostgreSQL', async () => {
    const expiredUser = await prisma.user.create({
      data: {
        email: `${runPrefix}-expired@example.com`,
        googleSub: `${runPrefix}-sub-expired`,
        displayName: 'Expired Session User',
      },
    });
    const rawExpiredToken = `expired-${Date.now()}`;
    const expiredSession = await prisma.session.create({
      data: {
        userId: expiredUser.id,
        tokenHash: sha256Hex(rawExpiredToken),
        csrfToken: 'csrf-expired',
        expiresAt: new Date(Date.now() - 60_000),
      },
    });

    await request(app.getHttpServer())
      .get(AUTH_ENDPOINTS.me)
      .set('Cookie', [`secureshare_session=${rawExpiredToken}`])
      .expect(401);

    const reloaded = await prisma.session.findUniqueOrThrow({
      where: { id: expiredSession.id },
    });
    expect(reloaded.revokedAt).not.toBeNull();
  });

  it('rejects unverified Google email and refuses to link colliding email without matching google_sub', async () => {
    nextIdentity = {
      sub: `${runPrefix}-sub-unverified`,
      email: `${runPrefix}-unverified@example.com`,
      email_verified: false,
      name: 'Unverified User',
      picture: '',
    };
    const unverified = await beginLogin();
    const unverifiedRes = await request(app.getHttpServer())
      .get(
        `${AUTH_ENDPOINTS.googleCallback}?code=${encodeURIComponent(`${unverified.state}::${unverified.nonce}`)}&state=${encodeURIComponent(unverified.state)}`,
      )
      .set('Cookie', [unverified.bindingCookie.cookiePair])
      .expect(302);
    expect(unverifiedRes.headers.location).toBe(
      `${webOrigin}/?auth_error=unverified_email`,
    );

    const collisionEmail = `${runPrefix}-existing@example.com`;
    await prisma.user.create({
      data: {
        email: collisionEmail,
        displayName: 'Existing Local Account',
        googleSub: null,
      },
    });
    nextIdentity = {
      sub: `${runPrefix}-sub-collision`,
      email: collisionEmail,
      email_verified: true,
      name: 'Should Not Link',
      picture: '',
    };
    const collision = await beginLogin();
    const collisionRes = await request(app.getHttpServer())
      .get(
        `${AUTH_ENDPOINTS.googleCallback}?code=${encodeURIComponent(`${collision.state}::${collision.nonce}`)}&state=${encodeURIComponent(collision.state)}`,
      )
      .set('Cookie', [collision.bindingCookie.cookiePair])
      .expect(302);
    expect(collisionRes.headers.location).toBe(
      `${webOrigin}/?auth_error=account_conflict`,
    );

    const untouched = await prisma.user.findUniqueOrThrow({
      where: { email: collisionEmail },
    });
    expect(untouched.googleSub).toBeNull();

    const expiredAttempt = await beginLogin();
    await prisma.oidcAuthAttempt.update({
      where: { stateHash: sha256Hex(expiredAttempt.state) },
      data: { expiresAt: new Date(Date.now() - 60_000) },
    });
    const expiredRes = await request(app.getHttpServer())
      .get(
        `${AUTH_ENDPOINTS.googleCallback}?code=${encodeURIComponent(`${expiredAttempt.state}::${expiredAttempt.nonce}`)}&state=${encodeURIComponent(expiredAttempt.state)}`,
      )
      .set('Cookie', [expiredAttempt.bindingCookie.cookiePair])
      .expect(302);
    expect(expiredRes.headers.location).toBe(
      `${webOrigin}/?auth_error=expired_auth`,
    );
  });
});
