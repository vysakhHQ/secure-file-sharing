import { describe, expect, it, vi } from 'vitest';
import { loadAuthConfig } from '../config/auth.config.js';
import { Prisma } from '../generated/prisma/client.js';
import type { PrismaService } from '../prisma/prisma.service.js';
import { AuthService } from './auth.service.js';
import { sha256Hex } from './crypto.util.js';
import type { OidcService } from './oidc.service.js';
import type { SessionService } from './session.service.js';

function createConfig() {
  return loadAuthConfig({
    NODE_ENV: 'test',
    WEB_ORIGIN: 'http://localhost:5173',
    GOOGLE_CLIENT_ID: 'client-id',
    GOOGLE_CLIENT_SECRET: 'client-secret',
    GOOGLE_REDIRECT_URI: 'http://localhost:5173/api/v1/auth/google/callback',
  });
}

function makePrismaMock() {
  return {
    oidcAuthAttempt: {
      deleteMany: vi.fn().mockResolvedValue({ count: 0 }),
      create: vi.fn().mockResolvedValue({}),
      findUnique: vi.fn(),
      updateMany: vi.fn().mockResolvedValue({ count: 1 }),
    },
    user: {
      findUnique: vi.fn(),
      create: vi.fn(),
      update: vi.fn(),
    },
  };
}

function makeOidcMock() {
  return {
    isConfigured: vi.fn().mockReturnValue(true),
    createAuthorizationRequest: vi.fn().mockResolvedValue({
      authorizationUrl: new URL('https://accounts.google.com/o/oauth2/v2/auth'),
      state: 'raw-state',
      nonce: 'raw-nonce',
      codeVerifier: 'raw-verifier',
    }),
    exchangeAndVerifyCallback: vi.fn(),
  };
}

function makeSessionMock() {
  return {
    createSession: vi.fn().mockResolvedValue({
      rawSessionToken: 'new-session-token',
      csrfToken: 'new-csrf-token',
      sessionId: 'session-1',
      expiresAt: new Date(Date.now() + 60_000),
    }),
  };
}

describe('AuthService', () => {
  const baseUser = {
    id: 'user-1',
    email: 'alice@example.com',
    googleSub: 'sub-alice',
    displayName: 'Alice',
    avatarUrl: 'https://example.com/a.png',
    passwordHash: null,
    isActive: true,
    lastLoginAt: new Date(),
    createdAt: new Date(),
    updatedAt: new Date(),
  };

  function makeValidAttempt(bindingToken = 'binding-token') {
    return {
      id: 'attempt-1',
      stateHash: sha256Hex('raw-state'),
      bindingTokenHash: sha256Hex(bindingToken),
      nonce: 'raw-nonce',
      codeVerifier: 'raw-verifier',
      expiresAt: new Date(Date.now() + 60_000),
      consumedAt: null,
    };
  }

  it('stores only hashed state and binding token when starting login', async () => {
    const prisma = makePrismaMock();
    const service = new AuthService(
      prisma as unknown as PrismaService,
      makeOidcMock() as unknown as OidcService,
      makeSessionMock() as unknown as SessionService,
      createConfig(),
    );

    const result = await service.startGoogleLogin();
    const saved = prisma.oidcAuthAttempt.create.mock.calls[0]?.[0]?.data;

    expect(saved.stateHash).toBe(sha256Hex('raw-state'));
    expect(saved.stateHash).not.toBe('raw-state');
    expect(saved.bindingTokenHash).toBe(sha256Hex(result.bindingToken));
    expect(saved.bindingTokenHash).not.toBe(result.bindingToken);
  });

  it('creates a new user on first-time Google login and passes previous token for rotation', async () => {
    const prisma = makePrismaMock();
    const oidc = makeOidcMock();
    const sessions = makeSessionMock();

    prisma.oidcAuthAttempt.findUnique.mockResolvedValue(makeValidAttempt());
    oidc.exchangeAndVerifyCallback.mockResolvedValue({
      sub: 'sub-alice',
      email: 'Alice@Example.com',
      emailVerified: true,
      displayName: 'Alice',
      avatarUrl: 'https://example.com/a.png',
    });
    prisma.user.findUnique.mockResolvedValue(null);
    prisma.user.create.mockResolvedValue(baseUser);

    const service = new AuthService(
      prisma as unknown as PrismaService,
      oidc as unknown as OidcService,
      sessions as unknown as SessionService,
      createConfig(),
    );

    const result = await service.handleGoogleCallback({
      callbackUrl: new URL('http://localhost:5173/api/v1/auth/google/callback?code=c&state=raw-state'),
      state: 'raw-state',
      bindingToken: 'binding-token',
      oauthError: null,
      code: 'c',
      ipAddress: '127.0.0.1',
      userAgent: 'vitest',
      previousRawSessionToken: 'old-session-token',
    });

    expect(prisma.user.findUnique).toHaveBeenCalledWith({
      where: { googleSub: 'sub-alice' },
    });
    expect(prisma.user.create).toHaveBeenCalledWith({
      data: expect.objectContaining({
        googleSub: 'sub-alice',
        email: 'alice@example.com',
      }),
    });
    expect(sessions.createSession).toHaveBeenCalledWith(
      expect.objectContaining({
        userId: 'user-1',
        previousRawToken: 'old-session-token',
      }),
    );
    expect(result.session.rawSessionToken).toBe('new-session-token');
  });

  it('updates returning user profile looked up by google_sub', async () => {
    const prisma = makePrismaMock();
    const oidc = makeOidcMock();
    prisma.oidcAuthAttempt.findUnique.mockResolvedValue(makeValidAttempt());
    oidc.exchangeAndVerifyCallback.mockResolvedValue({
      sub: 'sub-alice',
      email: 'alice-new@example.com',
      emailVerified: true,
      displayName: 'Alice Updated',
      avatarUrl: null,
    });
    prisma.user.findUnique.mockResolvedValue(baseUser);
    prisma.user.update.mockResolvedValue({
      ...baseUser,
      email: 'alice-new@example.com',
      displayName: 'Alice Updated',
      avatarUrl: null,
    });

    const service = new AuthService(
      prisma as unknown as PrismaService,
      oidc as unknown as OidcService,
      makeSessionMock() as unknown as SessionService,
      createConfig(),
    );

    const result = await service.handleGoogleCallback({
      callbackUrl: new URL('http://localhost:5173/api/v1/auth/google/callback?code=c&state=raw-state'),
      state: 'raw-state',
      bindingToken: 'binding-token',
      oauthError: null,
      code: 'c',
      ipAddress: null,
      userAgent: null,
      previousRawSessionToken: null,
    });

    expect(prisma.user.update).toHaveBeenCalledWith({
      where: { id: baseUser.id },
      data: expect.objectContaining({
        email: 'alice-new@example.com',
        displayName: 'Alice Updated',
        avatarUrl: null,
      }),
    });
    expect(result.user.displayName).toBe('Alice Updated');
  });

  it('rejects unverified Google email without creating user or session', async () => {
    const prisma = makePrismaMock();
    const oidc = makeOidcMock();
    const sessions = makeSessionMock();
    prisma.oidcAuthAttempt.findUnique.mockResolvedValue(makeValidAttempt());
    oidc.exchangeAndVerifyCallback.mockResolvedValue({
      sub: 'sub-alice',
      email: 'alice@example.com',
      emailVerified: false,
      displayName: 'Alice',
      avatarUrl: null,
    });

    const service = new AuthService(
      prisma as unknown as PrismaService,
      oidc as unknown as OidcService,
      sessions as unknown as SessionService,
      createConfig(),
    );

    await expect(
      service.handleGoogleCallback({
        callbackUrl: new URL('http://localhost:5173/api/v1/auth/google/callback?code=c&state=raw-state'),
        state: 'raw-state',
        bindingToken: 'binding-token',
        oauthError: null,
        code: 'c',
        ipAddress: null,
        userAgent: null,
        previousRawSessionToken: null,
      }),
    ).rejects.toMatchObject({ code: 'unverified_email' });

    expect(prisma.user.create).not.toHaveBeenCalled();
    expect(sessions.createSession).not.toHaveBeenCalled();
  });

  it('rejects invalid state, mismatched binding, replayed state, and expired attempt', async () => {
    const prisma = makePrismaMock();
    const service = new AuthService(
      prisma as unknown as PrismaService,
      makeOidcMock() as unknown as OidcService,
      makeSessionMock() as unknown as SessionService,
      createConfig(),
    );
    const callbackUrl = new URL('http://localhost:5173/api/v1/auth/google/callback?code=c&state=raw-state');

    prisma.oidcAuthAttempt.findUnique.mockResolvedValueOnce(null);
    await expect(
      service.handleGoogleCallback({
        callbackUrl,
        state: 'raw-state',
        bindingToken: 'binding-token',
        oauthError: null,
        code: 'c',
        ipAddress: null,
        userAgent: null,
        previousRawSessionToken: null,
      }),
    ).rejects.toMatchObject({ code: 'invalid_state' });

    prisma.oidcAuthAttempt.findUnique.mockResolvedValueOnce(
      makeValidAttempt('different-binding'),
    );
    await expect(
      service.handleGoogleCallback({
        callbackUrl,
        state: 'raw-state',
        bindingToken: 'binding-token',
        oauthError: null,
        code: 'c',
        ipAddress: null,
        userAgent: null,
        previousRawSessionToken: null,
      }),
    ).rejects.toMatchObject({ code: 'invalid_state' });

    prisma.oidcAuthAttempt.findUnique.mockResolvedValueOnce({
      ...makeValidAttempt(),
      consumedAt: new Date(),
    });
    await expect(
      service.handleGoogleCallback({
        callbackUrl,
        state: 'raw-state',
        bindingToken: 'binding-token',
        oauthError: null,
        code: 'c',
        ipAddress: null,
        userAgent: null,
        previousRawSessionToken: null,
      }),
    ).rejects.toMatchObject({ code: 'invalid_state' });

    prisma.oidcAuthAttempt.findUnique.mockResolvedValueOnce({
      ...makeValidAttempt(),
      expiresAt: new Date(Date.now() - 1000),
    });
    await expect(
      service.handleGoogleCallback({
        callbackUrl,
        state: 'raw-state',
        bindingToken: 'binding-token',
        oauthError: null,
        code: 'c',
        ipAddress: null,
        userAgent: null,
        previousRawSessionToken: null,
      }),
    ).rejects.toMatchObject({ code: 'expired_auth' });
  });

  it('recovers safely on concurrent duplicate google_sub insert race', async () => {
    const prisma = makePrismaMock();
    const oidc = makeOidcMock();
    prisma.oidcAuthAttempt.findUnique.mockResolvedValue(makeValidAttempt());
    oidc.exchangeAndVerifyCallback.mockResolvedValue({
      sub: 'sub-alice',
      email: 'alice@example.com',
      emailVerified: true,
      displayName: 'Alice Race',
      avatarUrl: null,
    });
    const p2002 = new Prisma.PrismaClientKnownRequestError('Unique constraint', {
      code: 'P2002',
      clientVersion: '7.10.1',
    });
    prisma.user.findUnique
      .mockResolvedValueOnce(null)
      .mockResolvedValueOnce(baseUser);
    prisma.user.create.mockRejectedValueOnce(p2002);
    prisma.user.update.mockResolvedValueOnce({
      ...baseUser,
      displayName: 'Alice Race',
    });

    const service = new AuthService(
      prisma as unknown as PrismaService,
      oidc as unknown as OidcService,
      makeSessionMock() as unknown as SessionService,
      createConfig(),
    );

    const result = await service.handleGoogleCallback({
      callbackUrl: new URL('http://localhost:5173/api/v1/auth/google/callback?code=c&state=raw-state'),
      state: 'raw-state',
      bindingToken: 'binding-token',
      oauthError: null,
      code: 'c',
      ipAddress: null,
      userAgent: null,
      previousRawSessionToken: null,
    });

    expect(result.user.displayName).toBe('Alice Race');
  });

  it('refuses to link by email when P2002 hits a different account', async () => {
    const prisma = makePrismaMock();
    const oidc = makeOidcMock();
    prisma.oidcAuthAttempt.findUnique.mockResolvedValue(makeValidAttempt());
    oidc.exchangeAndVerifyCallback.mockResolvedValue({
      sub: 'sub-new-attacker',
      email: 'alice@example.com',
      emailVerified: true,
      displayName: 'Other',
      avatarUrl: null,
    });
    const p2002 = new Prisma.PrismaClientKnownRequestError('Unique constraint', {
      code: 'P2002',
      clientVersion: '7.10.1',
    });
    prisma.user.findUnique.mockResolvedValue(null);
    prisma.user.create.mockRejectedValueOnce(p2002);

    const service = new AuthService(
      prisma as unknown as PrismaService,
      oidc as unknown as OidcService,
      makeSessionMock() as unknown as SessionService,
      createConfig(),
    );

    await expect(
      service.handleGoogleCallback({
        callbackUrl: new URL('http://localhost:5173/api/v1/auth/google/callback?code=c&state=raw-state'),
        state: 'raw-state',
        bindingToken: 'binding-token',
        oauthError: null,
        code: 'c',
        ipAddress: null,
        userAgent: null,
        previousRawSessionToken: null,
      }),
    ).rejects.toMatchObject({ code: 'account_conflict' });
  });
});
