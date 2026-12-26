import {
  ExecutionContext,
  ForbiddenException,
  UnauthorizedException,
} from '@nestjs/common';
import { describe, expect, it } from 'vitest';
import { loadAuthConfig } from '../../config/auth.config.js';
import { CsrfGuard } from './csrf.guard.js';

function makeContext(options: {
  method: string;
  headers?: Record<string, string>;
  csrfToken?: string;
  authenticated?: boolean;
}): ExecutionContext {
  const normalizedHeaders = new Map<string, string>();
  for (const [key, value] of Object.entries(options.headers ?? {})) {
    normalizedHeaders.set(key.toLowerCase(), value);
  }

  const req = {
    method: options.method,
    header: (name: string) => normalizedHeaders.get(name.toLowerCase()),
    auth:
      options.authenticated === false
        ? undefined
        : {
            sessionId: 's1',
            csrfToken: options.csrfToken ?? 'valid-csrf-token',
            rawSessionToken: 'raw-token',
            user: {
              id: 'u1',
              email: 'a@example.com',
              displayName: 'A',
              avatarUrl: null,
              createdAt: new Date().toISOString(),
              lastLoginAt: null,
            },
          },
  };

  return {
    switchToHttp: () => ({
      getRequest: () => req,
    }),
  } as unknown as ExecutionContext;
}

describe('CsrfGuard', () => {
  const guard = new CsrfGuard(
    loadAuthConfig({
      NODE_ENV: 'test',
      WEB_ORIGIN: 'http://localhost:5173',
    }),
  );

  it('allows safe methods without a CSRF token', () => {
    expect(guard.canActivate(makeContext({ method: 'GET' }))).toBe(true);
    expect(guard.canActivate(makeContext({ method: 'HEAD' }))).toBe(true);
    expect(guard.canActivate(makeContext({ method: 'OPTIONS' }))).toBe(true);
  });

  it('accepts state-changing requests with valid Origin and CSRF token', () => {
    for (const method of ['POST', 'PUT', 'PATCH', 'DELETE']) {
      expect(
        guard.canActivate(
          makeContext({
            method,
            headers: {
              origin: 'http://localhost:5173',
              'x-csrf-token': 'valid-csrf-token',
            },
          }),
        ),
      ).toBe(true);
    }
  });

  it('rejects missing or invalid CSRF tokens', () => {
    expect(() =>
      guard.canActivate(
        makeContext({
          method: 'POST',
          headers: { origin: 'http://localhost:5173' },
        }),
      ),
    ).toThrow(ForbiddenException);

    expect(() =>
      guard.canActivate(
        makeContext({
          method: 'DELETE',
          headers: {
            origin: 'http://localhost:5173',
            'x-csrf-token': 'wrong-token',
          },
        }),
      ),
    ).toThrow(ForbiddenException);
  });

  it('rejects disallowed Origin or Referer headers', () => {
    expect(() =>
      guard.canActivate(
        makeContext({
          method: 'POST',
          headers: {
            origin: 'https://evil.example',
            'x-csrf-token': 'valid-csrf-token',
          },
        }),
      ),
    ).toThrow(ForbiddenException);

    expect(() =>
      guard.canActivate(
        makeContext({
          method: 'PATCH',
          headers: {
            referer: 'https://evil.example/page',
            'x-csrf-token': 'valid-csrf-token',
          },
        }),
      ),
    ).toThrow(ForbiddenException);
  });

  it('rejects unauthenticated state-changing requests with 401', () => {
    expect(() =>
      guard.canActivate(
        makeContext({
          method: 'POST',
          authenticated: false,
          headers: {
            origin: 'http://localhost:5173',
            'x-csrf-token': 'valid-csrf-token',
          },
        }),
      ),
    ).toThrow(UnauthorizedException);
  });
});
