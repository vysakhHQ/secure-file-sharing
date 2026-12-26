import { describe, expect, it } from 'vitest';
import {
  buildOidcBindingCookieOptions,
  buildSessionCookieOptions,
  loadAuthConfig,
} from './auth.config.js';

const baseProdEnv: NodeJS.ProcessEnv = {
  NODE_ENV: 'production',
  DATABASE_URL: 'postgresql://user:pass@db.example.com:5432/secureshare',
  WEB_ORIGIN: 'https://app.secureshare.example',
  GOOGLE_CLIENT_ID: 'client-id.apps.googleusercontent.com',
  GOOGLE_CLIENT_SECRET: 'super-secret-value',
  GOOGLE_REDIRECT_URI:
    'https://app.secureshare.example/api/v1/auth/google/callback',
  SESSION_COOKIE_SECURE: 'true',
};

describe('loadAuthConfig', () => {
  it('loads valid development defaults without Google credentials', () => {
    const config = loadAuthConfig({ NODE_ENV: 'development' });

    expect(config.nodeEnv).toBe('development');
    expect(config.webOrigin).toBe('http://localhost:5173');
    expect(config.google).toBeNull();
    expect(config.sessionCookieSecure).toBe(false);
    expect(config.sessionTtlSeconds).toBe(604800);
  });

  it('rejects partial Google OIDC configuration in development', () => {
    expect(() =>
      loadAuthConfig({
        NODE_ENV: 'development',
        GOOGLE_CLIENT_ID: 'only-client-id',
      }),
    ).toThrow(/must all be configured/i);
  });

  it('loads valid production configuration with secure cookie attributes', () => {
    const config = loadAuthConfig(baseProdEnv);
    const expiresAt = new Date(Date.now() + config.sessionTtlSeconds * 1000);
    const sessionCookie = buildSessionCookieOptions(config, expiresAt);
    const oidcCookie = buildOidcBindingCookieOptions(config, expiresAt);

    expect(config.sessionCookieSecure).toBe(true);
    expect(sessionCookie).toMatchObject({
      httpOnly: true,
      sameSite: 'lax',
      secure: true,
      path: '/api/v1',
      maxAge: config.sessionTtlSeconds * 1000,
    });
    expect(sessionCookie.expires).toEqual(expiresAt);
    expect(oidcCookie).toMatchObject({
      httpOnly: true,
      sameSite: 'lax',
      secure: true,
      path: '/api/v1/auth/google/callback',
    });
  });

  it('fails in production when required variables are missing', () => {
    expect(() =>
      loadAuthConfig({ ...baseProdEnv, DATABASE_URL: '' }),
    ).toThrow(/DATABASE_URL/);
    expect(() =>
      loadAuthConfig({ ...baseProdEnv, WEB_ORIGIN: '' }),
    ).toThrow(/WEB_ORIGIN/);
    expect(() =>
      loadAuthConfig({ ...baseProdEnv, GOOGLE_CLIENT_ID: '' }),
    ).toThrow(/GOOGLE_CLIENT_ID/);
    expect(() =>
      loadAuthConfig({ ...baseProdEnv, GOOGLE_CLIENT_SECRET: '' }),
    ).toThrow(/GOOGLE_CLIENT_SECRET/);
    expect(() =>
      loadAuthConfig({ ...baseProdEnv, GOOGLE_REDIRECT_URI: '' }),
    ).toThrow(/GOOGLE_REDIRECT_URI/);
  });

  it('fails in production when insecure HTTP URLs or non-secure cookies are set', () => {
    expect(() =>
      loadAuthConfig({
        ...baseProdEnv,
        WEB_ORIGIN: 'http://app.secureshare.example',
      }),
    ).toThrow(/https:\/\//);

    expect(() =>
      loadAuthConfig({
        ...baseProdEnv,
        GOOGLE_REDIRECT_URI:
          'http://app.secureshare.example/api/v1/auth/google/callback',
      }),
    ).toThrow(/https:\/\//);

    expect(() =>
      loadAuthConfig({
        ...baseProdEnv,
        SESSION_COOKIE_SECURE: 'false',
      }),
    ).toThrow(/SESSION_COOKIE_SECURE/);
  });
});
