import type { CookieOptions } from 'express';

export const AUTH_CONFIG = Symbol('AUTH_CONFIG');

export interface GoogleOidcConfig {
  issuer: string;
  clientId: string;
  clientSecret: string;
  redirectUri: string;
}

export interface AuthConfig {
  nodeEnv: 'development' | 'test' | 'production';
  apiPort: number;
  webOrigin: string;
  allowedOrigins: string[];
  google: GoogleOidcConfig | null;
  sessionCookieName: string;
  sessionCookieSecure: boolean;
  sessionCookieDomain: string | undefined;
  sessionTtlSeconds: number;
  oidcCallbackCookieName: string;
  oidcStateTtlSeconds: number;
}

const DEFAULT_WEB_ORIGIN = 'http://localhost:5173';
const DEFAULT_GOOGLE_ISSUER = 'https://accounts.google.com';
const DEFAULT_SESSION_COOKIE_NAME = 'secureshare_session';
const DEFAULT_OIDC_COOKIE_NAME = 'secureshare_oidc_tx';
const DEFAULT_SESSION_TTL_SECONDS = 604800; // 7 days
const DEFAULT_OIDC_STATE_TTL_SECONDS = 600; // 10 minutes
const DEFAULT_API_PORT = 3001;

function parseNodeEnv(
  raw: string | undefined,
): 'development' | 'test' | 'production' {
  if (!raw || raw === 'development') {
    return 'development';
  }
  if (raw === 'test' || raw === 'production') {
    return raw;
  }
  throw new Error(
    `Invalid NODE_ENV value: "${raw}". Expected development, test, or production.`,
  );
}

function parsePositiveInt(
  name: string,
  raw: string | undefined,
  defaultValue: number,
  min: number,
  max: number,
): number {
  if (!raw) {
    return defaultValue;
  }
  if (!/^\d+$/.test(raw)) {
    throw new Error(`${name} must be an integer between ${min} and ${max}.`);
  }
  const value = Number(raw);
  if (!Number.isSafeInteger(value) || value < min || value > max) {
    throw new Error(`${name} must be an integer between ${min} and ${max}.`);
  }
  return value;
}

function parseBoolean(
  name: string,
  raw: string | undefined,
  defaultValue: boolean,
): boolean {
  if (!raw) {
    return defaultValue;
  }
  if (raw === 'true') {
    return true;
  }
  if (raw === 'false') {
    return false;
  }
  throw new Error(`${name} must be "true" or "false".`);
}

function parseUrl(
  name: string,
  raw: string,
  requireHttps: boolean,
): URL {
  let parsed: URL;
  try {
    parsed = new URL(raw);
  } catch {
    throw new Error(`${name} must be a valid URL.`);
  }
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    throw new Error(`${name} must use http or https protocol.`);
  }
  if (requireHttps && parsed.protocol !== 'https:') {
    throw new Error(`${name} must use https:// in production.`);
  }
  return parsed;
}

function parseCookieName(name: string, raw: string | undefined, fallback: string): string {
  const value = raw?.trim() || fallback;
  if (!/^[A-Za-z0-9_-]{1,64}$/.test(value)) {
    throw new Error(`${name} contains invalid cookie name characters.`);
  }
  return value;
}

export function loadAuthConfig(
  env: NodeJS.ProcessEnv = process.env,
): AuthConfig {
  const nodeEnv = parseNodeEnv(env.NODE_ENV);
  const isProd = nodeEnv === 'production';

  if (isProd && !env.DATABASE_URL?.trim()) {
    throw new Error('DATABASE_URL is required in production.');
  }

  const apiPort = parsePositiveInt(
    'API_PORT',
    env.API_PORT?.trim(),
    DEFAULT_API_PORT,
    1,
    65535,
  );

  const rawWebOrigin = env.WEB_ORIGIN?.trim();
  if (isProd && !rawWebOrigin) {
    throw new Error('WEB_ORIGIN is required in production.');
  }
  const webOriginUrl = parseUrl(
    'WEB_ORIGIN',
    rawWebOrigin ?? DEFAULT_WEB_ORIGIN,
    isProd,
  );
  if (webOriginUrl.pathname !== '/' || webOriginUrl.search || webOriginUrl.hash) {
    throw new Error(
      'WEB_ORIGIN must be an origin without a path, query, or fragment.',
    );
  }
  const webOrigin = webOriginUrl.origin;

  const rawCookieSecure = env.SESSION_COOKIE_SECURE?.trim();
  const sessionCookieSecure = parseBoolean(
    'SESSION_COOKIE_SECURE',
    rawCookieSecure,
    isProd,
  );
  if (isProd && !sessionCookieSecure) {
    throw new Error('SESSION_COOKIE_SECURE cannot be false in production.');
  }

  const sessionCookieDomain = env.SESSION_COOKIE_DOMAIN?.trim() || undefined;
  const sessionCookieName = parseCookieName(
    'SESSION_COOKIE_NAME',
    env.SESSION_COOKIE_NAME,
    DEFAULT_SESSION_COOKIE_NAME,
  );
  const oidcCallbackCookieName = parseCookieName(
    'OIDC_CALLBACK_COOKIE_NAME',
    env.OIDC_CALLBACK_COOKIE_NAME,
    DEFAULT_OIDC_COOKIE_NAME,
  );

  const sessionTtlSeconds = parsePositiveInt(
    'SESSION_TTL_SECONDS',
    env.SESSION_TTL_SECONDS?.trim(),
    DEFAULT_SESSION_TTL_SECONDS,
    60,
    2592000,
  );
  const oidcStateTtlSeconds = parsePositiveInt(
    'OIDC_STATE_TTL_SECONDS',
    env.OIDC_STATE_TTL_SECONDS?.trim(),
    DEFAULT_OIDC_STATE_TTL_SECONDS,
    60,
    1800,
  );

  const clientId = env.GOOGLE_CLIENT_ID?.trim() || '';
  const clientSecret = env.GOOGLE_CLIENT_SECRET?.trim() || '';
  const redirectUri = env.GOOGLE_REDIRECT_URI?.trim() || '';
  const rawIssuer = env.GOOGLE_OIDC_ISSUER?.trim() || DEFAULT_GOOGLE_ISSUER;

  const anyGoogleSet = Boolean(clientId || clientSecret || redirectUri);
  const allGoogleSet = Boolean(clientId && clientSecret && redirectUri);

  let google: GoogleOidcConfig | null = null;
  if (isProd || anyGoogleSet) {
    if (!allGoogleSet) {
      throw new Error(
        'GOOGLE_CLIENT_ID, GOOGLE_CLIENT_SECRET, and GOOGLE_REDIRECT_URI must all be configured.',
      );
    }
    const issuerUrl = parseUrl('GOOGLE_OIDC_ISSUER', rawIssuer, isProd);
    const redirectUrl = parseUrl('GOOGLE_REDIRECT_URI', redirectUri, isProd);
    google = {
      issuer: issuerUrl.origin + (issuerUrl.pathname === '/' ? '' : issuerUrl.pathname),
      clientId,
      clientSecret,
      redirectUri: redirectUrl.toString(),
    };
  }

  const allowedOrigins = new Set<string>([webOrigin]);
  if (google) {
    allowedOrigins.add(new URL(google.redirectUri).origin);
  }

  return {
    nodeEnv,
    apiPort,
    webOrigin,
    allowedOrigins: [...allowedOrigins],
    google,
    sessionCookieName,
    sessionCookieSecure,
    sessionCookieDomain,
    sessionTtlSeconds,
    oidcCallbackCookieName,
    oidcStateTtlSeconds,
  };
}

export function buildSessionCookieOptions(
  config: AuthConfig,
  expiresAt: Date,
): CookieOptions {
  return {
    httpOnly: true,
    sameSite: 'lax',
    secure: config.sessionCookieSecure,
    path: '/api/v1',
    maxAge: config.sessionTtlSeconds * 1000,
    expires: expiresAt,
    ...(config.sessionCookieDomain ? { domain: config.sessionCookieDomain } : {}),
  };
}

export function buildClearSessionCookieOptions(config: AuthConfig): CookieOptions {
  return {
    httpOnly: true,
    sameSite: 'lax',
    secure: config.sessionCookieSecure,
    path: '/api/v1',
    ...(config.sessionCookieDomain ? { domain: config.sessionCookieDomain } : {}),
  };
}

export function buildOidcBindingCookieOptions(
  config: AuthConfig,
  expiresAt: Date,
): CookieOptions {
  return {
    httpOnly: true,
    sameSite: 'lax',
    secure: config.sessionCookieSecure,
    path: '/api/v1/auth/google/callback',
    maxAge: config.oidcStateTtlSeconds * 1000,
    expires: expiresAt,
    ...(config.sessionCookieDomain ? { domain: config.sessionCookieDomain } : {}),
  };
}

export function buildClearOidcBindingCookieOptions(
  config: AuthConfig,
): CookieOptions {
  return {
    httpOnly: true,
    sameSite: 'lax',
    secure: config.sessionCookieSecure,
    path: '/api/v1/auth/google/callback',
    ...(config.sessionCookieDomain ? { domain: config.sessionCookieDomain } : {}),
  };
}
