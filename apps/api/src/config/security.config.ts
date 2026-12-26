export const SECURITY_CONFIG = Symbol('SECURITY_CONFIG');
export const REDIS_CONFIG = Symbol('REDIS_CONFIG');

export interface RateLimitRule {
  limit: number;
  windowSeconds: number;
}

export type RateLimitPolicyName =
  | 'unauthenticatedIp'
  | 'preAuthIp'
  | 'authStart'
  | 'authCallback'
  | 'authSession'
  | 'uploadInitiate'
  | 'uploadComplete'
  | 'uploadCancel'
  | 'fileRead'
  | 'fileDownload'
  | 'shareCreate'
  | 'shareList'
  | 'shareRevoke'
  | 'publicShareMeta'
  | 'publicShareDownload'
  | 'auditLogs';

export interface SecurityConfig {
  trustProxy: false | number | string | string[];
  sessionCookieName: string;
  rateLimits: Record<RateLimitPolicyName, RateLimitRule>;
}

export interface RedisConfig {
  url: string;
  keyPrefix: string;
  connectTimeoutMs: number;
  commandTimeoutMs: number;
}

const DEFAULT_REDIS_URL = 'redis://127.0.0.1:6379';
const NAMED_TRUST_PROXIES = new Set(['loopback', 'linklocal', 'uniquelocal']);

function parsePositiveInt(
  name: string,
  raw: string | undefined,
  defaultValue: number,
  min: number,
  max: number,
): number {
  if (!raw?.trim()) {
    return defaultValue;
  }
  const trimmed = raw.trim();
  if (!/^\d+$/.test(trimmed)) {
    throw new Error(`${name} must be an integer between ${min} and ${max}.`);
  }
  const value = Number(trimmed);
  if (!Number.isSafeInteger(value) || value < min || value > max) {
    throw new Error(`${name} must be an integer between ${min} and ${max}.`);
  }
  return value;
}

export function parseTrustProxy(
  raw: string | undefined,
): false | number | string | string[] {
  const value = raw?.trim();
  if (!value || value === 'false') {
    return false;
  }
  if (value === 'true') {
    throw new Error(
      'TRUST_PROXY=true is not permitted. Specify "false", a hop count (1-5), "loopback", "linklocal", "uniquelocal", or explicit proxy IPs/CIDRs.',
    );
  }
  if (/^\d+$/.test(value)) {
    const hops = Number(value);
    if (!Number.isSafeInteger(hops) || hops < 1 || hops > 5) {
      throw new Error('TRUST_PROXY hop count must be between 1 and 5.');
    }
    return hops;
  }
  if (NAMED_TRUST_PROXIES.has(value)) {
    return value;
  }
  const entries = value
    .split(',')
    .map((item) => item.trim())
    .filter((item) => item.length > 0);
  if (entries.length === 0) {
    return false;
  }
  return entries;
}

function rule(
  env: NodeJS.ProcessEnv,
  prefix: string,
  defaultLimit: number,
  defaultWindowSeconds: number,
): RateLimitRule {
  return {
    limit: parsePositiveInt(
      `${prefix}_MAX`,
      env[`${prefix}_MAX`],
      defaultLimit,
      1,
      10000,
    ),
    windowSeconds: parsePositiveInt(
      `${prefix}_WINDOW_SECONDS`,
      env[`${prefix}_WINDOW_SECONDS`],
      defaultWindowSeconds,
      1,
      86400,
    ),
  };
}

export function loadSecurityConfig(
  env: NodeJS.ProcessEnv = process.env,
): SecurityConfig {
  const sessionCookieName =
    env.SESSION_COOKIE_NAME?.trim() || 'secureshare_session';
  return {
    trustProxy: parseTrustProxy(env.TRUST_PROXY),
    sessionCookieName,
    rateLimits: {
      unauthenticatedIp: rule(env, 'RATE_LIMIT_UNAUTHENTICATED_IP', 30, 60),
      preAuthIp: rule(env, 'RATE_LIMIT_PRE_AUTH_IP', 300, 60),
      authStart: rule(env, 'RATE_LIMIT_AUTH_START', 10, 60),
      authCallback: rule(env, 'RATE_LIMIT_AUTH_CALLBACK', 10, 60),
      authSession: rule(env, 'RATE_LIMIT_AUTH_SESSION', 60, 60),
      uploadInitiate: rule(env, 'RATE_LIMIT_UPLOAD_INITIATE', 20, 60),
      uploadComplete: rule(env, 'RATE_LIMIT_UPLOAD_COMPLETE', 30, 60),
      uploadCancel: rule(env, 'RATE_LIMIT_UPLOAD_CANCEL', 30, 60),
      fileRead: rule(env, 'RATE_LIMIT_FILE_READ', 120, 60),
      fileDownload: rule(env, 'RATE_LIMIT_FILE_DOWNLOAD', 60, 60),
      shareCreate: rule(env, 'RATE_LIMIT_SHARE_CREATE', 20, 60),
      shareList: rule(env, 'RATE_LIMIT_SHARE_LIST', 60, 60),
      shareRevoke: rule(env, 'RATE_LIMIT_SHARE_REVOKE', 30, 60),
      publicShareMeta: rule(env, 'RATE_LIMIT_PUBLIC_SHARE_META', 30, 60),
      publicShareDownload: rule(env, 'RATE_LIMIT_PUBLIC_SHARE_DOWNLOAD', 15, 60),
      auditLogs: rule(env, 'RATE_LIMIT_AUDIT_LOGS', 60, 60),
    },
  };
}

export function loadRedisConfig(
  env: NodeJS.ProcessEnv = process.env,
): RedisConfig {
  const isProd = env.NODE_ENV === 'production';
  const rawUrl = env.REDIS_URL?.trim();
  if (isProd && !rawUrl) {
    throw new Error('REDIS_URL is required in production.');
  }
  const url = rawUrl || DEFAULT_REDIS_URL;

  let parsed: URL;
  try {
    parsed = new URL(url);
  } catch {
    throw new Error('REDIS_URL must be a valid redis:// or rediss:// URL.');
  }
  if (parsed.protocol !== 'redis:' && parsed.protocol !== 'rediss:') {
    throw new Error('REDIS_URL must use redis:// or rediss:// protocol.');
  }

  const keyPrefix = env.REDIS_KEY_PREFIX?.trim() || 'secureshare';
  if (!/^[A-Za-z0-9:_-]{1,64}$/.test(keyPrefix)) {
    throw new Error('REDIS_KEY_PREFIX contains invalid characters.');
  }

  return {
    url,
    keyPrefix,
    connectTimeoutMs: parsePositiveInt(
      'REDIS_CONNECT_TIMEOUT_MS',
      env.REDIS_CONNECT_TIMEOUT_MS,
      2000,
      200,
      15000,
    ),
    commandTimeoutMs: parsePositiveInt(
      'REDIS_COMMAND_TIMEOUT_MS',
      env.REDIS_COMMAND_TIMEOUT_MS,
      1000,
      100,
      10000,
    ),
  };
}
