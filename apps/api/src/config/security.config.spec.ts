import { describe, expect, it } from 'vitest';
import {
  loadRedisConfig,
  loadSecurityConfig,
  parseTrustProxy,
} from './security.config.js';

describe('security.config', () => {
  it('defaults TRUST_PROXY to false and rejects wildcard true', () => {
    expect(parseTrustProxy(undefined)).toBe(false);
    expect(parseTrustProxy('false')).toBe(false);
    expect(parseTrustProxy('1')).toBe(1);
    expect(parseTrustProxy('loopback')).toBe('loopback');
    expect(parseTrustProxy('10.0.0.1, 10.0.0.2')).toEqual([
      '10.0.0.1',
      '10.0.0.2',
    ]);
    expect(() => parseTrustProxy('true')).toThrow(/not permitted/i);
    expect(() => parseTrustProxy('99')).toThrow(/between 1 and 5/);
  });

  it('requires REDIS_URL in production and validates protocol', () => {
    expect(() => loadRedisConfig({ NODE_ENV: 'production' })).toThrow(
      /REDIS_URL is required/,
    );
    expect(() =>
      loadRedisConfig({ NODE_ENV: 'test', REDIS_URL: 'http://localhost:6379' }),
    ).toThrow(/redis:\/\//);

    const cfg = loadRedisConfig({
      NODE_ENV: 'production',
      REDIS_URL: 'rediss://cache.example:6380',
    });
    expect(cfg.url).toBe('rediss://cache.example:6380');
  });

  it('loads configurable rate limits with safe defaults', () => {
    const cfg = loadSecurityConfig({
      RATE_LIMIT_AUTH_START_MAX: '5',
      RATE_LIMIT_AUTH_START_WINDOW_SECONDS: '30',
    });
    expect(cfg.rateLimits.authStart).toEqual({ limit: 5, windowSeconds: 30 });
    expect(cfg.rateLimits.publicShareDownload).toEqual({
      limit: 15,
      windowSeconds: 60,
    });
    expect(() =>
      loadSecurityConfig({ RATE_LIMIT_AUTH_START_MAX: '0' }),
    ).toThrow(/between 1 and 10000/);
  });
});
