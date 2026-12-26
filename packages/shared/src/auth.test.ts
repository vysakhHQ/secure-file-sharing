import { describe, expect, it } from 'vitest';
import {
  AUTH_ENDPOINTS,
  AUTH_ERROR_MESSAGES,
  CSRF_HEADER_NAME,
  isAuthErrorCode,
} from './index.js';

describe('shared auth constants', () => {
  it('defines expected auth endpoints and header name', () => {
    expect(AUTH_ENDPOINTS.google).toBe('/api/v1/auth/google');
    expect(AUTH_ENDPOINTS.googleCallback).toBe('/api/v1/auth/google/callback');
    expect(AUTH_ENDPOINTS.logout).toBe('/api/v1/auth/logout');
    expect(AUTH_ENDPOINTS.me).toBe('/api/v1/auth/me');
    expect(AUTH_ENDPOINTS.csrf).toBe('/api/v1/auth/csrf');
    expect(CSRF_HEADER_NAME).toBe('x-csrf-token');
  });

  it('validates known auth error codes safely', () => {
    expect(isAuthErrorCode('unverified_email')).toBe(true);
    expect(AUTH_ERROR_MESSAGES.unverified_email).toContain('verified');
    expect(isAuthErrorCode('arbitrary_xss_string')).toBe(false);
  });
});
