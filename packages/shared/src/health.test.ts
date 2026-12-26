import { describe, expect, it } from 'vitest';
import { API_PREFIX, APP_NAME, HEALTH_ENDPOINT } from './index.js';

describe('shared health constants', () => {
  it('defines the expected application name and health endpoint', () => {
    expect(APP_NAME).toBe('SecureShare');
    expect(API_PREFIX).toBe('api/v1');
    expect(HEALTH_ENDPOINT).toBe('/api/v1/health');
  });
});
