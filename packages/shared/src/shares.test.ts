import { describe, expect, it } from 'vitest';
import {
  SHARE_DEFAULT_TTL_SECONDS,
  SHARE_ENDPOINTS,
  SHARE_MAX_TTL_SECONDS,
  SHARE_MIN_TTL_SECONDS,
} from './index.js';

describe('shared share constants', () => {
  it('defines expected share endpoints and TTL limits', () => {
    expect(SHARE_ENDPOINTS.fileShares('f1')).toBe('/api/v1/files/f1/shares');
    expect(SHARE_ENDPOINTS.revokeShare('f1', 's1')).toBe(
      '/api/v1/files/f1/shares/s1',
    );
    expect(SHARE_ENDPOINTS.publicMetadata('tok')).toBe('/api/v1/shares/tok');
    expect(SHARE_ENDPOINTS.publicDownload('tok')).toBe(
      '/api/v1/shares/tok/download',
    );
    expect(SHARE_MIN_TTL_SECONDS).toBe(3600);
    expect(SHARE_DEFAULT_TTL_SECONDS).toBe(604800);
    expect(SHARE_MAX_TTL_SECONDS).toBe(2592000);
  });
});
