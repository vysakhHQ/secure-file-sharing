import { describe, expect, it } from 'vitest';
import {
  ALLOWED_UPLOAD_MIME_TYPES,
  FILES_ENDPOINTS,
  isAllowedUploadMimeType,
  MAX_UPLOAD_SIZE_BYTES,
} from './index.js';

describe('shared files constants', () => {
  it('defines expected upload endpoints and limits', () => {
    expect(FILES_ENDPOINTS.list).toBe('/api/v1/files');
    expect(FILES_ENDPOINTS.metadata('abc')).toBe('/api/v1/files/abc');
    expect(FILES_ENDPOINTS.download('abc')).toBe('/api/v1/files/abc/download');
    expect(FILES_ENDPOINTS.initiateUpload).toBe('/api/v1/files/uploads/initiate');
    expect(FILES_ENDPOINTS.completeUpload('abc')).toBe(
      '/api/v1/files/uploads/abc/complete',
    );
    expect(FILES_ENDPOINTS.cancelUpload('abc')).toBe('/api/v1/files/uploads/abc');
    expect(MAX_UPLOAD_SIZE_BYTES).toBe(25 * 1024 * 1024);
  });

  it('validates the MIME allowlist strictly', () => {
    expect(ALLOWED_UPLOAD_MIME_TYPES).toEqual([
      'application/pdf',
      'image/png',
      'image/jpeg',
      'text/plain',
    ]);
    expect(isAllowedUploadMimeType('application/pdf')).toBe(true);
    expect(isAllowedUploadMimeType('text/html')).toBe(false);
    expect(isAllowedUploadMimeType('application/x-msdownload')).toBe(false);
  });
});
