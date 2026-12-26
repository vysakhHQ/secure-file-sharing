import { API_PREFIX } from './health.js';

export const FILES_ENDPOINTS = {
  list: `/${API_PREFIX}/files`,
  metadata: (id: string) => `/${API_PREFIX}/files/${id}`,
  download: (id: string) => `/${API_PREFIX}/files/${id}/download`,
  initiateUpload: `/${API_PREFIX}/files/uploads/initiate`,
  completeUpload: (id: string) => `/${API_PREFIX}/files/uploads/${id}/complete`,
  cancelUpload: (id: string) => `/${API_PREFIX}/files/uploads/${id}`,
} as const;

export const MAX_UPLOAD_SIZE_BYTES = 25 * 1024 * 1024; // 25 MiB

export const ALLOWED_UPLOAD_MIME_TYPES = [
  'application/pdf',
  'image/png',
  'image/jpeg',
  'text/plain',
] as const;

export type AllowedUploadMimeType = (typeof ALLOWED_UPLOAD_MIME_TYPES)[number];

export type FileStatusDto = 'PENDING' | 'AVAILABLE' | 'FAILED' | 'DELETED';

export function isAllowedUploadMimeType(
  value: string,
): value is AllowedUploadMimeType {
  return (ALLOWED_UPLOAD_MIME_TYPES as readonly string[]).includes(value);
}

export interface InitiateUploadRequest {
  originalName: string;
  contentType: string;
  sizeBytes: number;
}

export interface InitiateUploadResponse {
  fileId: string;
  uploadUrl: string;
  uploadMethod: 'PUT';
  uploadHeaders: Record<string, string>;
  expiresAt: string;
  expiresInSeconds: number;
}

export interface FileSummary {
  id: string;
  originalName: string;
  mimeType: string;
  sizeBytes: number;
  status: FileStatusDto;
  createdAt: string;
  completedAt: string | null;
}

export interface CompleteUploadResponse {
  file: FileSummary;
}

export interface ListFilesResponse {
  files: FileSummary[];
}

export interface CancelUploadResponse {
  status: 'ok';
  fileId: string;
}

export interface FileMetadataResponse {
  file: FileSummary;
}

export interface DownloadUrlResponse {
  fileId: string;
  originalName: string;
  mimeType: string;
  sizeBytes: number;
  downloadUrl: string;
  expiresAt: string;
  expiresInSeconds: number;
}
