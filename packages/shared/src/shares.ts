import { API_PREFIX } from './health.js';

export const SHARE_ENDPOINTS = {
  fileShares: (fileId: string) => `/${API_PREFIX}/files/${fileId}/shares`,
  revokeShare: (fileId: string, shareId: string) =>
    `/${API_PREFIX}/files/${fileId}/shares/${shareId}`,
  publicMetadata: (token: string) => `/${API_PREFIX}/shares/${token}`,
  publicDownload: (token: string) => `/${API_PREFIX}/shares/${token}/download`,
} as const;

export const SHARE_MIN_TTL_SECONDS = 3600; // 1 hour
export const SHARE_DEFAULT_TTL_SECONDS = 604800; // 7 days
export const SHARE_MAX_TTL_SECONDS = 2592000; // 30 days

export type ShareLinkStatusDto = 'ACTIVE' | 'EXPIRED' | 'REVOKED';

export interface CreateShareLinkRequest {
  expiresInSeconds?: number;
  expiresAt?: string;
}

export interface ShareLinkSummary {
  id: string;
  fileId: string;
  status: ShareLinkStatusDto;
  createdAt: string;
  expiresAt: string | null;
  revokedAt: string | null;
}

export interface CreateShareLinkResponse {
  share: ShareLinkSummary;
  shareUrl: string;
}

export interface ListShareLinksResponse {
  shares: ShareLinkSummary[];
}

export interface RevokeShareLinkResponse {
  share: ShareLinkSummary;
}

export interface PublicShareMetadataResponse {
  file: {
    originalName: string;
    mimeType: string;
    sizeBytes: number;
  };
  expiresAt: string | null;
}

export interface PublicShareDownloadResponse {
  originalName: string;
  mimeType: string;
  sizeBytes: number;
  downloadUrl: string;
  expiresAt: string;
  expiresInSeconds: number;
}
