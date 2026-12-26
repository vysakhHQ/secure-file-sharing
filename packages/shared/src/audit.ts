import { API_PREFIX } from './health.js';

export const AUDIT_LOGS_ENDPOINT = `/${API_PREFIX}/audit-logs`;
export const AUDIT_DEFAULT_PAGE_SIZE = 20;
export const AUDIT_MAX_PAGE_SIZE = 100;

export const AUDIT_ACTIONS = {
  authLoginSucceeded: 'auth.login.succeeded',
  authLoginFailed: 'auth.login.failed',
  authLogoutSucceeded: 'auth.logout.succeeded',
  fileUploadInitiated: 'file.upload.initiated',
  fileUploadCompleted: 'file.upload.completed',
  fileUploadFailed: 'file.upload.failed',
  fileUploadCancelled: 'file.upload.cancelled',
  fileMetadataViewed: 'file.metadata.viewed',
  fileDownloadAuthorized: 'file.download.authorized',
  fileAccessDenied: 'file.access.denied',
  shareCreated: 'share.created',
  shareRevoked: 'share.revoked',
  shareAccessSucceeded: 'share.access.succeeded',
  shareAccessDenied: 'share.access.denied',
  shareDownloadAuthorized: 'share.download.authorized',
  shareDownloadDenied: 'share.download.denied',
} as const;

export type AuditAction = (typeof AUDIT_ACTIONS)[keyof typeof AUDIT_ACTIONS];
export type AuditOutcomeDto = 'SUCCESS' | 'FAILURE';

export const ALL_AUDIT_ACTIONS: readonly AuditAction[] =
  Object.values(AUDIT_ACTIONS);

export function isAuditAction(value: string): value is AuditAction {
  return (ALL_AUDIT_ACTIONS as readonly string[]).includes(value);
}

export interface AuditLogItem {
  id: string;
  action: string;
  outcome: AuditOutcomeDto;
  targetType: string;
  targetId: string | null;
  fileId: string | null;
  ipAddress: string | null;
  userAgent: string | null;
  metadata: Record<string, string | number | boolean | null> | null;
  createdAt: string;
}

export interface ListAuditLogsResponse {
  logs: AuditLogItem[];
  pagination: {
    page: number;
    limit: number;
    total: number;
    totalPages: number;
  };
}
