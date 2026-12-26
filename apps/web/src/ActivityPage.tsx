import { useEffect, useState } from 'react';
import {
  ALL_AUDIT_ACTIONS,
  AUDIT_LOGS_ENDPOINT,
  type AuditAction,
  type AuditLogItem,
  type AuditOutcomeDto,
  type ListAuditLogsResponse,
} from '@secureshare/shared';
import { ApiError, apiRequest, formatBytes, formatDateTime, formatFileType } from './api.js';

const PAGE_SIZE = 10;

const ACTION_LABELS: Record<AuditAction, string> = {
  'auth.login.succeeded': 'Signed in with Google',
  'auth.login.failed': 'Sign-in failed',
  'auth.logout.succeeded': 'Signed out',
  'file.upload.initiated': 'Upload started',
  'file.upload.completed': 'Upload completed',
  'file.upload.failed': 'Upload failed verification',
  'file.upload.cancelled': 'Upload cancelled',
  'file.metadata.viewed': 'File details viewed',
  'file.download.authorized': 'Download authorized',
  'file.access.denied': 'File access denied',
  'share.created': 'Share link created',
  'share.revoked': 'Share link revoked',
  'share.access.succeeded': 'Shared link viewed',
  'share.access.denied': 'Shared link view denied',
  'share.download.authorized': 'Shared link download authorized',
  'share.download.denied': 'Shared link download denied',
};

const TARGET_LABELS: Record<string, string> = {
  user: 'Account',
  auth: 'Authentication',
  session: 'Session',
  file: 'File',
  share_link: 'Share link',
};

const REASON_LABELS: Record<string, string> = {
  size_mismatch: 'File size did not match declared size',
  mime_type_mismatch: 'File content did not match declared type',
  invalid_file_signature: 'Invalid or unsupported file content',
  object_missing: 'Storage object was missing',
  denied_or_unavailable: 'Not authorized or unavailable',
  not_owner: 'Not the file owner',
  expired: 'Link expired',
  revoked: 'Link revoked',
  malformed_token: 'Invalid link format',
  not_found: 'Link not found',
  unavailable: 'File unavailable',
};

function getActionLabel(action: string): string {
  return ACTION_LABELS[action as AuditAction] ?? 'Security event';
}

function getTargetLabel(targetType: string): string {
  return TARGET_LABELS[targetType] ?? 'Resource';
}

function formatEventDetails(item: AuditLogItem): string {
  const parts: string[] = [];
  if (item.metadata) {
    if (typeof item.metadata.mimeType === 'string') {
      parts.push(formatFileType(item.metadata.mimeType));
    }
    if (typeof item.metadata.sizeBytes === 'number') {
      parts.push(formatBytes(item.metadata.sizeBytes));
    }
    if (typeof item.metadata.reason === 'string') {
      parts.push(REASON_LABELS[item.metadata.reason] ?? 'Request rejected');
    }
    if (typeof item.metadata.expiresAt === 'string') {
      parts.push(`Expires ${formatDateTime(item.metadata.expiresAt)}`);
    }
  }
  return parts.join(' · ');
}

export function ActivityPage({
  onSessionExpired,
}: {
  onSessionExpired: () => void;
}) {
  const [logs, setLogs] = useState<AuditLogItem[]>([]);
  const [page, setPage] = useState(1);
  const [total, setTotal] = useState(0);
  const [totalPages, setTotalPages] = useState(0);
  const [actionFilter, setActionFilter] = useState<string>('');
  const [outcomeFilter, setOutcomeFilter] = useState<string>('');
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [reloadTick, setReloadTick] = useState(0);

  useEffect(() => {
    const controller = new AbortController();

    async function loadLogs(): Promise<void> {
      setLoading(true);
      setError(null);

      const params = new URLSearchParams({
        page: String(page),
        limit: String(PAGE_SIZE),
      });
      if (actionFilter) {
        params.set('action', actionFilter);
      }
      if (outcomeFilter) {
        params.set('outcome', outcomeFilter);
      }

      try {
        const data = await apiRequest<ListAuditLogsResponse>(
          `${AUDIT_LOGS_ENDPOINT}?${params.toString()}`,
          {
            credentials: 'include',
            signal: controller.signal,
            fallbackError: 'Could not load activity logs.',
          },
        );
        setLogs(data.logs);
        setTotal(data.pagination.total);
        setTotalPages(data.pagination.totalPages);
      } catch (err: unknown) {
        if (err instanceof DOMException && err.name === 'AbortError') {
          return;
        }
        if (err instanceof ApiError && err.status === 401) {
          onSessionExpired();
          return;
        }
        setError(
          err instanceof Error ? err.message : 'Could not load activity logs.',
        );
      } finally {
        if (!controller.signal.aborted) {
          setLoading(false);
        }
      }
    }

    void loadLogs();
    return () => {
      controller.abort();
    };
  }, [page, actionFilter, outcomeFilter, reloadTick, onSessionExpired]);

  function handleActionChange(value: string): void {
    setActionFilter(value);
    setPage(1);
  }

  function handleOutcomeChange(value: string): void {
    setOutcomeFilter(value);
    setPage(1);
  }

  function clearFilters(): void {
    setActionFilter('');
    setOutcomeFilter('');
    setPage(1);
  }

  const hasFilters = Boolean(actionFilter || outcomeFilter);

  return (
    <section className="panel" aria-labelledby="activity-title">
      <div className="panel-header">
        <div>
          <h2 id="activity-title" className="panel-title">
            Activity
          </h2>
          <p className="panel-description">
            Read-only record of security events for your account.
          </p>
        </div>
        <button
          type="button"
          className="button button-secondary button-compact"
          onClick={() => setReloadTick((prev) => prev + 1)}
          disabled={loading}
        >
          Refresh
        </button>
      </div>

      <div className="filters-row">
        <div className="filter-field">
          <label className="field-label" htmlFor="activity-action-filter">
            Event
          </label>
          <select
            id="activity-action-filter"
            className="select-input"
            value={actionFilter}
            onChange={(event) => handleActionChange(event.target.value)}
          >
            <option value="">All events</option>
            {ALL_AUDIT_ACTIONS.map((action) => (
              <option key={action} value={action}>
                {ACTION_LABELS[action]}
              </option>
            ))}
          </select>
        </div>

        <div className="filter-field">
          <label className="field-label" htmlFor="activity-outcome-filter">
            Outcome
          </label>
          <select
            id="activity-outcome-filter"
            className="select-input"
            value={outcomeFilter}
            onChange={(event) =>
              handleOutcomeChange(event.target.value as AuditOutcomeDto | '')
            }
          >
            <option value="">All outcomes</option>
            <option value="SUCCESS">Succeeded</option>
            <option value="FAILURE">Failed</option>
          </select>
        </div>

        {hasFilters ? (
          <button
            type="button"
            className="button button-secondary button-compact filter-clear"
            onClick={clearFilters}
          >
            Clear filters
          </button>
        ) : null}
      </div>

      {error ? (
        <div className="alert alert-error" role="alert">
          <span>{error}</span>
          <button
            type="button"
            className="button button-secondary button-compact"
            onClick={() => setReloadTick((prev) => prev + 1)}
          >
            Retry
          </button>
        </div>
      ) : null}

      {loading ? (
        <p className="state-message" role="status">
          Loading activity...
        </p>
      ) : logs.length === 0 ? (
        <div className="empty-state">
          <p className="empty-title">No activity found</p>
          <p className="empty-description">
            {hasFilters
              ? 'No events match the selected filters.'
              : 'Actions such as sign-ins, uploads, downloads, and share updates will appear here.'}
          </p>
        </div>
      ) : (
        <ul className="activity-list" aria-label="Security activity events">
          {logs.map((item) => {
            const details = formatEventDetails(item);
            const isSuccess = item.outcome === 'SUCCESS';
            return (
              <li key={item.id} className="activity-row">
                <div className="activity-main">
                  <div className="activity-title-line">
                    <span className="activity-action">
                      {getActionLabel(item.action)}
                    </span>
                    <span
                      className={`status-pill ${isSuccess ? 'pill-success' : 'pill-danger'}`}
                    >
                      {isSuccess ? 'Success' : 'Failed'}
                    </span>
                  </div>
                  <p className="activity-meta">
                    <span>{getTargetLabel(item.targetType)}</span>
                    {details ? <span> &middot; {details}</span> : null}
                  </p>
                </div>
                <time className="activity-time" dateTime={item.createdAt}>
                  {formatDateTime(item.createdAt)}
                </time>
              </li>
            );
          })}
        </ul>
      )}

      {!loading && total > 0 ? (
        <nav className="pagination" aria-label="Activity pagination">
          <span className="pagination-summary">
            Page {page} of {Math.max(1, totalPages)} &middot; {total}{' '}
            {total === 1 ? 'event' : 'events'}
          </span>
          <div className="pagination-actions">
            <button
              type="button"
              className="button button-secondary button-compact"
              onClick={() => setPage((p) => Math.max(1, p - 1))}
              disabled={page <= 1}
            >
              Previous
            </button>
            <button
              type="button"
              className="button button-secondary button-compact"
              onClick={() => setPage((p) => Math.min(totalPages, p + 1))}
              disabled={page >= totalPages}
            >
              Next
            </button>
          </div>
        </nav>
      ) : null}
    </section>
  );
}
