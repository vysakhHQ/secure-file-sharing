import { useEffect, useState } from 'react';
import {
  CSRF_HEADER_NAME,
  SHARE_DEFAULT_TTL_SECONDS,
  SHARE_ENDPOINTS,
  type CreateShareLinkResponse,
  type ListShareLinksResponse,
  type RevokeShareLinkResponse,
  type ShareLinkStatusDto,
  type ShareLinkSummary,
} from '@secureshare/shared';
import {
  ApiError,
  apiRequest,
  fetchCsrfToken,
  formatDateTime,
} from './api.js';

const EXPIRATION_OPTIONS = [
  { label: '1 hour', seconds: 3600 },
  { label: '1 day', seconds: 86400 },
  { label: '7 days', seconds: SHARE_DEFAULT_TTL_SECONDS },
  { label: '30 days', seconds: 2592000 },
] as const;

const SHARE_STATUS_META: Record<
  ShareLinkStatusDto,
  { label: string; className: string }
> = {
  ACTIVE: { label: 'Active', className: 'pill-success' },
  EXPIRED: { label: 'Expired', className: 'pill-warning' },
  REVOKED: { label: 'Revoked', className: 'pill-danger' },
};

export function FileSharesPanel({
  fileId,
  fileName,
  onClose,
  onSessionExpired,
}: {
  fileId: string;
  fileName: string;
  onClose: () => void;
  onSessionExpired: () => void;
}) {
  const [shares, setShares] = useState<ShareLinkSummary[]>([]);
  const [loading, setLoading] = useState(true);
  const [reloadTick, setReloadTick] = useState(0);
  const [expiresInSeconds, setExpiresInSeconds] = useState<number>(
    SHARE_DEFAULT_TTL_SECONDS,
  );
  const [creating, setCreating] = useState(false);
  const [revokingId, setRevokingId] = useState<string | null>(null);
  const [generatedUrl, setGeneratedUrl] = useState<string | null>(null);
  const [generatedShareId, setGeneratedShareId] = useState<string | null>(null);
  const [copyStatus, setCopyStatus] = useState<'idle' | 'copied' | 'error'>(
    'idle',
  );
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    const controller = new AbortController();

    async function loadShares(): Promise<void> {
      setLoading(true);
      setError(null);
      try {
        const data = await apiRequest<ListShareLinksResponse>(
          SHARE_ENDPOINTS.fileShares(fileId),
          {
            credentials: 'include',
            signal: controller.signal,
            fallbackError: 'Could not load share links.',
          },
        );
        setShares(data.shares);
      } catch (err: unknown) {
        if (err instanceof DOMException && err.name === 'AbortError') {
          return;
        }
        if (err instanceof ApiError && err.status === 401) {
          onSessionExpired();
          return;
        }
        setError(
          err instanceof Error ? err.message : 'Could not load share links.',
        );
      } finally {
        if (!controller.signal.aborted) {
          setLoading(false);
        }
      }
    }

    void loadShares();
    return () => {
      controller.abort();
    };
  }, [fileId, reloadTick, onSessionExpired]);

  async function handleCreate(): Promise<void> {
    if (creating) {
      return;
    }
    setError(null);
    setCopyStatus('idle');
    setCreating(true);

    try {
      const csrfToken = await fetchCsrfToken();
      const data = await apiRequest<CreateShareLinkResponse>(
        SHARE_ENDPOINTS.fileShares(fileId),
        {
          method: 'POST',
          credentials: 'include',
          headers: {
            'Content-Type': 'application/json',
            [CSRF_HEADER_NAME]: csrfToken,
          },
          body: JSON.stringify({ expiresInSeconds }),
          fallbackError: 'Could not create share link.',
        },
      );
      setGeneratedUrl(data.shareUrl);
      setGeneratedShareId(data.share.id);
      setShares((prev) => [data.share, ...prev]);
    } catch (err: unknown) {
      if (err instanceof ApiError && err.status === 401) {
        onSessionExpired();
        return;
      }
      setError(
        err instanceof Error ? err.message : 'Could not create share link.',
      );
    } finally {
      setCreating(false);
    }
  }

  async function handleCopy(): Promise<void> {
    if (!generatedUrl) {
      return;
    }
    try {
      await navigator.clipboard.writeText(generatedUrl);
      setCopyStatus('copied');
      setError(null);
    } catch {
      setCopyStatus('error');
      setError(
        'Could not copy automatically. Select and copy the link manually.',
      );
    }
  }

  async function handleRevoke(shareId: string): Promise<void> {
    if (revokingId !== null) {
      return;
    }
    setError(null);
    setRevokingId(shareId);

    try {
      const csrfToken = await fetchCsrfToken();
      const data = await apiRequest<RevokeShareLinkResponse>(
        SHARE_ENDPOINTS.revokeShare(fileId, shareId),
        {
          method: 'DELETE',
          credentials: 'include',
          headers: {
            [CSRF_HEADER_NAME]: csrfToken,
          },
          fallbackError: 'Could not revoke share link.',
        },
      );
      setShares((prev) =>
        prev.map((item) => (item.id === data.share.id ? data.share : item)),
      );
      if (generatedShareId === data.share.id) {
        setGeneratedUrl(null);
        setGeneratedShareId(null);
        setCopyStatus('idle');
      }
    } catch (err: unknown) {
      if (err instanceof ApiError && err.status === 401) {
        onSessionExpired();
        return;
      }
      setError(
        err instanceof Error ? err.message : 'Could not revoke share link.',
      );
    } finally {
      setRevokingId(null);
    }
  }

  return (
    <div className="share-panel" aria-label={`Share links for ${fileName}`}>
      <div className="share-panel-header">
        <span className="share-panel-title">Share &ldquo;{fileName}&rdquo;</span>
        <button
          type="button"
          className="button button-secondary button-compact"
          onClick={onClose}
        >
          Close
        </button>
      </div>

      {error ? (
        <div className="alert alert-error" role="alert">
          <span>{error}</span>
          {!loading && shares.length === 0 ? (
            <button
              type="button"
              className="button button-secondary button-compact"
              onClick={() => setReloadTick((prev) => prev + 1)}
            >
              Retry
            </button>
          ) : null}
        </div>
      ) : null}

      <div className="share-create-row">
        <label className="field-label" htmlFor={`share-expiry-${fileId}`}>
          Expires in
        </label>
        <select
          id={`share-expiry-${fileId}`}
          className="select-input"
          value={expiresInSeconds}
          onChange={(event) => setExpiresInSeconds(Number(event.target.value))}
          disabled={creating}
        >
          {EXPIRATION_OPTIONS.map((option) => (
            <option key={option.seconds} value={option.seconds}>
              {option.label}
            </option>
          ))}
        </select>
        <button
          type="button"
          className="button button-primary button-compact"
          onClick={() => void handleCreate()}
          disabled={creating}
        >
          {creating ? 'Creating...' : 'Create Share Link'}
        </button>
      </div>

      {generatedUrl ? (
        <div className="share-url-box" role="status">
          <p className="share-once-note">
            Copy this link now. For security, it will not be shown again.
          </p>
          <div className="share-url-row">
            <input
              type="text"
              className="share-url-input"
              value={generatedUrl}
              readOnly
              aria-label="Generated share link"
            />
            <button
              type="button"
              className="button button-secondary button-compact"
              onClick={() => void handleCopy()}
            >
              {copyStatus === 'copied' ? 'Copied' : 'Copy Link'}
            </button>
          </div>
          {copyStatus === 'copied' ? (
            <p className="share-once-note">Copied to clipboard.</p>
          ) : null}
        </div>
      ) : null}

      <div>
        {loading ? (
          <p className="state-message" role="status">
            Loading share links...
          </p>
        ) : shares.length === 0 ? (
          <p className="state-message">No share links created yet.</p>
        ) : (
          <ul className="shares-list" aria-label="Existing share links">
            {shares.map((share) => {
              const statusMeta = SHARE_STATUS_META[share.status];
              return (
                <li key={share.id} className="share-row">
                  <div className="share-row-meta">
                    <span className={`status-pill ${statusMeta.className}`}>
                      {statusMeta.label}
                    </span>
                    <span className="file-row-meta">
                      Created {formatDateTime(share.createdAt)}
                      {share.expiresAt
                        ? ` · Expires ${formatDateTime(share.expiresAt)}`
                        : ''}
                      {share.revokedAt
                        ? ` · Revoked ${formatDateTime(share.revokedAt)}`
                        : ''}
                    </span>
                  </div>
                  {share.status === 'ACTIVE' ? (
                    <button
                      type="button"
                      className="button button-danger button-compact"
                      onClick={() => void handleRevoke(share.id)}
                      disabled={revokingId !== null}
                    >
                      {revokingId === share.id ? 'Revoking...' : 'Revoke'}
                    </button>
                  ) : null}
                </li>
              );
            })}
          </ul>
        )}
      </div>
    </div>
  );
}
