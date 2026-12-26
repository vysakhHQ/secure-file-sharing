import { useEffect, useState } from 'react';
import {
  APP_NAME,
  SHARE_ENDPOINTS,
  type PublicShareDownloadResponse,
  type PublicShareMetadataResponse,
} from '@secureshare/shared';
import {
  ApiError,
  apiRequest,
  formatBytes,
  formatDateTime,
  formatFileType,
  triggerDirectDownload,
} from './api.js';
import { BrandMark } from './BrandMark.js';
import './App.css';

type LoadState =
  | { kind: 'loading' }
  | { kind: 'loaded'; data: PublicShareMetadataResponse }
  | { kind: 'error'; message: string };

function getPublicErrorFallback(status: number): string {
  if (status === 400) {
    return 'This share link format is invalid.';
  }
  if (status === 404) {
    return 'This share link was not found or the file is unavailable.';
  }
  if (status === 410) {
    return 'This share link has expired or been revoked.';
  }
  if (status >= 500) {
    return 'The server encountered an error. Please try again later.';
  }
  return 'This share link is invalid or unavailable.';
}

export function PublicSharePage({ token }: { token: string }) {
  const [state, setState] = useState<LoadState>({ kind: 'loading' });
  const [downloading, setDownloading] = useState(false);
  const [downloadError, setDownloadError] = useState<string | null>(null);

  useEffect(() => {
    const controller = new AbortController();

    async function loadShare(): Promise<void> {
      setState({ kind: 'loading' });
      try {
        const data = await apiRequest<PublicShareMetadataResponse>(
          SHARE_ENDPOINTS.publicMetadata(token),
          {
            signal: controller.signal,
            fallbackError: 'This share link is invalid or unavailable.',
          },
        );
        setState({ kind: 'loaded', data });
      } catch (error: unknown) {
        if (error instanceof DOMException && error.name === 'AbortError') {
          return;
        }
        if (error instanceof ApiError) {
          const message =
            error.status >= 500 || error.status === 429
              ? error.message
              : error.message || getPublicErrorFallback(error.status);
          setState({
            kind: 'error',
            message:
              error.message === 'This share link is invalid or unavailable.'
                ? getPublicErrorFallback(error.status)
                : message,
          });
          return;
        }
        setState({
          kind: 'error',
          message: 'Could not reach the server. Please try again.',
        });
      }
    }

    void loadShare();
    return () => {
      controller.abort();
    };
  }, [token]);

  async function handleDownload(): Promise<void> {
    if (downloading) {
      return;
    }
    setDownloadError(null);
    setDownloading(true);

    try {
      const payload = await apiRequest<PublicShareDownloadResponse>(
        SHARE_ENDPOINTS.publicDownload(token),
        {
          fallbackError: 'This share link is no longer available for download.',
        },
      );
      triggerDirectDownload(payload.downloadUrl);
    } catch (error: unknown) {
      if (error instanceof ApiError && error.status >= 500) {
        setDownloadError(
          'Could not prepare the download right now. Please try again later.',
        );
        return;
      }
      setDownloadError(
        error instanceof Error
          ? error.message
          : 'Could not download file. Please try again.',
      );
    } finally {
      setDownloading(false);
    }
  }

  return (
    <main className="page">
      <section className="card" aria-labelledby="share-title">
        <div className="brand card-brand">
          <BrandMark />
          <span>{APP_NAME}</span>
        </div>
        <span className="badge">Shared File</span>
        <h1 id="share-title">Secure download</h1>

        {state.kind === 'loading' ? (
          <p className="state-message" role="status">
            Verifying share link...
          </p>
        ) : null}

        {state.kind === 'error' ? (
          <div>
            <p className="alert alert-error" role="alert">
              {state.message}
            </p>
            <a className="button button-secondary" href="/">
              Go to {APP_NAME}
            </a>
          </div>
        ) : null}

        {state.kind === 'loaded' ? (
          <div>
            <p className="subtitle">
              A file has been shared with you via an expiring link.
            </p>

            {downloadError ? (
              <p className="alert alert-error" role="alert">
                {downloadError}
              </p>
            ) : null}

            <div className="status-panel">
              <div className="status-row">
                <span className="label">File name</span>
                <span className="value">{state.data.file.originalName}</span>
              </div>
              <div className="status-row">
                <span className="label">Type</span>
                <span className="value" title={state.data.file.mimeType}>
                  {formatFileType(state.data.file.mimeType)}
                </span>
              </div>
              <div className="status-row">
                <span className="label">Size</span>
                <span className="value">
                  {formatBytes(state.data.file.sizeBytes)}
                </span>
              </div>
              <div className="status-row">
                <span className="label">Link status</span>
                <span className="value">
                  <span className="status-pill pill-success">Active</span>
                </span>
              </div>
              {state.data.expiresAt ? (
                <div className="status-row">
                  <span className="label">Expires</span>
                  <span className="value">
                    {formatDateTime(state.data.expiresAt)}
                  </span>
                </div>
              ) : null}
            </div>

            <div className="share-public-actions">
              <button
                type="button"
                className="button button-primary button-full"
                onClick={() => void handleDownload()}
                disabled={downloading}
              >
                {downloading ? 'Preparing download...' : 'Download file'}
              </button>
            </div>
          </div>
        ) : null}
      </section>
    </main>
  );
}
