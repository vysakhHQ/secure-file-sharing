import { useCallback, useEffect, useState } from 'react';
import {
  APP_NAME,
  AUTH_ENDPOINTS,
  AUTH_ERROR_MESSAGES,
  CSRF_HEADER_NAME,
  HEALTH_ENDPOINT,
  isAuthErrorCode,
  type AuthMeResponse,
  type AuthUser,
  type HealthResponse,
} from '@secureshare/shared';
import { ActivityPage } from './ActivityPage.js';
import { ApiError, apiRequest, fetchCsrfToken } from './api.js';
import { BrandMark } from './BrandMark.js';
import { FileUploads } from './FileUploads.js';
import { PublicSharePage } from './PublicSharePage.js';
import './App.css';

type HealthState =
  | { kind: 'loading' }
  | { kind: 'loaded'; data: HealthResponse }
  | { kind: 'unavailable' };

type AuthState =
  | { kind: 'loading' }
  | { kind: 'authenticated'; user: AuthUser }
  | { kind: 'unauthenticated' };

type ActiveTab = 'files' | 'activity';

function consumeInitialAuthError(): string | null {
  const url = new URL(window.location.href);
  const rawError = url.searchParams.get('auth_error');
  if (!rawError) {
    return null;
  }

  url.searchParams.delete('auth_error');
  const cleanSearch = url.searchParams.toString();
  const cleanUrl = `${url.pathname}${cleanSearch ? `?${cleanSearch}` : ''}${url.hash}`;
  window.history.replaceState({}, '', cleanUrl);

  return isAuthErrorCode(rawError)
    ? AUTH_ERROR_MESSAGES[rawError]
    : AUTH_ERROR_MESSAGES.auth_failed;
}

function getPublicShareToken(pathname: string): string | null {
  const match = pathname.match(/^\/share\/([^/]+)$/);
  if (!match || !match[1]) {
    return null;
  }
  try {
    return decodeURIComponent(match[1]);
  } catch {
    return match[1];
  }
}

export function App() {
  const shareToken = getPublicShareToken(window.location.pathname);
  if (shareToken !== null) {
    return <PublicSharePage token={shareToken} />;
  }
  return <HomePage />;
}

function HomePage() {
  const [health, setHealth] = useState<HealthState>({ kind: 'loading' });
  const [auth, setAuth] = useState<AuthState>({ kind: 'loading' });
  const [activeTab, setActiveTab] = useState<ActiveTab>('files');
  const [authError, setAuthError] = useState<string | null>(() =>
    consumeInitialAuthError(),
  );
  const [isLoggingOut, setIsLoggingOut] = useState(false);

  const handleSessionExpired = useCallback(() => {
    setActiveTab('files');
    setAuth({ kind: 'unauthenticated' });
    setAuthError('Your session has expired. Please sign in again.');
  }, []);

  useEffect(() => {
    const controller = new AbortController();

    async function checkHealth(): Promise<void> {
      try {
        const data = await apiRequest<HealthResponse>(HEALTH_ENDPOINT, {
          signal: controller.signal,
          fallbackError: 'Health check unavailable.',
        });
        setHealth({ kind: 'loaded', data });
      } catch (error: unknown) {
        if (error instanceof DOMException && error.name === 'AbortError') {
          return;
        }
        setHealth({ kind: 'unavailable' });
      }
    }

    async function restoreSession(): Promise<void> {
      try {
        const data = await apiRequest<AuthMeResponse>(AUTH_ENDPOINTS.me, {
          credentials: 'include',
          signal: controller.signal,
          fallbackError: 'Could not verify session.',
        });
        setAuth({ kind: 'authenticated', user: data.user });
      } catch (error: unknown) {
        if (error instanceof DOMException && error.name === 'AbortError') {
          return;
        }
        setAuth({ kind: 'unauthenticated' });
      }
    }

    void checkHealth();
    void restoreSession();

    return () => {
      controller.abort();
    };
  }, []);

  async function handleLogout(): Promise<void> {
    if (isLoggingOut) {
      return;
    }
    setAuthError(null);
    setIsLoggingOut(true);

    try {
      const csrfToken = await fetchCsrfToken();
      await apiRequest<{ status: string }>(AUTH_ENDPOINTS.logout, {
        method: 'POST',
        credentials: 'include',
        headers: {
          [CSRF_HEADER_NAME]: csrfToken,
        },
        fallbackError: 'Could not sign out. Please try again.',
      });
      setActiveTab('files');
      setAuth({ kind: 'unauthenticated' });
    } catch (error: unknown) {
      if (error instanceof ApiError && error.status === 401) {
        setActiveTab('files');
        setAuth({ kind: 'unauthenticated' });
        return;
      }
      setAuthError(
        error instanceof ApiError && error.status === 429
          ? error.message
          : 'Could not sign out. Please try again.',
      );
    } finally {
      setIsLoggingOut(false);
    }
  }

  const apiLabel =
    health.kind === 'loading'
      ? 'Checking...'
      : health.kind === 'loaded' && health.data.status === 'ok'
        ? 'Online'
        : health.kind === 'loaded'
          ? 'Degraded'
          : 'Unavailable';

  const apiClass =
    health.kind === 'loading'
      ? 'pending'
      : health.kind === 'loaded' && health.data.status === 'ok'
        ? 'ok'
        : 'error';

  const dbLabel =
    health.kind === 'loading'
      ? 'Checking...'
      : health.kind === 'loaded'
        ? health.data.database === 'up'
          ? 'Connected'
          : 'Disconnected'
        : 'Unknown';

  const dbClass =
    health.kind === 'loading'
      ? 'pending'
      : health.kind === 'loaded' && health.data.database === 'up'
        ? 'ok'
        : 'error';

  if (auth.kind === 'authenticated') {
    return (
      <div className="app-shell">
        <header className="app-header">
          <div className="header-inner">
            <div className="brand-group">
              <div className="brand">
                <BrandMark />
                <span>{APP_NAME}</span>
              </div>
              <nav className="nav-tabs" aria-label="Primary navigation">
                <button
                  type="button"
                  className={`nav-tab ${activeTab === 'files' ? 'nav-tab-active' : ''}`}
                  aria-current={activeTab === 'files' ? 'page' : undefined}
                  onClick={() => setActiveTab('files')}
                >
                  Files
                </button>
                <button
                  type="button"
                  className={`nav-tab ${activeTab === 'activity' ? 'nav-tab-active' : ''}`}
                  aria-current={activeTab === 'activity' ? 'page' : undefined}
                  onClick={() => setActiveTab('activity')}
                >
                  Activity
                </button>
              </nav>
            </div>

            <div className="account-group">
              <div className="profile-info">
                {auth.user.avatarUrl ? (
                  <img
                    className="avatar"
                    src={auth.user.avatarUrl}
                    alt={`${auth.user.displayName} profile`}
                    referrerPolicy="no-referrer"
                  />
                ) : null}
                <div className="profile-text">
                  <p className="profile-name">{auth.user.displayName}</p>
                  <p className="profile-email">{auth.user.email}</p>
                </div>
              </div>
              <button
                type="button"
                className="button button-secondary button-compact"
                onClick={() => void handleLogout()}
                disabled={isLoggingOut}
              >
                {isLoggingOut ? 'Signing out...' : 'Sign out'}
              </button>
            </div>
          </div>
        </header>

        <main className="app-main">
          {authError ? (
            <div className="alert alert-error" role="alert">
              <span>{authError}</span>
            </div>
          ) : null}

          {activeTab === 'files' ? (
            <FileUploads onSessionExpired={handleSessionExpired} />
          ) : (
            <ActivityPage onSessionExpired={handleSessionExpired} />
          )}
        </main>

        <footer className="app-footer">
          <div className="footer-inner">
            <span>{APP_NAME}</span>
            <div className="footer-status" aria-live="polite">
              <span className={`footer-metric ${apiClass}`}>
                API: <strong>{apiLabel}</strong>
              </span>
              <span className={`footer-metric ${dbClass}`}>
                PostgreSQL: <strong>{dbLabel}</strong>
              </span>
            </div>
          </div>
        </footer>
      </div>
    );
  }

  return (
    <main className="page">
      <section className="card" aria-labelledby="app-title">
        <div className="brand card-brand">
          <BrandMark />
          <span>{APP_NAME}</span>
        </div>
        <h1 id="app-title">Private file sharing</h1>
        <p className="subtitle">
          Upload verified files, generate expiring share links, and review
          security activity for your account.
        </p>

        <div aria-live="polite">
          {authError ? (
            <p className="alert alert-error" role="alert">
              {authError}
            </p>
          ) : null}

          {auth.kind === 'loading' ? (
            <p className="state-message" role="status">
              Checking session...
            </p>
          ) : (
            <a
              className="button button-primary button-full"
              href={AUTH_ENDPOINTS.google}
            >
              Sign in with Google
            </a>
          )}
        </div>

        <div className="status-panel" aria-live="polite">
          <div className="status-row">
            <span className="label">API Service</span>
            <span className={`value ${apiClass}`}>{apiLabel}</span>
          </div>
          <div className="status-row">
            <span className="label">PostgreSQL</span>
            <span className={`value ${dbClass}`}>{dbLabel}</span>
          </div>
        </div>
      </section>
    </main>
  );
}
