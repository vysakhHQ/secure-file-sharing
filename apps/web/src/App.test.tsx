import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import {
  AUDIT_LOGS_ENDPOINT,
  AUTH_ENDPOINTS,
  CSRF_HEADER_NAME,
  FILES_ENDPOINTS,
  HEALTH_ENDPOINT,
  SHARE_ENDPOINTS,
} from '@secureshare/shared';
import { fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { App } from './App.js';

afterEach(() => {
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
  window.history.replaceState({}, '', '/');
  window.localStorage.clear();
  window.sessionStorage.clear();
});

function jsonResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json' },
  });
}

function okHealthResponse(): Response {
  return jsonResponse({
    status: 'ok',
    service: 'secureshare-api',
    database: 'up',
    timestamp: '2026-12-25T00:00:00.000Z',
  });
}

function aliceAuthResponse(): Response {
  return jsonResponse({
    user: {
      id: 'user-1',
      email: 'alice@example.com',
      displayName: 'Alice Example',
      avatarUrl: null,
      createdAt: '2026-12-25T00:00:00.000Z',
      lastLoginAt: '2026-12-25T00:00:00.000Z',
    },
  });
}

function expectNoBrowserStorage(): void {
  expect(window.localStorage.length).toBe(0);
  expect(window.sessionStorage.length).toBe(0);
}

describe('App', () => {
  it('renders sign-in screen and system status when unauthenticated', async () => {
    vi.stubGlobal(
      'fetch',
      vi.fn((input: RequestInfo | URL) => {
        const url = String(input);
        if (url === HEALTH_ENDPOINT) {
          return Promise.resolve(okHealthResponse());
        }
        if (url === AUTH_ENDPOINTS.me) {
          return Promise.resolve(jsonResponse({ message: 'Unauthorized' }, 401));
        }
        return Promise.reject(new Error(`Unexpected fetch: ${url}`));
      }),
    );

    render(<App />);

    expect(
      screen.getByRole('heading', { name: 'Private file sharing' }),
    ).toBeInTheDocument();
    expect(await screen.findByText('Online')).toBeInTheDocument();
    expect(await screen.findByText('Connected')).toBeInTheDocument();

    const signInLink = await screen.findByRole('link', {
      name: 'Sign in with Google',
    });
    expect(signInLink).toHaveAttribute('href', AUTH_ENDPOINTS.google);
    expectNoBrowserStorage();
  });

  it('restores authenticated dashboard, validates and uploads a file directly to S3, downloads it, and signs out with CSRF', async () => {
    const fileId = '11111111-1111-4111-8111-111111111111';
    const setRequestHeader = vi.fn();
    const open = vi.fn();
    class MockXhr {
      upload: { onprogress: ((event: ProgressEvent) => void) | null } = {
        onprogress: null,
      };
      status = 200;
      onload: (() => void) | null = null;
      onerror: (() => void) | null = null;
      onabort: (() => void) | null = null;
      open = open;
      setRequestHeader = setRequestHeader;
      send() {
        this.upload.onprogress?.({
          lengthComputable: true,
          loaded: 5,
          total: 5,
        } as ProgressEvent);
        this.onload?.();
      }
    }
    vi.stubGlobal('XMLHttpRequest', MockXhr);

    const fetchMock = vi.fn((input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input);
      if (url === HEALTH_ENDPOINT) {
        return Promise.resolve(okHealthResponse());
      }
      if (url === AUTH_ENDPOINTS.me) {
        return Promise.resolve(aliceAuthResponse());
      }
      if (url === FILES_ENDPOINTS.list) {
        return Promise.resolve(jsonResponse({ files: [] }));
      }
      if (url === AUTH_ENDPOINTS.csrf) {
        return Promise.resolve(jsonResponse({ csrfToken: 'csrf-token-123' }));
      }
      if (url === FILES_ENDPOINTS.initiateUpload) {
        return Promise.resolve(
          jsonResponse(
            {
              fileId,
              uploadUrl: 'http://localhost:9000/secureshare-local/uploads/random',
              uploadMethod: 'PUT',
              uploadHeaders: {
                'Content-Type': 'text/plain',
                'If-None-Match': '*',
              },
              expiresAt: '2026-12-25T00:02:00.000Z',
              expiresInSeconds: 120,
            },
            201,
          ),
        );
      }
      if (url === FILES_ENDPOINTS.completeUpload(fileId)) {
        return Promise.resolve(
          jsonResponse({
            file: {
              id: fileId,
              originalName: 'hello.txt',
              mimeType: 'text/plain',
              sizeBytes: 5,
              status: 'AVAILABLE',
              createdAt: '2026-12-25T00:00:00.000Z',
              completedAt: '2026-12-25T00:00:01.000Z',
            },
          }),
        );
      }
      if (url === FILES_ENDPOINTS.download(fileId)) {
        expect(init?.credentials).toBe('include');
        return Promise.resolve(
          jsonResponse({
            fileId,
            originalName: 'hello.txt',
            mimeType: 'text/plain',
            sizeBytes: 5,
            downloadUrl:
              'http://localhost:9000/secureshare-local/uploads/random?sig=1',
            expiresAt: '2026-12-25T00:02:00.000Z',
            expiresInSeconds: 120,
          }),
        );
      }
      if (url === AUTH_ENDPOINTS.logout) {
        expect(init?.method).toBe('POST');
        expect(init?.credentials).toBe('include');
        const headers = init?.headers as Record<string, string>;
        expect(headers[CSRF_HEADER_NAME]).toBe('csrf-token-123');
        return Promise.resolve(jsonResponse({ status: 'ok' }));
      }
      return Promise.reject(new Error(`Unexpected fetch: ${url}`));
    });
    vi.stubGlobal('fetch', fetchMock);

    render(<App />);

    expect(await screen.findByText('Alice Example')).toBeInTheDocument();
    expect(screen.getByText('alice@example.com')).toBeInTheDocument();
    expect(
      screen.getByRole('button', { name: 'Files' }),
    ).toHaveAttribute('aria-current', 'page');
    expect(await screen.findByText('No files uploaded yet')).toBeInTheDocument();

    const input = screen.getByLabelText('Select file');
    const badFile = new File(['<html></html>'], 'bad.html', {
      type: 'text/html',
    });
    fireEvent.change(input, { target: { files: [badFile] } });
    expect(
      await screen.findByText(/Unsupported file type/i),
    ).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Upload' })).toBeDisabled();

    const emptyFile = new File([], 'empty.txt', { type: 'text/plain' });
    fireEvent.change(input, { target: { files: [emptyFile] } });
    expect(
      await screen.findByText('Empty files cannot be uploaded.'),
    ).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Upload' })).toBeDisabled();

    const oversizedFile = new File(['a'], 'huge.pdf', {
      type: 'application/pdf',
    });
    Object.defineProperty(oversizedFile, 'size', {
      value: 25 * 1024 * 1024 + 1,
    });
    fireEvent.change(input, { target: { files: [oversizedFile] } });
    expect(
      await screen.findByText('File exceeds the maximum allowed size of 25 MB.'),
    ).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Upload' })).toBeDisabled();

    const goodFile = new File(['hello'], 'hello.txt', { type: 'text/plain' });
    fireEvent.change(input, { target: { files: [goodFile] } });
    expect(screen.getByText('hello.txt')).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: 'Upload' }));

    expect(
      await screen.findByText('Uploaded "hello.txt" successfully.'),
    ).toBeInTheDocument();
    expect(open).toHaveBeenCalledWith(
      'PUT',
      'http://localhost:9000/secureshare-local/uploads/random',
    );
    expect(setRequestHeader).toHaveBeenCalledWith('If-None-Match', '*');
    const filesList = screen.getByRole('list', { name: 'Uploaded files' });
    expect(within(filesList).getByText('Available')).toBeInTheDocument();
    expect(within(filesList).getByText('Plain text')).toBeInTheDocument();
    expect(within(filesList).getByText(/Uploaded/i)).toBeInTheDocument();

    // Direct download uses rel="noopener noreferrer"
    let capturedRel = '';
    const anchorClick = vi
      .spyOn(HTMLAnchorElement.prototype, 'click')
      .mockImplementation(function (this: HTMLAnchorElement) {
        capturedRel = this.rel;
      });

    fireEvent.click(screen.getByRole('button', { name: 'Download' }));
    await waitFor(() => {
      expect(anchorClick).toHaveBeenCalledTimes(1);
    });
    expect(capturedRel).toBe('noopener noreferrer');
    expectNoBrowserStorage();

    fireEvent.click(screen.getByRole('button', { name: 'Sign out' }));

    await waitFor(() => {
      expect(
        screen.getByRole('link', { name: 'Sign in with Google' }),
      ).toBeInTheDocument();
    });
    expectNoBrowserStorage();
  });

  it('shows upload progress and cancels pending upload when direct storage transfer fails', async () => {
    const fileId = '33333333-3333-4333-8333-333333333333';
    class FailingXhr {
      upload: { onprogress: ((event: ProgressEvent) => void) | null } = {
        onprogress: null,
      };
      status = 0;
      onload: (() => void) | null = null;
      onerror: (() => void) | null = null;
      onabort: (() => void) | null = null;
      open() {}
      setRequestHeader() {}
      send() {
        this.upload.onprogress?.({
          lengthComputable: true,
          loaded: 2,
          total: 5,
        } as ProgressEvent);
        this.onerror?.();
      }
    }
    vi.stubGlobal('XMLHttpRequest', FailingXhr);

    let cancelCalled = false;
    vi.stubGlobal(
      'fetch',
      vi.fn((input: RequestInfo | URL, init?: RequestInit) => {
        const url = String(input);
        if (url === HEALTH_ENDPOINT) {
          return Promise.resolve(okHealthResponse());
        }
        if (url === AUTH_ENDPOINTS.me) {
          return Promise.resolve(aliceAuthResponse());
        }
        if (url === FILES_ENDPOINTS.list) {
          return Promise.resolve(jsonResponse({ files: [] }));
        }
        if (url === AUTH_ENDPOINTS.csrf) {
          return Promise.resolve(jsonResponse({ csrfToken: 'csrf-upload' }));
        }
        if (url === FILES_ENDPOINTS.initiateUpload) {
          return Promise.resolve(
            jsonResponse(
              {
                fileId,
                uploadUrl: 'http://localhost:9000/secureshare-local/uploads/fail',
                uploadMethod: 'PUT',
                uploadHeaders: { 'Content-Type': 'text/plain' },
                expiresAt: '2026-12-25T00:02:00.000Z',
                expiresInSeconds: 120,
              },
              201,
            ),
          );
        }
        if (
          url === FILES_ENDPOINTS.cancelUpload(fileId) &&
          init?.method === 'DELETE'
        ) {
          cancelCalled = true;
          return Promise.resolve(jsonResponse({ status: 'ok', fileId }));
        }
        return Promise.reject(new Error(`Unexpected fetch: ${url}`));
      }),
    );

    render(<App />);
    expect(await screen.findByText('No files uploaded yet')).toBeInTheDocument();

    const input = screen.getByLabelText('Select file');
    const file = new File(['hello'], 'fail.txt', { type: 'text/plain' });
    fireEvent.change(input, { target: { files: [file] } });
    fireEvent.click(screen.getByRole('button', { name: 'Upload' }));

    expect(
      await screen.findByText('Direct upload to object storage failed.'),
    ).toBeInTheDocument();
    expect(cancelCalled).toBe(true);
    expectNoBrowserStorage();
  });

  it('shows file list error with retry recovery', async () => {
    let attempts = 0;
    vi.stubGlobal(
      'fetch',
      vi.fn((input: RequestInfo | URL) => {
        const url = String(input);
        if (url === HEALTH_ENDPOINT) {
          return Promise.resolve(okHealthResponse());
        }
        if (url === AUTH_ENDPOINTS.me) {
          return Promise.resolve(aliceAuthResponse());
        }
        if (url === FILES_ENDPOINTS.list) {
          attempts += 1;
          if (attempts === 1) {
            return Promise.resolve(
              jsonResponse({ message: 'Internal stack trace secret' }, 500),
            );
          }
          return Promise.resolve(
            jsonResponse({
              files: [
                {
                  id: 'file-1',
                  originalName: 'recovered.pdf',
                  mimeType: 'application/pdf',
                  sizeBytes: 1024,
                  status: 'AVAILABLE',
                  createdAt: '2026-12-25T00:00:00.000Z',
                  completedAt: '2026-12-25T00:00:01.000Z',
                },
              ],
            }),
          );
        }
        return Promise.reject(new Error(`Unexpected fetch: ${url}`));
      }),
    );

    render(<App />);
    expect(
      await screen.findByText('Could not load your files.'),
    ).toBeInTheDocument();
    expect(
      screen.queryByText(/Internal stack trace secret/i),
    ).not.toBeInTheDocument();

    fireEvent.click(screen.getByRole('button', { name: 'Retry' }));
    expect(await screen.findByText('recovered.pdf')).toBeInTheDocument();
  });

  it('displays safe auth error message and clears query parameter', async () => {
    window.history.replaceState({}, '', '/?auth_error=unverified_email');
    vi.stubGlobal(
      'fetch',
      vi.fn().mockRejectedValue(new Error('Network error')),
    );

    render(<App />);

    expect(
      await screen.findByText(
        'A verified Google email address is required to sign in.',
      ),
    ).toBeInTheDocument();
    expect(window.location.search).toBe('');
    expect(await screen.findByText('Unavailable')).toBeInTheDocument();
    expect(await screen.findByText('Unknown')).toBeInTheDocument();
  });

  it('manages share links (create, copy success/failure, statuses, revoke) without browser storage', async () => {
    const fileId = '11111111-1111-4111-8111-111111111111';
    const shareId = '22222222-2222-4222-8222-222222222222';
    const expiredId = '44444444-4444-4444-8444-444444444444';
    const rawToken = 'T'.repeat(43);
    const createdShare = {
      id: shareId,
      fileId,
      status: 'ACTIVE',
      createdAt: '2026-12-25T00:00:00.000Z',
      expiresAt: '2027-01-01T00:00:00.000Z',
      revokedAt: null,
    };
    const expiredShare = {
      id: expiredId,
      fileId,
      status: 'EXPIRED',
      createdAt: '2026-12-01T00:00:00.000Z',
      expiresAt: '2026-12-08T00:00:00.000Z',
      revokedAt: null,
    };

    const writeText = vi.fn().mockResolvedValueOnce(undefined).mockRejectedValueOnce(new Error('Denied'));
    Object.defineProperty(navigator, 'clipboard', {
      configurable: true,
      value: { writeText },
    });

    vi.stubGlobal(
      'fetch',
      vi.fn((input: RequestInfo | URL, init?: RequestInit) => {
        const url = String(input);
        if (url === HEALTH_ENDPOINT) {
          return Promise.resolve(okHealthResponse());
        }
        if (url === AUTH_ENDPOINTS.me) {
          return Promise.resolve(aliceAuthResponse());
        }
        if (url === FILES_ENDPOINTS.list) {
          return Promise.resolve(
            jsonResponse({
              files: [
                {
                  id: fileId,
                  originalName: 'doc.pdf',
                  mimeType: 'application/pdf',
                  sizeBytes: 2048,
                  status: 'AVAILABLE',
                  createdAt: '2026-12-25T00:00:00.000Z',
                  completedAt: '2026-12-25T00:00:01.000Z',
                },
              ],
            }),
          );
        }
        if (
          url === SHARE_ENDPOINTS.fileShares(fileId) &&
          (!init || !init.method)
        ) {
          return Promise.resolve(jsonResponse({ shares: [expiredShare] }));
        }
        if (url === AUTH_ENDPOINTS.csrf) {
          return Promise.resolve(jsonResponse({ csrfToken: 'csrf-share' }));
        }
        if (
          url === SHARE_ENDPOINTS.fileShares(fileId) &&
          init?.method === 'POST'
        ) {
          const headers = init.headers as Record<string, string>;
          expect(headers[CSRF_HEADER_NAME]).toBe('csrf-share');
          return Promise.resolve(
            jsonResponse(
              {
                share: createdShare,
                shareUrl: `http://localhost:5173/share/${rawToken}`,
              },
              201,
            ),
          );
        }
        if (
          url === SHARE_ENDPOINTS.revokeShare(fileId, shareId) &&
          init?.method === 'DELETE'
        ) {
          const headers = init.headers as Record<string, string>;
          expect(headers[CSRF_HEADER_NAME]).toBe('csrf-share');
          return Promise.resolve(
            jsonResponse({
              share: {
                ...createdShare,
                status: 'REVOKED',
                revokedAt: '2026-12-25T00:10:00.000Z',
              },
            }),
          );
        }
        return Promise.reject(new Error(`Unexpected fetch: ${url}`));
      }),
    );

    render(<App />);
    expect(await screen.findByText('doc.pdf')).toBeInTheDocument();

    const shareButton = screen.getByRole('button', { name: 'Share' });
    expect(shareButton).toHaveAttribute('aria-expanded', 'false');
    fireEvent.click(shareButton);
    expect(shareButton).toHaveAttribute('aria-expanded', 'true');
    expect(await screen.findByText('Expired')).toBeInTheDocument();

    fireEvent.click(screen.getByRole('button', { name: 'Create Share Link' }));
    const linkInput = await screen.findByLabelText('Generated share link');
    expect(linkInput).toHaveValue(`http://localhost:5173/share/${rawToken}`);
    expect(screen.getByText('Active')).toBeInTheDocument();

    // Copy succeeds
    fireEvent.click(screen.getByRole('button', { name: 'Copy Link' }));
    expect(await screen.findByText('Copied to clipboard.')).toBeInTheDocument();
    expect(writeText).toHaveBeenCalledWith(
      `http://localhost:5173/share/${rawToken}`,
    );

    // Copy failure fallback
    fireEvent.click(screen.getByRole('button', { name: 'Copied' }));
    expect(
      await screen.findByText(
        'Could not copy automatically. Select and copy the link manually.',
      ),
    ).toBeInTheDocument();

    // Revoke clears the active generated URL and marks link Revoked
    fireEvent.click(screen.getByRole('button', { name: 'Revoke' }));
    expect(await screen.findByText('Revoked')).toBeInTheDocument();
    expect(
      screen.queryByLabelText('Generated share link'),
    ).not.toBeInTheDocument();
    expectNoBrowserStorage();
  });

  it('renders Activity page with human-readable labels, filters, pagination, and handles 401 expiry', async () => {
    const requestedUrls: string[] = [];
    vi.stubGlobal(
      'fetch',
      vi.fn((input: RequestInfo | URL) => {
        const url = String(input);
        requestedUrls.push(url);
        if (url === HEALTH_ENDPOINT) {
          return Promise.resolve(okHealthResponse());
        }
        if (url === AUTH_ENDPOINTS.me) {
          return Promise.resolve(aliceAuthResponse());
        }
        if (url === FILES_ENDPOINTS.list) {
          return Promise.resolve(jsonResponse({ files: [] }));
        }
        if (url.startsWith(AUDIT_LOGS_ENDPOINT)) {
          const parsed = new URL(url, 'http://localhost');
          const page = Number(parsed.searchParams.get('page') ?? '1');
          const outcome = parsed.searchParams.get('outcome');
          if (outcome === 'FAILURE') {
            return Promise.resolve(
              jsonResponse({
                logs: [
                  {
                    id: 'log-fail',
                    action: 'file.upload.failed',
                    outcome: 'FAILURE',
                    targetType: 'file',
                    targetId: 'f-1',
                    metadata: { reason: 'mime_type_mismatch' },
                    createdAt: '2026-12-25T10:00:00.000Z',
                  },
                ],
                pagination: { page: 1, limit: 10, total: 1, totalPages: 1 },
              }),
            );
          }
          if (page === 2) {
            return Promise.resolve(
              jsonResponse({
                logs: [],
                pagination: { page: 2, limit: 10, total: 0, totalPages: 0 },
              }),
            );
          }
          return Promise.resolve(
            jsonResponse({
              logs: [
                {
                  id: 'log-1',
                  action: 'auth.login.succeeded',
                  outcome: 'SUCCESS',
                  targetType: 'user',
                  targetId: 'user-1',
                  metadata: null,
                  createdAt: '2026-12-25T12:00:00.000Z',
                },
              ],
              pagination: { page: 1, limit: 10, total: 12, totalPages: 2 },
            }),
          );
        }
        return Promise.reject(new Error(`Unexpected fetch: ${url}`));
      }),
    );

    render(<App />);
    expect(await screen.findByText('Alice Example')).toBeInTheDocument();

    const activityTab = screen.getByRole('button', { name: 'Activity' });
    fireEvent.click(activityTab);
    expect(activityTab).toHaveAttribute('aria-current', 'page');

    expect(
      await screen.findByText('Signed in with Google'),
    ).toBeInTheDocument();
    expect(screen.getByText('Success')).toBeInTheDocument();
    expect(screen.queryByText('auth.login.succeeded')).not.toBeInTheDocument();
    expect(screen.getByText(/Page 1 of 2/i)).toBeInTheDocument();

    // Filter by outcome
    fireEvent.change(screen.getByLabelText('Outcome'), {
      target: { value: 'FAILURE' },
    });
    expect(
      await screen.findByText('Upload failed verification'),
    ).toBeInTheDocument();
    const activityList = screen.getByRole('list', {
      name: 'Security activity events',
    });
    expect(within(activityList).getByText('Failed')).toBeInTheDocument();
    expect(
      within(activityList).getByText(/File content did not match declared type/i),
    ).toBeInTheDocument();

    // Clear filters and paginate
    fireEvent.click(screen.getByRole('button', { name: 'Clear filters' }));
    expect(
      await screen.findByText('Signed in with Google'),
    ).toBeInTheDocument();

    fireEvent.click(screen.getByRole('button', { name: 'Next' }));
    expect(await screen.findByText('No activity found')).toBeInTheDocument();
    expect(
      requestedUrls.some((url) => url.includes('page=2&limit=10')),
    ).toBe(true);
    expectNoBrowserStorage();
  });

  it('redirects back to sign-in when a protected request returns 401', async () => {
    vi.stubGlobal(
      'fetch',
      vi.fn((input: RequestInfo | URL) => {
        const url = String(input);
        if (url === HEALTH_ENDPOINT) {
          return Promise.resolve(okHealthResponse());
        }
        if (url === AUTH_ENDPOINTS.me) {
          return Promise.resolve(aliceAuthResponse());
        }
        if (url === FILES_ENDPOINTS.list) {
          return Promise.resolve(jsonResponse({ message: 'Unauthorized' }, 401));
        }
        return Promise.reject(new Error(`Unexpected fetch: ${url}`));
      }),
    );

    render(<App />);
    expect(
      await screen.findByText('Your session has expired. Please sign in again.'),
    ).toBeInTheDocument();
    expect(
      screen.getByRole('link', { name: 'Sign in with Google' }),
    ).toBeInTheDocument();
  });

  it('renders public share page metadata, download action, and safe error states', async () => {
    const token = 'Q'.repeat(43);
    window.history.replaceState({}, '', `/share/${token}`);
    let capturedRel = '';
    const anchorClick = vi
      .spyOn(HTMLAnchorElement.prototype, 'click')
      .mockImplementation(function (this: HTMLAnchorElement) {
        capturedRel = this.rel;
      });

    vi.stubGlobal(
      'fetch',
      vi.fn((input: RequestInfo | URL) => {
        const url = String(input);
        if (url === SHARE_ENDPOINTS.publicMetadata(token)) {
          return Promise.resolve(
            jsonResponse({
              file: {
                originalName: 'public.pdf',
                mimeType: 'application/pdf',
                sizeBytes: 1234,
              },
              expiresAt: '2027-01-01T00:00:00.000Z',
            }),
          );
        }
        if (url === SHARE_ENDPOINTS.publicDownload(token)) {
          return Promise.resolve(
            jsonResponse({
              originalName: 'public.pdf',
              mimeType: 'application/pdf',
              sizeBytes: 1234,
              downloadUrl: 'http://localhost:9000/secureshare-local/obj?sig=1',
              expiresAt: '2026-12-25T00:02:00.000Z',
              expiresInSeconds: 120,
            }),
          );
        }
        return Promise.reject(new Error(`Unexpected fetch: ${url}`));
      }),
    );

    const first = render(<App />);
    expect(await screen.findByText('public.pdf')).toBeInTheDocument();
    expect(screen.getByText('PDF')).toBeInTheDocument();
    expect(screen.getByText('Active')).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: 'Download file' }));
    await waitFor(() => expect(anchorClick).toHaveBeenCalledTimes(1));
    expect(capturedRel).toBe('noopener noreferrer');
    first.unmount();

    // 410 Revoked / expired
    vi.stubGlobal(
      'fetch',
      vi.fn().mockResolvedValue(
        jsonResponse({ message: 'This share link has been revoked.' }, 410),
      ),
    );
    const second = render(<App />);
    expect(
      await screen.findByText('This share link has been revoked.'),
    ).toBeInTheDocument();
    second.unmount();

    // 400 malformed fallback
    vi.stubGlobal('fetch', vi.fn().mockResolvedValue(new Response('', { status: 400 })));
    const third = render(<App />);
    expect(
      await screen.findByText('This share link format is invalid.'),
    ).toBeInTheDocument();
    third.unmount();

    // 404 unknown
    vi.stubGlobal('fetch', vi.fn().mockResolvedValue(new Response('', { status: 404 })));
    const fourth = render(<App />);
    expect(
      await screen.findByText(
        'This share link was not found or the file is unavailable.',
      ),
    ).toBeInTheDocument();
    fourth.unmount();

    // 429 rate limited
    vi.stubGlobal('fetch', vi.fn().mockResolvedValue(jsonResponse({}, 429)));
    const fifth = render(<App />);
    expect(
      await screen.findByText(
        'Too many requests. Please wait a moment and try again.',
      ),
    ).toBeInTheDocument();
    fifth.unmount();

    // 500 suppresses internal error details
    vi.stubGlobal(
      'fetch',
      vi.fn().mockResolvedValue(
        jsonResponse({ message: 'PostgreSQL connection string leaked' }, 500),
      ),
    );
    render(<App />);
    expect(
      await screen.findByText(
        'The server encountered an error. Please try again later.',
      ),
    ).toBeInTheDocument();
    expect(
      screen.queryByText(/PostgreSQL connection string/i),
    ).not.toBeInTheDocument();
    expectNoBrowserStorage();
  });

  it('declares a no-referrer policy and loads no external resources in index.html', () => {
    const html = readFileSync(
      resolve(import.meta.dirname, '../index.html'),
      'utf8',
    );
    const parsed = new DOMParser().parseFromString(html, 'text/html');
    const meta = parsed.querySelector('meta[name="referrer"]');

    expect(meta?.getAttribute('content')).toBe('no-referrer');
    expect(
      parsed.querySelectorAll(
        'script[src^="http"], link[href^="http"], img[src^="http"]',
      ),
    ).toHaveLength(0);
  });
});
