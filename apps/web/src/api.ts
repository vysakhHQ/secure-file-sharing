import {
  AUTH_ENDPOINTS,
  type CsrfTokenResponse,
} from '@secureshare/shared';

export class ApiError extends Error {
  constructor(
    public readonly status: number,
    message: string,
  ) {
    super(message);
    this.name = 'ApiError';
  }
}

export async function readSafeErrorMessage(
  response: Response,
  fallback: string,
): Promise<string> {
  if (response.status >= 500) {
    return fallback;
  }
  try {
    const body = (await response.json()) as { message?: string | string[] };
    if (typeof body.message === 'string' && body.message.trim().length > 0) {
      return body.message;
    }
    if (Array.isArray(body.message) && typeof body.message[0] === 'string') {
      return body.message[0];
    }
  } catch {
    // Ignore non-JSON bodies
  }
  return fallback;
}

export async function apiRequest<T>(
  url: string,
  options: RequestInit & { fallbackError?: string } = {},
): Promise<T> {
  const { fallbackError = 'Request failed. Please try again.', ...init } =
    options;
  const response = await fetch(url, init);
  if (!response.ok) {
    const message =
      response.status === 429
        ? 'Too many requests. Please wait a moment and try again.'
        : response.status === 401
          ? 'Your session has expired. Please sign in again.'
          : await readSafeErrorMessage(response, fallbackError);
    throw new ApiError(response.status, message);
  }
  return (await response.json()) as T;
}

export async function fetchCsrfToken(): Promise<string> {
  const data = await apiRequest<CsrfTokenResponse>(AUTH_ENDPOINTS.csrf, {
    credentials: 'include',
    fallbackError: 'Could not verify request security token.',
  });
  return data.csrfToken;
}

export function triggerDirectDownload(downloadUrl: string): void {
  const anchor = document.createElement('a');
  anchor.href = downloadUrl;
  anchor.rel = 'noopener noreferrer';
  anchor.style.display = 'none';
  document.body.appendChild(anchor);
  anchor.click();
  anchor.remove();
}

export function formatBytes(bytes: number): string {
  if (bytes < 1024) {
    return `${bytes} B`;
  }
  if (bytes < 1024 * 1024) {
    return `${(bytes / 1024).toFixed(1)} KB`;
  }
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

export function formatDateTime(iso: string | null): string {
  if (!iso) {
    return '—';
  }
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) {
    return '—';
  }
  return date.toLocaleString(undefined, {
    dateStyle: 'medium',
    timeStyle: 'short',
  });
}

const MIME_LABELS: Record<string, string> = {
  'application/pdf': 'PDF',
  'image/png': 'PNG',
  'image/jpeg': 'JPEG',
  'text/plain': 'Plain text',
};

export function formatFileType(mimeType: string): string {
  return MIME_LABELS[mimeType] ?? mimeType;
}
