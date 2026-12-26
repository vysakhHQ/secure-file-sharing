import type { Request } from 'express';

export interface ClientContext {
  ipAddress: string | null;
  userAgent: string | null;
}

function normalizeIp(raw: string | undefined): string | null {
  if (!raw) {
    return null;
  }
  const trimmed = raw.trim();
  if (!trimmed) {
    return null;
  }
  const unmapped = trimmed.startsWith('::ffff:')
    ? trimmed.slice('::ffff:'.length)
    : trimmed;
  return unmapped.slice(0, 128);
}

export function extractClientContext(req: Request): ClientContext {
  const ipAddress = normalizeIp(req.ip ?? req.socket?.remoteAddress);
  const rawUserAgent = req.header('user-agent');
  const userAgent =
    typeof rawUserAgent === 'string' && rawUserAgent.trim().length > 0
      ? rawUserAgent.trim().slice(0, 512)
      : null;

  return { ipAddress, userAgent };
}
