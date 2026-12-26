import {
  CanActivate,
  ExecutionContext,
  Inject,
  Injectable,
  UnauthorizedException,
} from '@nestjs/common';
import type { Request } from 'express';
import { AUTH_CONFIG, type AuthConfig } from '../../config/auth.config.js';
import { SessionService } from '../session.service.js';

function readCookie(req: Request, name: string): string | null {
  const cookies = req.cookies as Record<string, unknown> | undefined;
  const value = cookies?.[name];
  if (typeof value !== 'string' || value.length === 0 || value.length > 256) {
    return null;
  }
  return value;
}

@Injectable()
export class SessionAuthGuard implements CanActivate {
  constructor(
    private readonly sessions: SessionService,
    @Inject(AUTH_CONFIG) private readonly config: AuthConfig,
  ) {}

  async canActivate(context: ExecutionContext): Promise<boolean> {
    const req = context.switchToHttp().getRequest<Request>();
    const rawToken = readCookie(req, this.config.sessionCookieName);
    if (!rawToken) {
      throw new UnauthorizedException('Authentication required.');
    }

    const authContext = await this.sessions.findValidSession(rawToken);
    if (!authContext) {
      throw new UnauthorizedException('Authentication required.');
    }

    req.auth = authContext;
    return true;
  }
}
