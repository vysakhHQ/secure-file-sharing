import {
  createParamDecorator,
  ExecutionContext,
  UnauthorizedException,
} from '@nestjs/common';
import type { AuthUser } from '@secureshare/shared';
import type { Request } from 'express';
import type { RequestAuthContext } from '../auth.types.js';

export const CurrentAuth = createParamDecorator(
  (_data: unknown, context: ExecutionContext): RequestAuthContext => {
    const req = context.switchToHttp().getRequest<Request>();
    if (!req.auth) {
      throw new UnauthorizedException('Authentication required.');
    }
    return req.auth;
  },
);

export const CurrentUser = createParamDecorator(
  (_data: unknown, context: ExecutionContext): AuthUser => {
    const req = context.switchToHttp().getRequest<Request>();
    if (!req.auth) {
      throw new UnauthorizedException('Authentication required.');
    }
    return req.auth.user;
  },
);
