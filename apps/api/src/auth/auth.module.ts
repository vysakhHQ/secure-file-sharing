import { Module } from '@nestjs/common';
import { AUTH_CONFIG, loadAuthConfig } from '../config/auth.config.js';
import { AuthController } from './auth.controller.js';
import { AuthService } from './auth.service.js';
import { CsrfGuard } from './guards/csrf.guard.js';
import { SessionAuthGuard } from './guards/session-auth.guard.js';
import { OidcService } from './oidc.service.js';
import { SessionService } from './session.service.js';

@Module({
  controllers: [AuthController],
  providers: [
    {
      provide: AUTH_CONFIG,
      useFactory: () => loadAuthConfig(),
    },
    OidcService,
    SessionService,
    AuthService,
    SessionAuthGuard,
    CsrfGuard,
  ],
  exports: [AUTH_CONFIG, SessionService, SessionAuthGuard, CsrfGuard],
})
export class AuthModule {}
