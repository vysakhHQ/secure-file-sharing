import { Global, Module } from '@nestjs/common';
import {
  loadRedisConfig,
  loadSecurityConfig,
  REDIS_CONFIG,
  SECURITY_CONFIG,
} from '../config/security.config.js';
import { PreAuthRateLimitGuard } from './pre-auth-rate-limit.guard.js';
import { RateLimitGuard } from './rate-limit.guard.js';
import { RateLimitService } from './rate-limit.service.js';

@Global()
@Module({
  providers: [
    {
      provide: REDIS_CONFIG,
      useFactory: () => loadRedisConfig(),
    },
    {
      provide: SECURITY_CONFIG,
      useFactory: () => loadSecurityConfig(),
    },
    RateLimitService,
    PreAuthRateLimitGuard,
    RateLimitGuard,
  ],
  exports: [
    REDIS_CONFIG,
    SECURITY_CONFIG,
    RateLimitService,
    PreAuthRateLimitGuard,
    RateLimitGuard,
  ],
})
export class RateLimitModule {}
