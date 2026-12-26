import { SetMetadata } from '@nestjs/common';
import type { RateLimitPolicyName } from '../config/security.config.js';

export const RATE_LIMIT_METADATA_KEY = 'secureshare:rate_limit';

export type RateLimitScope = 'ip' | 'user-or-ip';

export interface RateLimitMetadata {
  policy: RateLimitPolicyName;
  scope: RateLimitScope;
}

export const RateLimit = (
  policy: RateLimitPolicyName,
  scope: RateLimitScope = 'user-or-ip',
) => SetMetadata(RATE_LIMIT_METADATA_KEY, { policy, scope } satisfies RateLimitMetadata);
