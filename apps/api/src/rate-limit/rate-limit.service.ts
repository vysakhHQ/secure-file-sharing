import {
  Inject,
  Injectable,
  Logger,
  OnModuleDestroy,
  OnModuleInit,
  ServiceUnavailableException,
} from '@nestjs/common';
import { Redis } from 'ioredis';
import { sha256Hex } from '../auth/crypto.util.js';
import {
  REDIS_CONFIG,
  SECURITY_CONFIG,
  type RateLimitPolicyName,
  type RedisConfig,
  type SecurityConfig,
} from '../config/security.config.js';
import type { RateLimitScope } from './rate-limit.decorator.js';

export interface RateLimitDecision {
  allowed: boolean;
  limit: number;
  remaining: number;
  retryAfterSeconds: number;
  resetEpochSeconds: number;
}

const CONSUME_FIXED_WINDOW_LUA = `
local current = redis.call('INCR', KEYS[1])
if current == 1 then
  redis.call('PEXPIRE', KEYS[1], ARGV[1])
end
local ttl = redis.call('PTTL', KEYS[1])
if ttl < 0 then
  redis.call('PEXPIRE', KEYS[1], ARGV[1])
  ttl = tonumber(ARGV[1])
end
return { current, ttl }
`;

@Injectable()
export class RateLimitService implements OnModuleInit, OnModuleDestroy {
  private readonly logger = new Logger(RateLimitService.name);
  private readonly client: Redis;
  private lastErrorLogAt = 0;

  constructor(
    @Inject(REDIS_CONFIG) private readonly redisConfig: RedisConfig,
    @Inject(SECURITY_CONFIG) private readonly securityConfig: SecurityConfig,
  ) {
    this.client = new Redis(redisConfig.url, {
      enableOfflineQueue: false,
      maxRetriesPerRequest: 1,
      connectTimeout: redisConfig.connectTimeoutMs,
      commandTimeout: redisConfig.commandTimeoutMs,
      retryStrategy: (times: number) => Math.min(times * 250, 2000),
    });

    this.client.on('error', () => {
      // Rate-limit connection errors intentionally omit the Redis URL/credentials.
      const now = Date.now();
      if (now - this.lastErrorLogAt > 10_000) {
        this.lastErrorLogAt = now;
        this.logger.warn('Redis rate-limiter connection error.');
      }
    });
  }

  async onModuleInit(): Promise<void> {
    try {
      await this.waitUntilReady();
    } catch {
      // Allow API startup when Redis is temporarily down so /health stays up
      // while all rate-limited endpoints fail closed with 503.
    }
  }

  onModuleDestroy(): void {
    this.client.disconnect();
  }

  async waitUntilReady(): Promise<void> {
    if (this.client.status === 'ready') {
      return;
    }
    await new Promise<void>((resolve, reject) => {
      const timeout = setTimeout(() => {
        cleanup();
        reject(new Error('Redis did not become ready in time.'));
      }, this.redisConfig.connectTimeoutMs);
      const onReady = () => {
        cleanup();
        resolve();
      };
      const onError = () => {
        cleanup();
        reject(new Error('Redis connection failed.'));
      };
      const cleanup = () => {
        clearTimeout(timeout);
        this.client.off('ready', onReady);
        this.client.off('error', onError);
      };
      this.client.once('ready', onReady);
      this.client.once('error', onError);
    });
  }

  async consume(
    policyName: RateLimitPolicyName,
    scope: RateLimitScope,
    identifier: string,
  ): Promise<RateLimitDecision> {
    const rule = this.securityConfig.rateLimits[policyName];
    const windowMs = rule.windowSeconds * 1000;
    const hashedId = sha256Hex(identifier).slice(0, 32);
    const key = `${this.redisConfig.keyPrefix}:rl:${policyName}:${scope}:${hashedId}`;

    let rawResult: unknown;
    try {
      rawResult = await this.client.eval(
        CONSUME_FIXED_WINDOW_LUA,
        1,
        key,
        String(windowMs),
      );
    } catch {
      // Deliberate fail-closed policy: rate-limited endpoints return 503 if Redis is unavailable.
      throw new ServiceUnavailableException(
        'Request could not be processed due to temporary service unavailability.',
      );
    }

    if (!Array.isArray(rawResult) || rawResult.length < 2) {
      throw new ServiceUnavailableException(
        'Request could not be processed due to temporary service unavailability.',
      );
    }

    const current = Number(rawResult[0]);
    const ttlMs = Math.max(0, Number(rawResult[1]));
    const allowed = current <= rule.limit;
    const remaining = Math.max(0, rule.limit - current);
    const retryAfterSeconds = Math.max(1, Math.ceil(ttlMs / 1000));
    const resetEpochSeconds = Math.ceil((Date.now() + ttlMs) / 1000);

    return {
      allowed,
      limit: rule.limit,
      remaining,
      retryAfterSeconds,
      resetEpochSeconds,
    };
  }
}
