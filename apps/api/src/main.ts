import 'reflect-metadata';
import { resolve } from 'node:path';
import { config } from 'dotenv';
import { NestFactory } from '@nestjs/core';
import type { NestExpressApplication } from '@nestjs/platform-express';
import { API_PREFIX } from '@secureshare/shared';
import cookieParser from 'cookie-parser';
import type { NextFunction, Request, Response } from 'express';
import { AppModule } from './app.module.js';
import { AUTH_CONFIG, type AuthConfig } from './config/auth.config.js';
import {
  SECURITY_CONFIG,
  type SecurityConfig,
} from './config/security.config.js';

config({ path: resolve(import.meta.dirname, '../../../.env') });

async function bootstrap(): Promise<void> {
  const app = await NestFactory.create<NestExpressApplication>(AppModule);
  const authConfig = app.get<AuthConfig>(AUTH_CONFIG);
  const securityConfig = app.get<SecurityConfig>(SECURITY_CONFIG);

  app.disable('x-powered-by');
  app.set('trust proxy', securityConfig.trustProxy);
  app.use((_req: Request, res: Response, next: NextFunction) => {
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('Referrer-Policy', 'no-referrer');
    res.setHeader('X-Frame-Options', 'DENY');
    next();
  });
  app.use(cookieParser());
  app.setGlobalPrefix(API_PREFIX);
  app.enableCors({
    origin: authConfig.webOrigin,
    credentials: true,
    allowedHeaders: ['Content-Type', 'X-CSRF-Token'],
  });
  app.enableShutdownHooks();

  await app.listen(authConfig.apiPort);
}

bootstrap().catch((error: unknown) => {
  console.error('Failed to start SecureShare API:', error);
  process.exit(1);
});
