import { Module } from '@nestjs/common';
import { AuditModule } from './audit/audit.module.js';
import { AuthModule } from './auth/auth.module.js';
import { FilesModule } from './files/files.module.js';
import { HealthModule } from './health/health.module.js';
import { PrismaModule } from './prisma/prisma.module.js';
import { RateLimitModule } from './rate-limit/rate-limit.module.js';
import { S3Module } from './s3/s3.module.js';
import { SharesModule } from './shares/shares.module.js';

@Module({
  imports: [
    PrismaModule,
    RateLimitModule,
    S3Module,
    AuthModule,
    AuditModule,
    FilesModule,
    SharesModule,
    HealthModule,
  ],
})
export class AppModule {}
