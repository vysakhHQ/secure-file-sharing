import { Global, Module } from '@nestjs/common';
import { loadS3Config, S3_CONFIG } from '../config/s3.config.js';
import { S3Service } from './s3.service.js';

@Global()
@Module({
  providers: [
    {
      provide: S3_CONFIG,
      useFactory: () => loadS3Config(),
    },
    S3Service,
  ],
  exports: [S3_CONFIG, S3Service],
})
export class S3Module {}
