import { describe, expect, it } from 'vitest';
import { loadS3Config } from './s3.config.js';

describe('loadS3Config', () => {
  it('returns null storage in development when no S3 variables are configured', () => {
    const config = loadS3Config({ NODE_ENV: 'development' });
    expect(config.storage).toBeNull();
  });

  it('requires S3_REGION and S3_BUCKET in production and enforces SSE and HTTPS endpoints', () => {
    expect(() =>
      loadS3Config({ NODE_ENV: 'production', S3_BUCKET: 'prod-bucket' }),
    ).toThrow(/S3_REGION/);

    expect(() =>
      loadS3Config({ NODE_ENV: 'production', S3_REGION: 'us-east-1' }),
    ).toThrow(/S3_BUCKET/);

    expect(() =>
      loadS3Config({
        NODE_ENV: 'production',
        S3_REGION: 'us-east-1',
        S3_BUCKET: 'prod-bucket',
        S3_ENDPOINT: 'http://minio.local:9000',
      }),
    ).toThrow(/https:\/\//);

    expect(() =>
      loadS3Config({
        NODE_ENV: 'production',
        S3_REGION: 'us-east-1',
        S3_BUCKET: 'prod-bucket',
        S3_SERVER_SIDE_ENCRYPTION: 'none',
      }),
    ).toThrow(/cannot be "none"/);

    const prod = loadS3Config({
      NODE_ENV: 'production',
      S3_REGION: 'eu-west-1',
      S3_BUCKET: 'prod-bucket',
    });
    expect(prod.storage).toMatchObject({
      region: 'eu-west-1',
      bucket: 'prod-bucket',
      endpoint: undefined,
      forcePathStyle: false,
      credentials: undefined,
      presignedUrlTtlSeconds: 120,
      serverSideEncryption: 'AES256',
    });
  });

  it('rejects partial static credentials and out-of-range TTL', () => {
    expect(() =>
      loadS3Config({
        NODE_ENV: 'development',
        S3_BUCKET: 'local',
        S3_ACCESS_KEY_ID: 'only-key',
      }),
    ).toThrow(/must both be set/);

    expect(() =>
      loadS3Config({
        NODE_ENV: 'development',
        S3_BUCKET: 'local',
        S3_PRESIGNED_URL_TTL_SECONDS: '3600',
      }),
    ).toThrow(/between 30 and 300/);
  });
});
