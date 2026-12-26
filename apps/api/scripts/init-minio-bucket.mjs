import { resolve } from 'node:path';
import { config } from 'dotenv';
import {
  CreateBucketCommand,
  HeadBucketCommand,
  PutBucketCorsCommand,
  S3Client,
} from '@aws-sdk/client-s3';

config({ path: resolve(import.meta.dirname, '../../../.env') });

const endpoint = process.env.S3_ENDPOINT?.trim();
const bucket = process.env.S3_BUCKET?.trim();
const region = process.env.S3_REGION?.trim() || 'us-east-1';
const accessKeyId = process.env.S3_ACCESS_KEY_ID?.trim();
const secretAccessKey = process.env.S3_SECRET_ACCESS_KEY?.trim();
const webOrigin = process.env.WEB_ORIGIN?.trim() || 'http://localhost:5173';

if (!endpoint || !bucket || !accessKeyId || !secretAccessKey) {
  console.error(
    'S3_ENDPOINT, S3_BUCKET, S3_ACCESS_KEY_ID, and S3_SECRET_ACCESS_KEY must be set in .env.',
  );
  process.exit(1);
}

const parsedEndpoint = new URL(endpoint);
if (
  parsedEndpoint.hostname !== 'localhost' &&
  parsedEndpoint.hostname !== '127.0.0.1'
) {
  console.error(
    `Refusing to run local MinIO init script against non-local endpoint: ${parsedEndpoint.origin}`,
  );
  process.exit(1);
}

const s3 = new S3Client({
  region,
  endpoint,
  forcePathStyle: true,
  credentials: { accessKeyId, secretAccessKey },
  requestChecksumCalculation: 'WHEN_REQUIRED',
  responseChecksumValidation: 'WHEN_REQUIRED',
});

async function waitForBucketOrCreate() {
  let lastError;
  for (let attempt = 1; attempt <= 20; attempt++) {
    try {
      await s3.send(new HeadBucketCommand({ Bucket: bucket }));
      console.log(`Bucket "${bucket}" already exists (private).`);
      return;
    } catch (error) {
      const statusCode = error?.$metadata?.httpStatusCode;
      const name = error?.name;
      if (statusCode === 404 || name === 'NotFound' || name === 'NoSuchBucket') {
        await s3.send(new CreateBucketCommand({ Bucket: bucket }));
        console.log(`Created private bucket "${bucket}".`);
        return;
      }
      lastError = error;
      await new Promise((r) => setTimeout(r, 1000));
    }
  }
  throw lastError;
}

await waitForBucketOrCreate();

try {
  await s3.send(
    new PutBucketCorsCommand({
      Bucket: bucket,
      CORSConfiguration: {
        CORSRules: [
          {
            AllowedOrigins: [webOrigin],
            AllowedMethods: ['PUT'],
            AllowedHeaders: [
              'Content-Type',
              'If-None-Match',
              'x-amz-server-side-encryption',
            ],
            ExposeHeaders: ['ETag'],
            MaxAgeSeconds: 300,
          },
        ],
      },
    }),
  );
  console.log(`Applied CORS rule for origin "${webOrigin}" on "${bucket}".`);
} catch (error) {
  // MinIO also applies MINIO_API_CORS_ALLOW_ORIGIN globally when bucket CORS is unsupported.
  console.warn(
    `Note: PutBucketCors skipped (${error?.name ?? 'unknown'}); relying on MINIO_API_CORS_ALLOW_ORIGIN.`,
  );
}
