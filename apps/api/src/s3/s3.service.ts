import {
  Inject,
  Injectable,
  OnModuleDestroy,
  ServiceUnavailableException,
} from '@nestjs/common';
import {
  DeleteObjectCommand,
  GetObjectCommand,
  HeadObjectCommand,
  PutObjectCommand,
  S3Client,
} from '@aws-sdk/client-s3';
import { getSignedUrl } from '@aws-sdk/s3-request-presigner';
import {
  S3_CONFIG,
  type S3ConfigState,
  type S3StorageConfig,
} from '../config/s3.config.js';
import { buildSafeContentDisposition } from '../files/content-disposition.js';

export interface PresignedUploadResult {
  uploadUrl: string;
  uploadHeaders: Record<string, string>;
  expiresAt: Date;
  expiresInSeconds: number;
}

export interface PresignedDownloadResult {
  downloadUrl: string;
  expiresAt: Date;
  expiresInSeconds: number;
}

const MIN_DOWNLOAD_TTL_SECONDS = 60;
const MAX_DOWNLOAD_TTL_SECONDS = 120;

export interface ObjectHeadInfo {
  contentLength: number;
  contentType: string | null;
}

function isNotFoundError(error: unknown): boolean {
  if (typeof error !== 'object' || error === null) {
    return false;
  }
  const name = 'name' in error && typeof error.name === 'string' ? error.name : '';
  const statusCode =
    '$metadata' in error &&
    typeof error.$metadata === 'object' &&
    error.$metadata !== null &&
    'httpStatusCode' in error.$metadata &&
    typeof error.$metadata.httpStatusCode === 'number'
      ? error.$metadata.httpStatusCode
      : undefined;
  return (
    name === 'NotFound' ||
    name === 'NoSuchKey' ||
    statusCode === 404
  );
}

function closeBodyStream(body: unknown): void {
  if (typeof body !== 'object' || body === null) {
    return;
  }
  if ('destroy' in body && typeof body.destroy === 'function') {
    body.destroy();
  }
}

async function* emptyStream(): AsyncIterable<Uint8Array> {
  // Intentionally empty stream for missing response bodies.
}

@Injectable()
export class S3Service implements OnModuleDestroy {
  private client: S3Client | null = null;

  constructor(@Inject(S3_CONFIG) private readonly configState: S3ConfigState) {}

  onModuleDestroy(): void {
    this.client?.destroy();
    this.client = null;
  }

  private requireStorageConfig(): S3StorageConfig {
    if (!this.configState.storage) {
      throw new ServiceUnavailableException('Object storage is not configured.');
    }
    return this.configState.storage;
  }

  private getClient(): { client: S3Client; storage: S3StorageConfig } {
    const storage = this.requireStorageConfig();
    if (!this.client) {
      this.client = new S3Client({
        region: storage.region,
        ...(storage.endpoint ? { endpoint: storage.endpoint } : {}),
        forcePathStyle: storage.forcePathStyle,
        ...(storage.credentials ? { credentials: storage.credentials } : {}),
        requestChecksumCalculation: 'WHEN_REQUIRED',
        responseChecksumValidation: 'WHEN_REQUIRED',
      });
    }
    return { client: this.client, storage };
  }

  async createPresignedPutUrl(params: {
    key: string;
    contentType: string;
    contentLength: number;
  }): Promise<PresignedUploadResult> {
    const { client, storage } = this.getClient();

    const uploadHeaders: Record<string, string> = {
      'Content-Type': params.contentType,
      'If-None-Match': '*',
    };

    const unhoistableHeaders = new Set<string>(['if-none-match']);
    if (storage.serverSideEncryption !== 'none') {
      uploadHeaders['x-amz-server-side-encryption'] =
        storage.serverSideEncryption;
      unhoistableHeaders.add('x-amz-server-side-encryption');
    }

    const command = new PutObjectCommand({
      Bucket: storage.bucket,
      Key: params.key,
      ContentType: params.contentType,
      ContentLength: params.contentLength,
      IfNoneMatch: '*',
      ...(storage.serverSideEncryption !== 'none'
        ? { ServerSideEncryption: storage.serverSideEncryption }
        : {}),
    });

    const expiresInSeconds = storage.presignedUrlTtlSeconds;
    const expiresAt = new Date(Date.now() + expiresInSeconds * 1000);
    const uploadUrl = await getSignedUrl(client, command, {
      expiresIn: expiresInSeconds,
      unhoistableHeaders,
    });

    return {
      uploadUrl,
      uploadHeaders,
      expiresAt,
      expiresInSeconds,
    };
  }

  async createPresignedGetUrl(params: {
    key: string;
    originalName: string;
    contentType: string;
    expiresInSeconds?: number;
  }): Promise<PresignedDownloadResult> {
    const { client, storage } = this.getClient();

    const requestedTtl =
      params.expiresInSeconds ?? storage.presignedUrlTtlSeconds;
    const expiresInSeconds = Math.min(
      MAX_DOWNLOAD_TTL_SECONDS,
      Math.max(MIN_DOWNLOAD_TTL_SECONDS, requestedTtl),
    );

    const command = new GetObjectCommand({
      Bucket: storage.bucket,
      Key: params.key,
      ResponseContentDisposition: buildSafeContentDisposition(
        params.originalName,
      ),
      ResponseContentType: params.contentType,
      ResponseCacheControl: 'private, no-store',
    });

    const expiresAt = new Date(Date.now() + expiresInSeconds * 1000);
    const downloadUrl = await getSignedUrl(client, command, {
      expiresIn: expiresInSeconds,
    });

    return {
      downloadUrl,
      expiresAt,
      expiresInSeconds,
    };
  }

  async headObject(key: string): Promise<ObjectHeadInfo | null> {
    const { client, storage } = this.getClient();
    try {
      const response = await client.send(
        new HeadObjectCommand({
          Bucket: storage.bucket,
          Key: key,
        }),
      );
      return {
        contentLength: response.ContentLength ?? -1,
        contentType: response.ContentType ?? null,
      };
    } catch (error: unknown) {
      if (isNotFoundError(error)) {
        return null;
      }
      throw error;
    }
  }

  async getObjectBytes(key: string, maxBytes: number): Promise<Buffer> {
    const { client, storage } = this.getClient();
    const response = await client.send(
      new GetObjectCommand({
        Bucket: storage.bucket,
        Key: key,
        Range: `bytes=0-${Math.max(0, maxBytes - 1)}`,
      }),
    );

    const body = response.Body;
    if (!body) {
      return Buffer.alloc(0);
    }

    const chunks: Buffer[] = [];
    let totalRead = 0;

    try {
      for await (const chunk of body as AsyncIterable<Uint8Array>) {
        const buf = Buffer.from(chunk);
        const remaining = maxBytes - totalRead;
        if (remaining <= 0) {
          break;
        }
        if (buf.length > remaining) {
          chunks.push(buf.subarray(0, remaining));
          totalRead += remaining;
          break;
        }
        chunks.push(buf);
        totalRead += buf.length;
      }
    } finally {
      closeBodyStream(body);
    }

    return Buffer.concat(chunks, totalRead);
  }

  async withObjectStream<T>(
    key: string,
    handler: (stream: AsyncIterable<Uint8Array>) => Promise<T>,
  ): Promise<T> {
    const { client, storage } = this.getClient();
    const response = await client.send(
      new GetObjectCommand({
        Bucket: storage.bucket,
        Key: key,
      }),
    );

    const body = response.Body;
    if (!body) {
      return handler(emptyStream());
    }

    try {
      return await handler(body as AsyncIterable<Uint8Array>);
    } finally {
      closeBodyStream(body);
    }
  }

  async deleteObject(key: string): Promise<void> {
    const { client, storage } = this.getClient();
    try {
      await client.send(
        new DeleteObjectCommand({
          Bucket: storage.bucket,
          Key: key,
        }),
      );
    } catch (error: unknown) {
      if (isNotFoundError(error)) {
        return;
      }
      throw error;
    }
  }
}
