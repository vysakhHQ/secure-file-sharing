export const S3_CONFIG = Symbol('S3_CONFIG');

export type S3ServerSideEncryption = 'AES256' | 'aws:kms' | 'none';

export interface S3StorageConfig {
  region: string;
  bucket: string;
  endpoint: string | undefined;
  forcePathStyle: boolean;
  credentials:
    | {
        accessKeyId: string;
        secretAccessKey: string;
      }
    | undefined;
  presignedUrlTtlSeconds: number;
  serverSideEncryption: S3ServerSideEncryption;
}

export interface S3ConfigState {
  nodeEnv: 'development' | 'test' | 'production';
  storage: S3StorageConfig | null;
}

const DEFAULT_REGION = 'us-east-1';
const DEFAULT_PRESIGNED_TTL_SECONDS = 120;

function parseNodeEnv(
  raw: string | undefined,
): 'development' | 'test' | 'production' {
  if (!raw || raw === 'development') {
    return 'development';
  }
  if (raw === 'test' || raw === 'production') {
    return raw;
  }
  throw new Error(
    `Invalid NODE_ENV value: "${raw}". Expected development, test, or production.`,
  );
}

function parseBoolean(
  name: string,
  raw: string | undefined,
  defaultValue: boolean,
): boolean {
  if (!raw) {
    return defaultValue;
  }
  if (raw === 'true') {
    return true;
  }
  if (raw === 'false') {
    return false;
  }
  throw new Error(`${name} must be "true" or "false".`);
}

function parsePositiveInt(
  name: string,
  raw: string | undefined,
  defaultValue: number,
  min: number,
  max: number,
): number {
  if (!raw) {
    return defaultValue;
  }
  if (!/^\d+$/.test(raw)) {
    throw new Error(`${name} must be an integer between ${min} and ${max}.`);
  }
  const value = Number(raw);
  if (!Number.isSafeInteger(value) || value < min || value > max) {
    throw new Error(`${name} must be an integer between ${min} and ${max}.`);
  }
  return value;
}

function parseSse(
  raw: string | undefined,
  isProd: boolean,
): S3ServerSideEncryption {
  const value = raw?.trim() || 'AES256';
  if (value !== 'AES256' && value !== 'aws:kms' && value !== 'none') {
    throw new Error(
      'S3_SERVER_SIDE_ENCRYPTION must be "AES256", "aws:kms", or "none".',
    );
  }
  if (isProd && value === 'none') {
    throw new Error(
      'S3_SERVER_SIDE_ENCRYPTION cannot be "none" in production.',
    );
  }
  return value;
}

export function loadS3Config(
  env: NodeJS.ProcessEnv = process.env,
): S3ConfigState {
  const nodeEnv = parseNodeEnv(env.NODE_ENV);
  const isProd = nodeEnv === 'production';

  const bucket = env.S3_BUCKET?.trim() || '';
  const rawRegion = env.S3_REGION?.trim() || '';
  const rawEndpoint = env.S3_ENDPOINT?.trim() || '';
  const accessKeyId = env.S3_ACCESS_KEY_ID?.trim() || '';
  const secretAccessKey = env.S3_SECRET_ACCESS_KEY?.trim() || '';

  const anyStorageVarSet = Boolean(
    bucket || rawRegion || rawEndpoint || accessKeyId || secretAccessKey,
  );

  if (!isProd && !anyStorageVarSet) {
    return { nodeEnv, storage: null };
  }

  if (isProd && !rawRegion) {
    throw new Error('S3_REGION is required in production.');
  }
  if (!bucket) {
    throw new Error('S3_BUCKET is required when object storage is configured.');
  }

  if ((accessKeyId && !secretAccessKey) || (!accessKeyId && secretAccessKey)) {
    throw new Error(
      'S3_ACCESS_KEY_ID and S3_SECRET_ACCESS_KEY must both be set when providing static credentials.',
    );
  }

  let endpoint: string | undefined;
  if (rawEndpoint) {
    let parsed: URL;
    try {
      parsed = new URL(rawEndpoint);
    } catch {
      throw new Error('S3_ENDPOINT must be a valid URL.');
    }
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
      throw new Error('S3_ENDPOINT must use http or https protocol.');
    }
    if (isProd && parsed.protocol !== 'https:') {
      throw new Error('S3_ENDPOINT must use https:// in production.');
    }
    endpoint = parsed.toString().replace(/\/$/, '');
  }

  const forcePathStyle = parseBoolean(
    'S3_FORCE_PATH_STYLE',
    env.S3_FORCE_PATH_STYLE?.trim(),
    false,
  );

  const presignedUrlTtlSeconds = parsePositiveInt(
    'S3_PRESIGNED_URL_TTL_SECONDS',
    env.S3_PRESIGNED_URL_TTL_SECONDS?.trim(),
    DEFAULT_PRESIGNED_TTL_SECONDS,
    30,
    300,
  );

  const serverSideEncryption = parseSse(
    env.S3_SERVER_SIDE_ENCRYPTION,
    isProd,
  );

  return {
    nodeEnv,
    storage: {
      region: rawRegion || DEFAULT_REGION,
      bucket,
      endpoint,
      forcePathStyle,
      credentials:
        accessKeyId && secretAccessKey
          ? { accessKeyId, secretAccessKey }
          : undefined,
      presignedUrlTtlSeconds,
      serverSideEncryption,
    },
  };
}
