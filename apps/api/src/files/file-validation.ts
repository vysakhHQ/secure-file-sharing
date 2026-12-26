import { randomBytes } from 'node:crypto';
import {
  isAllowedUploadMimeType,
  MAX_UPLOAD_SIZE_BYTES,
  type AllowedUploadMimeType,
  type InitiateUploadRequest,
} from '@secureshare/shared';

const UUID_REGEX =
  /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

const WINDOWS_RESERVED_NAME_REGEX =
  /^(con|prn|aux|nul|com[1-9]|lpt[1-9])(\..*)?$/i;

const PDF_SIGNATURE = Buffer.from([0x25, 0x50, 0x44, 0x46, 0x2d]); // %PDF-
const PNG_SIGNATURE = Buffer.from([
  0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a,
]);
const JPEG_SIGNATURE = Buffer.from([0xff, 0xd8, 0xff]);

const KNOWN_DISALLOWED_SIGNATURES: ReadonlyArray<Buffer> = [
  Buffer.from('GIF87a', 'ascii'),
  Buffer.from('GIF89a', 'ascii'),
  Buffer.from([0x50, 0x4b, 0x03, 0x04]), // ZIP / Office / JAR
  Buffer.from([0x50, 0x4b, 0x05, 0x06]), // empty ZIP
  Buffer.from([0x7f, 0x45, 0x4c, 0x46]), // ELF
  Buffer.from([0x4d, 0x5a]), // PE / EXE / DLL
  Buffer.from([0x1f, 0x8b]), // GZIP
  Buffer.from('Rar!', 'ascii'), // RAR
  Buffer.from([0x42, 0x4d]), // BMP
  Buffer.from([0xca, 0xfe, 0xba, 0xbe]), // Mach-O fat / Java class
  Buffer.from([0xcf, 0xfa, 0xed, 0xfe]), // Mach-O 64-bit
];

export const INSPECTION_SAMPLE_BYTES = 65536; // 64 KiB
const HEADER_CHECK_BYTES = 16;
const TEXT_SLICE_BYTES = 65536; // 64 KiB bounded decode slice

export function isValidUuid(value: string): boolean {
  return UUID_REGEX.test(value);
}

export function generateStorageKey(): string {
  return `uploads/${randomBytes(32).toString('hex')}`;
}

function hasControlChars(value: string): boolean {
  for (let i = 0; i < value.length; i++) {
    const code = value.charCodeAt(i);
    if (code < 0x20 || code === 0x7f) {
      return true;
    }
  }
  return false;
}

export function validateOriginalFilename(
  raw: unknown,
): { ok: true; value: string } | { ok: false; message: string } {
  if (typeof raw !== 'string') {
    return { ok: false, message: 'Filename must be a string.' };
  }
  if (hasControlChars(raw)) {
    return { ok: false, message: 'Filename contains invalid control characters.' };
  }
  const trimmed = raw.trim();
  if (trimmed.length === 0 || trimmed.length > 255) {
    return {
      ok: false,
      message: 'Filename must be between 1 and 255 characters.',
    };
  }
  if (trimmed === '.' || trimmed === '..' || trimmed.includes('..')) {
    return { ok: false, message: 'Filename contains invalid path traversal sequence.' };
  }
  if (trimmed.includes('/') || trimmed.includes('\\')) {
    return { ok: false, message: 'Filename must not contain path separators.' };
  }
  if (/^[a-zA-Z]:/.test(trimmed)) {
    return { ok: false, message: 'Filename must not contain a drive prefix.' };
  }
  if (WINDOWS_RESERVED_NAME_REGEX.test(trimmed)) {
    return { ok: false, message: 'Filename uses a reserved system name.' };
  }
  return { ok: true, value: trimmed };
}

export function validateInitiateUploadInput(
  raw: unknown,
): { ok: true; value: InitiateUploadRequest & { contentType: AllowedUploadMimeType } } | { ok: false; message: string } {
  if (typeof raw !== 'object' || raw === null || Array.isArray(raw)) {
    return { ok: false, message: 'Request body must be a JSON object.' };
  }
  const record = raw as Record<string, unknown>;

  const nameResult = validateOriginalFilename(record.originalName);
  if (!nameResult.ok) {
    return nameResult;
  }

  if (typeof record.contentType !== 'string') {
    return { ok: false, message: 'contentType must be a string.' };
  }
  const normalizedType = record.contentType.trim().toLowerCase();
  if (!isAllowedUploadMimeType(normalizedType)) {
    return {
      ok: false,
      message:
        'Unsupported file type. Allowed types are PDF, PNG, JPEG, and plain text.',
    };
  }

  if (
    typeof record.sizeBytes !== 'number' ||
    !Number.isSafeInteger(record.sizeBytes) ||
    record.sizeBytes <= 0
  ) {
    return { ok: false, message: 'sizeBytes must be a positive integer.' };
  }
  if (record.sizeBytes > MAX_UPLOAD_SIZE_BYTES) {
    return {
      ok: false,
      message: `File exceeds maximum allowed size of ${MAX_UPLOAD_SIZE_BYTES} bytes (25 MB).`,
    };
  }

  return {
    ok: true,
    value: {
      originalName: nameResult.value,
      contentType: normalizedType,
      sizeBytes: record.sizeBytes,
    },
  };
}

function startsWithSignature(bytes: Buffer, signature: Buffer): boolean {
  if (bytes.length < signature.length) {
    return false;
  }
  return bytes.subarray(0, signature.length).equals(signature);
}

function isWebp(bytes: Buffer): boolean {
  return (
    bytes.length >= 12 &&
    bytes.subarray(0, 4).toString('ascii') === 'RIFF' &&
    bytes.subarray(8, 12).toString('ascii') === 'WEBP'
  );
}

function trimIncompleteTrailingUtf8(bytes: Buffer): Buffer {
  let end = bytes.length;
  let continuations = 0;
  while (end > 0 && continuations < 3 && (bytes[end - 1]! & 0xc0) === 0x80) {
    end--;
    continuations++;
  }
  if (end === 0) {
    return bytes;
  }
  const lead = bytes[end - 1]!;
  let expectedLen = 1;
  if ((lead & 0xe0) === 0xc0) {
    expectedLen = 2;
  } else if ((lead & 0xf0) === 0xe0) {
    expectedLen = 3;
  } else if ((lead & 0xf8) === 0xf0) {
    expectedLen = 4;
  }
  const available = bytes.length - (end - 1);
  if (expectedLen > available) {
    return bytes.subarray(0, end - 1);
  }
  return bytes;
}

function hasDisallowedTextByte(bytes: Uint8Array): boolean {
  for (let i = 0; i < bytes.length; i++) {
    const b = bytes[i]!;
    if (b === 0x00 || b === 0x7f) {
      return true;
    }
    if (b < 0x20 && b !== 0x09 && b !== 0x0a && b !== 0x0d) {
      return true;
    }
  }
  return false;
}

function detectBinaryMimeType(bytes: Buffer): AllowedUploadMimeType | null {
  if (startsWithSignature(bytes, PDF_SIGNATURE)) {
    return 'application/pdf';
  }
  if (startsWithSignature(bytes, PNG_SIGNATURE)) {
    return 'image/png';
  }
  if (startsWithSignature(bytes, JPEG_SIGNATURE)) {
    return 'image/jpeg';
  }
  return null;
}

function hasDisallowedBinarySignature(bytes: Buffer): boolean {
  return (
    isWebp(bytes) ||
    KNOWN_DISALLOWED_SIGNATURES.some((sig) => startsWithSignature(bytes, sig))
  );
}

export type PlainTextValidationResult =
  | { ok: true; bytesRead: number }
  | {
      ok: false;
      reason: 'size_mismatch' | 'mime_type_mismatch' | 'invalid_file_signature';
    };

export async function validatePlainTextStream(
  stream: AsyncIterable<Uint8Array>,
  expectedSizeBytes: number,
): Promise<PlainTextValidationResult> {
  if (expectedSizeBytes <= 0 || expectedSizeBytes > MAX_UPLOAD_SIZE_BYTES) {
    return { ok: false, reason: 'size_mismatch' };
  }

  const decoder = new TextDecoder('utf-8', { fatal: true });
  const headerChunks: Buffer[] = [];
  let headerBytes = 0;
  let headerChecked = false;
  let totalBytes = 0;

  const checkHeader = (): PlainTextValidationResult | null => {
    const header = Buffer.concat(headerChunks, headerBytes);
    if (detectBinaryMimeType(header) !== null) {
      return { ok: false, reason: 'mime_type_mismatch' };
    }
    if (hasDisallowedBinarySignature(header)) {
      return { ok: false, reason: 'invalid_file_signature' };
    }
    return null;
  };

  for await (const rawChunk of stream) {
    if (rawChunk.byteLength === 0) {
      continue;
    }

    const chunk = Buffer.from(
      rawChunk.buffer,
      rawChunk.byteOffset,
      rawChunk.byteLength,
    );

    for (let offset = 0; offset < chunk.length; offset += TEXT_SLICE_BYTES) {
      const slice = chunk.subarray(
        offset,
        Math.min(offset + TEXT_SLICE_BYTES, chunk.length),
      );

      totalBytes += slice.length;
      if (totalBytes > expectedSizeBytes || totalBytes > MAX_UPLOAD_SIZE_BYTES) {
        return { ok: false, reason: 'size_mismatch' };
      }

      if (!headerChecked) {
        const needed = HEADER_CHECK_BYTES - headerBytes;
        headerChunks.push(slice.subarray(0, needed));
        headerBytes = Math.min(HEADER_CHECK_BYTES, headerBytes + slice.length);
        if (headerBytes >= HEADER_CHECK_BYTES) {
          headerChecked = true;
          const headerFailure = checkHeader();
          if (headerFailure) {
            return headerFailure;
          }
        }
      }

      if (hasDisallowedTextByte(slice)) {
        return { ok: false, reason: 'invalid_file_signature' };
      }

      try {
        decoder.decode(slice, { stream: true });
      } catch {
        return { ok: false, reason: 'invalid_file_signature' };
      }
    }
  }

  if (totalBytes === 0 || totalBytes !== expectedSizeBytes) {
    return { ok: false, reason: 'size_mismatch' };
  }

  if (!headerChecked) {
    const headerFailure = checkHeader();
    if (headerFailure) {
      return headerFailure;
    }
  }

  try {
    decoder.decode();
  } catch {
    return { ok: false, reason: 'invalid_file_signature' };
  }

  return { ok: true, bytesRead: totalBytes };
}

function looksLikeValidUtf8Text(bytes: Buffer, isTruncated: boolean): boolean {
  if (bytes.length === 0) {
    return false;
  }
  if (hasDisallowedTextByte(bytes)) {
    return false;
  }
  const slice = isTruncated ? trimIncompleteTrailingUtf8(bytes) : bytes;
  try {
    new TextDecoder('utf-8', { fatal: true }).decode(slice);
    return true;
  } catch {
    return false;
  }
}

export type SignatureDetectionResult =
  | { detectedMimeType: AllowedUploadMimeType }
  | { detectedMimeType: null; reason: 'unsupported_signature' };

export function detectMimeTypeFromBytes(
  bytes: Buffer,
  totalSize: number,
): SignatureDetectionResult {
  if (bytes.length === 0 || totalSize <= 0) {
    return { detectedMimeType: null, reason: 'unsupported_signature' };
  }

  const binaryMime = detectBinaryMimeType(bytes);
  if (binaryMime) {
    return { detectedMimeType: binaryMime };
  }

  if (hasDisallowedBinarySignature(bytes)) {
    return { detectedMimeType: null, reason: 'unsupported_signature' };
  }

  const isTruncated = totalSize > bytes.length;
  if (looksLikeValidUtf8Text(bytes, isTruncated)) {
    return { detectedMimeType: 'text/plain' };
  }

  return { detectedMimeType: null, reason: 'unsupported_signature' };
}
