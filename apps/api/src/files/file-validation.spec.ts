import { MAX_UPLOAD_SIZE_BYTES } from '@secureshare/shared';
import { describe, expect, it } from 'vitest';
import {
  detectMimeTypeFromBytes,
  generateStorageKey,
  INSPECTION_SAMPLE_BYTES,
  validateInitiateUploadInput,
  validateOriginalFilename,
  validatePlainTextStream,
} from './file-validation.js';

async function* chunkBuffer(
  buffer: Buffer,
  chunkSize: number,
): AsyncIterable<Uint8Array> {
  for (let offset = 0; offset < buffer.length; offset += chunkSize) {
    yield buffer.subarray(offset, Math.min(offset + chunkSize, buffer.length));
  }
}

describe('file-validation', () => {
  it('generates cryptographically random keys unrelated to filenames', () => {
    const k1 = generateStorageKey();
    const k2 = generateStorageKey();
    expect(k1).toMatch(/^uploads\/[0-9a-f]{64}$/);
    expect(k2).toMatch(/^uploads\/[0-9a-f]{64}$/);
    expect(k1).not.toBe(k2);
  });

  it('validates filenames and rejects path traversal and reserved names', () => {
    expect(validateOriginalFilename('report-2026.pdf')).toEqual({
      ok: true,
      value: 'report-2026.pdf',
    });

    for (const bad of [
      '',
      '   ',
      '.',
      '..',
      '../secret.pdf',
      'dir/file.pdf',
      'dir\\file.pdf',
      'C:file.pdf',
      'bad\0name.txt',
      'bad\nname.txt',
      'CON',
      'nul.txt',
      'a'.repeat(256),
    ]) {
      expect(validateOriginalFilename(bad).ok).toBe(false);
    }
  });

  it('validates upload initiation payload limits and MIME allowlist', () => {
    expect(
      validateInitiateUploadInput({
        originalName: 'doc.pdf',
        contentType: 'application/pdf',
        sizeBytes: 1024,
      }).ok,
    ).toBe(true);

    expect(
      validateInitiateUploadInput({
        originalName: 'doc.pdf',
        contentType: 'application/pdf',
        sizeBytes: MAX_UPLOAD_SIZE_BYTES + 1,
      }).ok,
    ).toBe(false);

    expect(
      validateInitiateUploadInput({
        originalName: 'doc.pdf',
        contentType: 'application/pdf',
        sizeBytes: 0,
      }).ok,
    ).toBe(false);

    expect(
      validateInitiateUploadInput({
        originalName: 'evil.html',
        contentType: 'text/html',
        sizeBytes: 100,
      }).ok,
    ).toBe(false);
  });

  it('detects PDF, PNG, JPEG, and UTF-8 plain text signatures accurately', () => {
    expect(
      detectMimeTypeFromBytes(Buffer.from('%PDF-1.7\nhello', 'ascii'), 14),
    ).toEqual({ detectedMimeType: 'application/pdf' });

    const png = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0x00]);
    expect(detectMimeTypeFromBytes(png, png.length)).toEqual({
      detectedMimeType: 'image/png',
    });

    const jpeg = Buffer.from([0xff, 0xd8, 0xff, 0xe0, 0x00, 0x10]);
    expect(detectMimeTypeFromBytes(jpeg, jpeg.length)).toEqual({
      detectedMimeType: 'image/jpeg',
    });

    const text = Buffer.from('Hello, SecureShare!\nLine 2\t✓', 'utf8');
    expect(detectMimeTypeFromBytes(text, text.length)).toEqual({
      detectedMimeType: 'text/plain',
    });
  });

  it('rejects disallowed binary formats, NUL bytes, and empty buffers', () => {
    expect(
      detectMimeTypeFromBytes(Buffer.from([0x7f, 0x45, 0x4c, 0x46, 0x02]), 5),
    ).toEqual({ detectedMimeType: null, reason: 'unsupported_signature' });

    expect(
      detectMimeTypeFromBytes(Buffer.from([0x4d, 0x5a, 0x90, 0x00]), 4),
    ).toEqual({ detectedMimeType: null, reason: 'unsupported_signature' });

    expect(
      detectMimeTypeFromBytes(Buffer.from('GIF89a...', 'ascii'), 9),
    ).toEqual({ detectedMimeType: null, reason: 'unsupported_signature' });

    expect(
      detectMimeTypeFromBytes(Buffer.from([0x50, 0x4b, 0x03, 0x04]), 4),
    ).toEqual({ detectedMimeType: null, reason: 'unsupported_signature' });

    expect(
      detectMimeTypeFromBytes(Buffer.from('abc\0def', 'ascii'), 7),
    ).toEqual({ detectedMimeType: null, reason: 'unsupported_signature' });

    expect(detectMimeTypeFromBytes(Buffer.alloc(0), 0)).toEqual({
      detectedMimeType: null,
      reason: 'unsupported_signature',
    });
  });

  it('accepts valid UTF-8 plain text larger than 64 KiB', async () => {
    const line = 'SecureShare valid UTF-8 line: café € ✓ 🚀\n';
    const content = Buffer.from(line.repeat(2000), 'utf8');
    expect(content.length).toBeGreaterThan(INSPECTION_SAMPLE_BYTES);

    const result = await validatePlainTextStream(
      chunkBuffer(content, 16384),
      content.length,
    );
    expect(result).toEqual({ ok: true, bytesRead: content.length });
  });

  it('accepts multibyte UTF-8 characters split across 1-byte and small chunk boundaries', async () => {
    const text = 'Aé€🚀Z'; // 1-byte, 2-byte, 3-byte, 4-byte, 1-byte UTF-8
    const content = Buffer.from(text, 'utf8');

    for (const chunkSize of [1, 2, 3, 5]) {
      const result = await validatePlainTextStream(
        chunkBuffer(content, chunkSize),
        content.length,
      );
      expect(result).toEqual({ ok: true, bytesRead: content.length });
    }
  });

  it('rejects invalid UTF-8, NUL bytes, and disallowed control characters after 64 KiB', async () => {
    const validPrefix = Buffer.alloc(INSPECTION_SAMPLE_BYTES + 1024, 0x61); // 'a'

    const invalidUtf8 = Buffer.concat([
      validPrefix,
      Buffer.from([0xc3, 0x28]),
      Buffer.from('tail', 'ascii'),
    ]);
    expect(
      await validatePlainTextStream(
        chunkBuffer(invalidUtf8, 16384),
        invalidUtf8.length,
      ),
    ).toEqual({ ok: false, reason: 'invalid_file_signature' });

    const withNul = Buffer.concat([
      validPrefix,
      Buffer.from([0x00]),
      Buffer.from('tail', 'ascii'),
    ]);
    expect(
      await validatePlainTextStream(chunkBuffer(withNul, 16384), withNul.length),
    ).toEqual({ ok: false, reason: 'invalid_file_signature' });

    const withControl = Buffer.concat([
      validPrefix,
      Buffer.from([0x07]),
      Buffer.from('tail', 'ascii'),
    ]);
    expect(
      await validatePlainTextStream(
        chunkBuffer(withControl, 16384),
        withControl.length,
      ),
    ).toEqual({ ok: false, reason: 'invalid_file_signature' });

    const truncatedEof = Buffer.concat([validPrefix, Buffer.from([0xf0, 0x9f])]);
    expect(
      await validatePlainTextStream(
        chunkBuffer(truncatedEof, 16384),
        truncatedEof.length,
      ),
    ).toEqual({ ok: false, reason: 'invalid_file_signature' });
  });

  it('rejects PDF/PNG/JPEG magic bytes inside text/plain streams and mismatched stream sizes', async () => {
    const pdf = Buffer.from('%PDF-1.7\nhello world', 'ascii');
    expect(
      await validatePlainTextStream(chunkBuffer(pdf, 4), pdf.length),
    ).toEqual({ ok: false, reason: 'mime_type_mismatch' });

    const text = Buffer.from('hello', 'utf8');
    expect(
      await validatePlainTextStream(chunkBuffer(text, 2), text.length + 1),
    ).toEqual({ ok: false, reason: 'size_mismatch' });

    expect(
      await validatePlainTextStream(chunkBuffer(text, 2), text.length - 1),
    ).toEqual({ ok: false, reason: 'size_mismatch' });
  });
});
