import { describe, expect, it } from 'vitest';
import { buildSafeContentDisposition } from './content-disposition.js';

describe('buildSafeContentDisposition', () => {
  it('formats standard ASCII filenames safely as attachments', () => {
    expect(buildSafeContentDisposition('quarterly-report.pdf')).toBe(
      `attachment; filename="quarterly-report.pdf"; filename*=UTF-8''quarterly-report.pdf`,
    );
  });

  it('neutralizes CRLF, quotes, semicolons, backslashes, and path separators', () => {
    const header = buildSafeContentDisposition(
      'evil\r\nX-Injected: true"; foo="bar\\../secret/doc.pdf',
    );
    expect(header).toMatch(
      /^attachment; filename="[^"\r\n;\\/]+"; filename\*=UTF-8''[^;\r\n]+$/,
    );
    expect(header).not.toMatch(/[\r\n]/);
    expect(header.split(';')).toHaveLength(3);
    expect(header).not.toContain('\\');
    expect(header).not.toContain('/');
    expect(header).not.toContain('\r\nX-Injected:');
  });

  it('encodes non-ASCII UTF-8 filenames using RFC 5987', () => {
    const header = buildSafeContentDisposition('café report (2026)*.pdf');
    expect(header).toContain(`filename="caf_ report (2026)*.pdf"`);
    expect(header).toContain(
      `filename*=UTF-8''caf%C3%A9%20report%20%282026%29%2A.pdf`,
    );
  });

  it('falls back to download for empty or dot-only names', () => {
    expect(buildSafeContentDisposition('   ')).toBe(
      `attachment; filename="download"; filename*=UTF-8''download`,
    );
    expect(buildSafeContentDisposition('..')).toBe(
      `attachment; filename="download"; filename*=UTF-8''download`,
    );
  });
});
