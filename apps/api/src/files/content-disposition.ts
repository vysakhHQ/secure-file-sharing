function stripUnsafeChars(raw: string): string {
  let result = '';
  for (let i = 0; i < raw.length; i++) {
    const code = raw.charCodeAt(i);
    const ch = raw[i]!;
    if (
      code < 0x20 ||
      code === 0x7f ||
      ch === '"' ||
      ch === '\\' ||
      ch === ';' ||
      ch === '/'
    ) {
      result += ' ';
    } else {
      result += ch;
    }
  }
  const collapsed = result.replace(/\s+/g, ' ').trim();
  const safe =
    collapsed.length === 0 || collapsed === '.' || collapsed === '..'
      ? 'download'
      : collapsed;
  return safe.slice(0, 180);
}

function encodeRfc5987(value: string): string {
  return encodeURIComponent(value).replace(
    /['()*]/g,
    (ch) => `%${ch.charCodeAt(0).toString(16).toUpperCase()}`,
  );
}

export function buildSafeContentDisposition(originalName: string): string {
  const sanitized = stripUnsafeChars(originalName);

  let asciiFallback = '';
  for (let i = 0; i < sanitized.length; i++) {
    const code = sanitized.charCodeAt(i);
    asciiFallback += code >= 0x20 && code <= 0x7e ? sanitized[i]! : '_';
  }
  const finalAscii = asciiFallback.trim() || 'download';

  return `attachment; filename="${finalAscii}"; filename*=UTF-8''${encodeRfc5987(sanitized)}`;
}
