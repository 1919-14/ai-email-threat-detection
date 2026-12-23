export function formatDate(value: string | null | undefined): string {
  if (!value) {
    return 'date unknown';
  }
  const hasZone = /(?:[zZ]|[+-]\d\d:?\d\d)$/.test(value);
  const parsed = new Date(hasZone ? value : `${value}Z`);
  if (Number.isNaN(parsed.getTime())) {
    return value;
  }
  return new Intl.DateTimeFormat(undefined, {
    dateStyle: 'medium',
    timeStyle: 'short',
  }).format(parsed);
}

export function formatFileSize(size: number | null | undefined): string {
  if (size === null || size === undefined) {
    return 'size unknown';
  }
  if (size < 1024) {
    return `${size} B`;
  }
  if (size < 1024 * 1024) {
    return `${(size / 1024).toFixed(1)} KB`;
  }
  return `${(size / (1024 * 1024)).toFixed(1)} MB`;
}
