export interface ParsedRoute {
  path: string;
  params: URLSearchParams;
}

export function parseHashRoute(route: string): ParsedRoute {
  const [path, query = ''] = route.split('?', 2);
  return { path: path || '/', params: new URLSearchParams(query) };
}

export function inboxFolder(route: string): string {
  const { params } = parseHashRoute(route);
  return params.get('folder') || 'inbox';
}

export function inboxSearch(route: string): string {
  return parseHashRoute(route).params.get('q') || '';
}

export function inboxOffset(route: string): number {
  const parsed = Number(parseHashRoute(route).params.get('offset') || '0');
  return Number.isSafeInteger(parsed) && parsed > 0 ? parsed : 0;
}

export type InboxReadFilter = '' | 'unread' | 'read';

export function inboxReadFilter(route: string): InboxReadFilter {
  const value = parseHashRoute(route).params.get('status');
  return value === 'unread' || value === 'read' ? value : '';
}

export function inboxLevelFilter(route: string): '' | 'low' | 'medium' | 'high' | 'critical' {
  const value = parseHashRoute(route).params.get('level');
  return value === 'low' || value === 'medium' || value === 'high' || value === 'critical'
    ? value
    : '';
}

export function inboxIncompleteFilter(route: string): boolean {
  return parseHashRoute(route).params.get('incomplete') === '1';
}

export function buildInboxRoute(options: {
  folder?: string;
  q?: string;
  offset?: number;
  status?: InboxReadFilter;
  level?: '' | 'low' | 'medium' | 'high' | 'critical';
  incomplete?: boolean;
}): string {
  const params = new URLSearchParams();
  if (options.folder && options.folder !== 'inbox') {
    params.set('folder', options.folder);
  }
  if (options.q && options.q.trim() !== '') {
    params.set('q', options.q.trim());
  }
  if (options.status) {
    params.set('status', options.status);
  }
  if (options.level) {
    params.set('level', options.level);
  }
  if (options.incomplete) {
    params.set('incomplete', '1');
  }
  if (options.offset && options.offset > 0) {
    params.set('offset', String(options.offset));
  }
  const qs = params.toString();
  return qs ? `/inbox?${qs}` : '/inbox';
}

export function safeNextPath(value: string | null | undefined, fallback = '/inbox'): string {
  if (!value) {
    return fallback;
  }
  const cleaned = value.trim();
  const hasControl = Array.from(cleaned).some((char) => {
    const code = char.charCodeAt(0);
    return code < 32 || code === 127;
  });
  if (
    !cleaned.startsWith('/') ||
    cleaned.startsWith('//') ||
    cleaned.includes('\\') ||
    cleaned.includes('://') ||
    hasControl
  ) {
    return fallback;
  }
  return cleaned;
}

export function emailIdFromRoute(route: string): number | null {
  const { path } = parseHashRoute(route);
  const match = /^\/emails\/(\d+)$/.exec(path);
  if (!match) {
    return null;
  }
  const parsed = Number(match[1]);
  return Number.isSafeInteger(parsed) && parsed > 0 ? parsed : null;
}

export function legacyReportIdFromRoute(route: string): number | null {
  const { path } = parseHashRoute(route);
  const match = /^\/reports\/(\d+)$/.exec(path);
  if (!match) {
    return null;
  }
  const parsed = Number(match[1]);
  return Number.isSafeInteger(parsed) && parsed > 0 ? parsed : null;
}

export function isGoogleCallbackRoute(route: string): boolean {
  return parseHashRoute(route).path === '/oauth';
}
