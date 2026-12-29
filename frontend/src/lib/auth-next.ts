const AUTH_REDIRECT_ORIGIN = 'https://sentrysearch.local';

export function getSafeNextPath(value: string | null | undefined): string {
  if (!value || !value.startsWith('/') || value.startsWith('//') || value.startsWith('/\\')) {
    return '/dashboard';
  }

  try {
    const url = new URL(value, AUTH_REDIRECT_ORIGIN);
    const origin = new URL(AUTH_REDIRECT_ORIGIN).origin;
    // Resolving dot segments can leave a path like "//host", which browsers open as another site.
    if (url.origin !== origin || url.pathname.startsWith('//')) {
      return '/dashboard';
    }
    return `${url.pathname}${url.search}${url.hash}`;
  } catch {
    return '/dashboard';
  }
}
