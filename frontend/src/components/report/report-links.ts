export function getSafeExternalUrl(value: string | undefined): string | null {
  if (!value) return null;

  try {
    const url = new URL(value);
    if (url.protocol !== 'https:' && url.protocol !== 'http:') return null;
    if (url.username || url.password) return null;
    return url.toString();
  } catch {
    return null;
  }
}

// The .invalid domain is reserved and never resolves. Example sources use it, so their
// address is shown without a link.
export function isExampleSourceUrl(value: string | undefined): boolean {
  const url = getSafeExternalUrl(value);
  return url !== null && new URL(url).hostname.endsWith('.invalid');
}
