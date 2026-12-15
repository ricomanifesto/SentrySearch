const SOURCE_HASH_PATTERN = /^#(source-S[1-9]\d*)$/;

export type SourceTargetElement = {
  id: string;
  focus: (options?: { preventScroll?: boolean }) => void;
  scrollIntoView: (options?: { block?: 'start' | 'nearest'; behavior?: 'auto' }) => void;
  getBoundingClientRect: () => { top: number; bottom: number };
  setAttribute: (name: string, value: string) => void;
  removeAttribute: (name: string) => void;
};

export type ActiveFocusLike = {
  id?: string;
} | null;

export type SourceFocusEnvironment = {
  getElementById: (id: string) => SourceTargetElement | null;
  getActiveSources: () => Array<{ removeAttribute: (name: string) => void }>;
  activeElement: ActiveFocusLike;
  body: ActiveFocusLike;
  documentElement: ActiveFocusLike;
  viewportHeight: number;
  mode: 'initial' | 'navigate';
  margin?: number;
};

export type SourceFocusOutcome = 'focused' | 'highlighted-only' | 'cleared' | 'missing';

export function parseSourceHash(hash: string): string | null {
  const match = SOURCE_HASH_PATTERN.exec(hash);
  return match ? match[1] : null;
}

export function canSafelyFocusOnInitialArrival(
  activeElement: ActiveFocusLike,
  body: ActiveFocusLike,
  documentElement: ActiveFocusLike,
): boolean {
  if (!activeElement || activeElement === body || activeElement === documentElement) {
    return true;
  }
  return typeof activeElement.id === 'string' && activeElement.id.startsWith('source-S');
}

export function focusSourceTarget(
  hash: string,
  env: SourceFocusEnvironment,
): SourceFocusOutcome {
  for (const active of env.getActiveSources()) {
    active.removeAttribute('data-active-source');
  }

  const targetId = parseSourceHash(hash);
  if (!targetId) {
    return 'cleared';
  }

  const target = env.getElementById(targetId);
  if (!target) {
    return 'missing';
  }

  target.setAttribute('data-active-source', 'true');

  if (
    env.mode === 'initial' &&
    !canSafelyFocusOnInitialArrival(env.activeElement, env.body, env.documentElement)
  ) {
    return 'highlighted-only';
  }

  const margin = env.margin ?? 16;
  const rect = target.getBoundingClientRect();
  if (rect.top < margin) {
    target.scrollIntoView({ block: 'start', behavior: 'auto' });
  } else if (rect.bottom > env.viewportHeight - margin) {
    target.scrollIntoView({ block: 'nearest', behavior: 'auto' });
  }

  target.focus({ preventScroll: true });
  return 'focused';
}
