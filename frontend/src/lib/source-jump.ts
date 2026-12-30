const SOURCE_HASH_PATTERN = /^#(source-S[1-9]\d*)$/;

export type SourceTargetElement = {
  id: string;
  focus: (options?: { preventScroll?: boolean }) => void;
  scrollIntoView: (options?: { block?: 'start' | 'nearest'; behavior?: 'auto' }) => void;
  getBoundingClientRect: () => { top: number; bottom: number };
  setAttribute: (name: string, value: string) => void;
  removeAttribute: (name: string) => void;
};

export type SourceScrollContainer = {
  scrollTop: number;
  scrollHeight: number;
  clientHeight: number;
  getBoundingClientRect: () => { top: number; bottom: number };
};

export type ActiveFocusLike = {
  id?: string;
} | null;

export type SourceFocusEnvironment = {
  getElementById: (id: string) => SourceTargetElement | null;
  getActiveSources: () => Array<{ removeAttribute: (name: string) => void }>;
  getScrollContainer?: (target: SourceTargetElement) => SourceScrollContainer | null;
  activeElement: ActiveFocusLike;
  body: ActiveFocusLike;
  documentElement: ActiveFocusLike;
  viewportHeight: number;
  mode: 'initial' | 'navigate';
  /** The target already received focus for this jump and the reader has since moved elsewhere. */
  readerMovedOn?: boolean;
  margin?: number;
};

export type SourceFocusOutcome = 'focused' | 'highlighted-only' | 'cleared' | 'missing';

export type SourceRecheckEnvironment = {
  currentHash: string;
  getElementById: (id: string) => SourceTargetElement | null;
  getScrollContainer?: (target: SourceTargetElement) => SourceScrollContainer | null;
  activeElement: ActiveFocusLike;
  viewportHeight: number;
  margin?: number;
};

export type SourceRecheckOutcome = 'scrolled' | 'visible' | 'skipped';

type ListenerRegistrar = (
  type: string,
  listener: EventListener,
  options?: AddEventListenerOptions | boolean,
) => void;

export type SourceRecheckSchedulerHost<TTimer = ReturnType<typeof setTimeout> | number> = {
  getHash: () => string;
  getElementById: (id: string) => SourceTargetElement | null;
  getScrollContainer?: (target: SourceTargetElement) => SourceScrollContainer | null;
  getActiveElement: () => ActiveFocusLike;
  getViewportHeight: () => number;
  readyState: string;
  fontsReady?: Promise<unknown> | null;
  addWindowListener: ListenerRegistrar;
  removeWindowListener: ListenerRegistrar;
  addDocumentListener: ListenerRegistrar;
  removeDocumentListener: ListenerRegistrar;
  requestFrame: (cb: () => void) => number;
  cancelFrame: (id: number) => void;
  setTimer: (cb: () => void, ms: number) => TTimer;
  clearTimer: (id: TTimer) => void;
  margin?: number;
};

const SETTLE_FALLBACK_DELAYS_MS = [120, 350] as const;
const USER_INTERACTION_EVENTS = ['keydown', 'wheel', 'touchstart', 'pointerdown'] as const;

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

export function findScrollableAncestor(element: unknown): SourceScrollContainer | null {
  if (typeof window === 'undefined' || !(element instanceof HTMLElement)) {
    return null;
  }
  let current = element.parentElement;
  while (current && current !== document.body && current !== document.documentElement) {
    const overflowY = window.getComputedStyle(current).overflowY;
    if (
      (overflowY === 'auto' || overflowY === 'scroll') &&
      current.scrollHeight > current.clientHeight
    ) {
      return current;
    }
    current = current.parentElement;
  }
  return null;
}

export function isScrollContainerInViewport(
  scrollContainer: SourceScrollContainer | null | undefined,
  viewportHeight: number,
  margin = 16,
): boolean {
  if (!scrollContainer || scrollContainer.scrollHeight <= scrollContainer.clientHeight) {
    return false;
  }
  const containerRect = scrollContainer.getBoundingClientRect();
  return containerRect.bottom > margin && containerRect.top < viewportHeight - margin;
}

export function scrollSourceIntoViewIfClipped(
  target: Pick<SourceTargetElement, 'getBoundingClientRect' | 'scrollIntoView'>,
  viewportHeight: number,
  margin = 16,
  scrollContainer?: SourceScrollContainer | null,
  alignToTop = false,
): boolean {
  const rect = target.getBoundingClientRect();

  if (scrollContainer && isScrollContainerInViewport(scrollContainer, viewportHeight, margin)) {
    const containerRect = scrollContainer.getBoundingClientRect();
    const visibleTop = Math.max(margin, containerRect.top + margin);
    const visibleBottom = Math.min(viewportHeight - margin, containerRect.bottom - margin);
    if (alignToTop) {
      if (Math.abs(rect.top - visibleTop) <= 1) {
        return false;
      }
      scrollContainer.scrollTop = Math.max(0, scrollContainer.scrollTop + (rect.top - visibleTop));
      return true;
    }
    if (rect.top < visibleTop) {
      scrollContainer.scrollTop = Math.max(0, scrollContainer.scrollTop + (rect.top - visibleTop));
      return true;
    }
    if (rect.bottom > visibleBottom) {
      scrollContainer.scrollTop = Math.max(
        0,
        scrollContainer.scrollTop + (rect.bottom - visibleBottom),
      );
      return true;
    }
    return false;
  }

  if (alignToTop || rect.top < margin) {
    target.scrollIntoView({ block: 'start', behavior: 'auto' });
    return true;
  }
  if (rect.bottom > viewportHeight - margin) {
    target.scrollIntoView({ block: 'nearest', behavior: 'auto' });
    return true;
  }
  return false;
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
    env.readerMovedOn ||
    (env.mode === 'initial' &&
      !canSafelyFocusOnInitialArrival(env.activeElement, env.body, env.documentElement))
  ) {
    return 'highlighted-only';
  }

  const scrollContainer = env.getScrollContainer?.(target) ?? null;
  scrollSourceIntoViewIfClipped(target, env.viewportHeight, env.margin, scrollContainer);
  target.focus({ preventScroll: true });
  return 'focused';
}

export function recheckInitialSourceVisibility(
  initialHash: string,
  env: SourceRecheckEnvironment,
): SourceRecheckOutcome {
  const targetId = parseSourceHash(initialHash);
  if (!targetId || env.currentHash !== initialHash) {
    return 'skipped';
  }

  const target = env.getElementById(targetId);
  if (!target || env.activeElement !== target) {
    return 'skipped';
  }

  const scrollContainer = env.getScrollContainer?.(target) ?? null;
  return scrollSourceIntoViewIfClipped(target, env.viewportHeight, env.margin, scrollContainer)
    ? 'scrolled'
    : 'visible';
}

/**
 * Bounded post-load visibility recheck for initial #source-S* arrivals.
 * Recovers late font/layout/scroll-restoration shifts without refocusing or
 * stealing focus, and permanently stops on user interaction, focus change,
 * hashchange, unmount, or completion of the short settlement window.
 */
export function scheduleInitialSourceRecheck<TTimer = ReturnType<typeof setTimeout> | number>(
  initialHash: string,
  host: SourceRecheckSchedulerHost<TTimer>,
): () => void {
  if (!parseSourceHash(initialHash)) {
    return () => undefined;
  }

  let stopped = false;
  const pendingFrames = new Set<number>();
  const pendingTimers = new Set<TTimer>();

  const stop = () => {
    if (stopped) {
      return;
    }
    stopped = true;
    for (const id of pendingFrames) {
      host.cancelFrame(id);
    }
    pendingFrames.clear();
    for (const id of pendingTimers) {
      host.clearTimer(id);
    }
    pendingTimers.clear();

    for (const type of USER_INTERACTION_EVENTS) {
      host.removeWindowListener(type, handleStop, { capture: true });
    }
    host.removeWindowListener('hashchange', handleStop);
    host.removeWindowListener('load', handleSettleEvent);
    host.removeWindowListener('pageshow', handleSettleEvent);
    host.removeDocumentListener('focusout', handleStop, { capture: true });
  };

  const handleStop: EventListener = () => {
    stop();
  };

  const scheduleFrameRecheck = (stopAfter = false) => {
    if (stopped) {
      return;
    }
    const frameId = host.requestFrame(() => {
      pendingFrames.delete(frameId);
      if (stopped) {
        return;
      }
      const outcome = recheckInitialSourceVisibility(initialHash, {
        currentHash: host.getHash(),
        getElementById: host.getElementById,
        getScrollContainer: host.getScrollContainer,
        activeElement: host.getActiveElement(),
        viewportHeight: host.getViewportHeight(),
        margin: host.margin,
      });
      if (stopAfter || outcome === 'skipped') {
        stop();
      }
    });
    pendingFrames.add(frameId);
  };

  const handleSettleEvent: EventListener = () => {
    scheduleFrameRecheck(false);
  };

  for (const type of USER_INTERACTION_EVENTS) {
    host.addWindowListener(type, handleStop, { passive: true, capture: true });
  }
  host.addWindowListener('hashchange', handleStop);
  host.addDocumentListener('focusout', handleStop, { capture: true });

  if (host.readyState !== 'complete') {
    host.addWindowListener('load', handleSettleEvent, { once: true });
  }
  host.addWindowListener('pageshow', handleSettleEvent);

  if (host.fontsReady) {
    void host.fontsReady.then(
      () => scheduleFrameRecheck(false),
      () => undefined,
    );
  }

  SETTLE_FALLBACK_DELAYS_MS.forEach((delay, index) => {
    const isFinal = index === SETTLE_FALLBACK_DELAYS_MS.length - 1;
    const timerId = host.setTimer(() => {
      pendingTimers.delete(timerId);
      scheduleFrameRecheck(isFinal);
    }, delay);
    pendingTimers.add(timerId);
  });

  return stop;
}
