'use client';

import { useEffect } from 'react';
import {
  focusSourceTarget,
  parseSourceHash,
  scheduleInitialSourceRecheck,
  type SourceFocusOutcome,
  type SourceTargetElement,
} from '@/lib/source-jump';

function runSourceFocus(
  hash: string,
  mode: 'initial' | 'navigate',
  readerMovedOn = false,
): SourceFocusOutcome {
  return focusSourceTarget(hash, {
    getElementById: (id) => document.getElementById(id) as SourceTargetElement | null,
    getActiveSources: () => Array.from(document.querySelectorAll('[data-active-source="true"]')),
    activeElement: document.activeElement,
    body: document.body,
    documentElement: document.documentElement,
    viewportHeight: window.innerHeight,
    mode,
    readerMovedOn,
  });
}

/**
 * Coordinates reliable keyboard focus and full visibility for native #source-S*
 * fragment navigation on initial arrival, hashchange/Back, and repeated clicks.
 */
export function SourceJumpFocus() {
  useEffect(() => {
    let cancelInitialRecheck: (() => void) | null = null;
    const initialHash = window.location.hash;

    if (parseSourceHash(initialHash)) {
      const outcome = runSourceFocus(initialHash, 'initial');
      if (outcome === 'focused') {
        cancelInitialRecheck = scheduleInitialSourceRecheck(initialHash, {
          getHash: () => window.location.hash,
          getElementById: (id) => document.getElementById(id) as SourceTargetElement | null,
          getActiveElement: () => document.activeElement,
          getViewportHeight: () => window.innerHeight,
          readyState: document.readyState,
          fontsReady: document.fonts?.ready ?? null,
          addWindowListener: (type, fn, opts) => window.addEventListener(type, fn, opts),
          removeWindowListener: (type, fn, opts) => window.removeEventListener(type, fn, opts),
          addDocumentListener: (type, fn, opts) => document.addEventListener(type, fn, opts),
          removeDocumentListener: (type, fn, opts) => document.removeEventListener(type, fn, opts),
          requestFrame: (cb) => window.requestAnimationFrame(cb),
          cancelFrame: (id) => window.cancelAnimationFrame(id),
          setTimer: (cb, ms) => window.setTimeout(cb, ms),
          clearTimer: (id) => window.clearTimeout(id),
        });
      }
    }

    // Browsers can focus the linked source before hashchange fires. Remember that focus, so the
    // handler focuses the source when the browser did not, and never pulls back a reader who moved on.
    let focusedHash: string | null = null;
    const handleFocusIn = (event: FocusEvent) => {
      const { hash } = window.location;
      if (event.target instanceof Element && event.target.id === parseSourceHash(hash)) {
        focusedHash = hash;
      }
    };

    const handleHashChange = () => {
      cancelInitialRecheck?.();
      cancelInitialRecheck = null;
      const { hash } = window.location;
      const readerMovedOn =
        focusedHash === hash && document.activeElement?.id !== parseSourceHash(hash);
      focusedHash = null;
      runSourceFocus(hash, 'navigate', readerMovedOn);
    };

    const handleSameHashClick = (event: MouseEvent) => {
      if (event.defaultPrevented || event.button !== 0 || event.metaKey || event.ctrlKey || event.shiftKey || event.altKey) {
        return;
      }
      const target = event.target instanceof Element ? event.target.closest('a[href^="#source-S"]') : null;
      if (!(target instanceof HTMLAnchorElement)) {
        return;
      }
      const hrefHash = target.getAttribute('href') ?? '';
      if (hrefHash && hrefHash === window.location.hash && parseSourceHash(hrefHash)) {
        event.preventDefault();
        cancelInitialRecheck?.();
        cancelInitialRecheck = null;
        runSourceFocus(hrefHash, 'navigate');
      }
    };

    document.addEventListener('focusin', handleFocusIn);
    window.addEventListener('hashchange', handleHashChange);
    document.addEventListener('click', handleSameHashClick);
    return () => {
      cancelInitialRecheck?.();
      document.removeEventListener('focusin', handleFocusIn);
      window.removeEventListener('hashchange', handleHashChange);
      document.removeEventListener('click', handleSameHashClick);
    };
  }, []);

  return null;
}
