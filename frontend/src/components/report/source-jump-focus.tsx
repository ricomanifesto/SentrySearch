'use client';

import { useEffect } from 'react';
import {
  findScrollableAncestor,
  focusSourceTarget,
  isScrollContainerInViewport,
  parseSourceHash,
  scheduleInitialSourceRecheck,
  scrollSourceIntoViewIfClipped,
  type SourceFocusOutcome,
  type SourceTargetElement,
} from '@/lib/source-jump';

const SOURCE_HEADING_ID = 'source-evidence-heading';
const SOURCE_HEADING_HASH = `#${SOURCE_HEADING_ID}`;
const RAIL_RESTORE_WINDOW_MS = 1000;

function runSourceFocus(
  hash: string,
  mode: 'initial' | 'navigate',
  readerMovedOn = false,
): SourceFocusOutcome {
  return focusSourceTarget(hash, {
    getElementById: (id) => document.getElementById(id) as SourceTargetElement | null,
    getActiveSources: () => Array.from(document.querySelectorAll('[data-active-source="true"]')),
    getScrollContainer: findScrollableAncestor,
    activeElement: document.activeElement,
    body: document.body,
    documentElement: document.documentElement,
    viewportHeight: window.innerHeight,
    mode,
    readerMovedOn,
  });
}

function focusSourceHeadingInRail(onlyWhenInRail: boolean): void {
  const heading = document.getElementById(SOURCE_HEADING_ID) as SourceTargetElement | null;
  if (!heading) {
    return;
  }
  const scrollContainer = findScrollableAncestor(heading);
  if (onlyWhenInRail && !isScrollContainerInViewport(scrollContainer, window.innerHeight)) {
    return;
  }
  scrollSourceIntoViewIfClipped(heading, window.innerHeight, 16, scrollContainer, true);
  heading.focus({ preventScroll: true });
}

/**
 * Coordinates reliable keyboard focus and full visibility for native #source-S*
 * and #source-evidence-heading fragment navigation on initial arrival,
 * hashchange/Back, sticky rail jumps, and repeated clicks.
 */
export function SourceJumpFocus() {
  useEffect(() => {
    let cancelInitialRecheck: (() => void) | null = null;
    let railRestoreFrameId: number | null = null;
    const cancelRailRestoreFrame = () => {
      if (railRestoreFrameId !== null) {
        window.cancelAnimationFrame(railRestoreFrameId);
        railRestoreFrameId = null;
      }
    };
    let pendingRailScrollRestore: {
      hash: string;
      scrollX: number;
      scrollY: number;
      at: number;
    } | null = null;
    const initialHash = window.location.hash;

    if (parseSourceHash(initialHash)) {
      const outcome = runSourceFocus(initialHash, 'initial');
      if (outcome === 'focused') {
        cancelInitialRecheck = scheduleInitialSourceRecheck(initialHash, {
          getHash: () => window.location.hash,
          getElementById: (id) => document.getElementById(id) as SourceTargetElement | null,
          getScrollContainer: findScrollableAncestor,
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
      cancelRailRestoreFrame();
      const { hash } = window.location;
      const restore =
        pendingRailScrollRestore &&
        pendingRailScrollRestore.hash === hash &&
        Date.now() - pendingRailScrollRestore.at < RAIL_RESTORE_WINDOW_MS
          ? pendingRailScrollRestore
          : null;
      pendingRailScrollRestore = null;

      if (restore) {
        window.scrollTo(restore.scrollX, restore.scrollY);
      }

      if (hash === SOURCE_HEADING_HASH) {
        runSourceFocus('', 'navigate');
        focusSourceHeadingInRail(true);
      } else {
        const readerMovedOn =
          focusedHash === hash && document.activeElement?.id !== parseSourceHash(hash);
        focusedHash = null;
        runSourceFocus(hash, 'navigate', readerMovedOn);
      }

      if (restore) {
        // Preserve whatever window scroll position settled after rail-aware visibility recovery:
        // - Pinned rails keep window.scrollY === restore.scrollY.
        // - Unpinned rails that had to scroll the window to unclip a below-the-fold target keep
        //   that revealed scroll position instead of snapping back off-screen.
        const settledX = window.scrollX;
        const settledY = window.scrollY;
        railRestoreFrameId = window.requestAnimationFrame(() => {
          railRestoreFrameId = null;
          if (
            window.location.hash === restore.hash &&
            (window.scrollX !== settledX || window.scrollY !== settledY)
          ) {
            window.scrollTo(settledX, settledY);
          }
        });
      }
    };

    const handleSourceLinkClick = (event: MouseEvent) => {
      if (
        event.defaultPrevented ||
        event.button !== 0 ||
        event.metaKey ||
        event.ctrlKey ||
        event.shiftKey ||
        event.altKey
      ) {
        return;
      }
      const target =
        event.target instanceof Element
          ? event.target.closest('a[href^="#source-S"], a[href="#source-evidence-heading"]')
          : null;
      if (!(target instanceof HTMLAnchorElement)) {
        return;
      }
      const hrefHash = target.getAttribute('href') ?? '';
      const sourceTargetId = parseSourceHash(hrefHash);
      const isHeading = hrefHash === SOURCE_HEADING_HASH;
      if (!sourceTargetId && !isHeading) {
        return;
      }

      cancelRailRestoreFrame();

      if (hrefHash === window.location.hash) {
        event.preventDefault();
        cancelInitialRecheck?.();
        cancelInitialRecheck = null;
        pendingRailScrollRestore = null;
        if (sourceTargetId) {
          runSourceFocus(hrefHash, 'navigate');
        } else {
          focusSourceHeadingInRail(false);
        }
        return;
      }

      const destination = document.getElementById(sourceTargetId ?? SOURCE_HEADING_ID);
      const rail = destination ? findScrollableAncestor(destination) : null;
      if (rail && isScrollContainerInViewport(rail, window.innerHeight)) {
        pendingRailScrollRestore = {
          hash: hrefHash,
          scrollX: window.scrollX,
          scrollY: window.scrollY,
          at: Date.now(),
        };
      } else {
        pendingRailScrollRestore = null;
      }
    };

    document.addEventListener('focusin', handleFocusIn);
    window.addEventListener('hashchange', handleHashChange);
    document.addEventListener('click', handleSourceLinkClick);
    return () => {
      cancelInitialRecheck?.();
      cancelRailRestoreFrame();
      document.removeEventListener('focusin', handleFocusIn);
      window.removeEventListener('hashchange', handleHashChange);
      document.removeEventListener('click', handleSourceLinkClick);
    };
  }, []);

  return null;
}
