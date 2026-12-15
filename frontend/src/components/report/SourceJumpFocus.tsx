'use client';

import { useEffect } from 'react';
import {
  focusSourceTarget,
  parseSourceHash,
  type SourceTargetElement,
} from '@/lib/source-jump';

function runSourceFocus(hash: string, mode: 'initial' | 'navigate') {
  focusSourceTarget(hash, {
    getElementById: (id) => document.getElementById(id) as SourceTargetElement | null,
    getActiveSources: () => Array.from(document.querySelectorAll('[data-active-source="true"]')),
    activeElement: document.activeElement,
    body: document.body,
    documentElement: document.documentElement,
    viewportHeight: window.innerHeight,
    mode,
  });
}

/**
 * Coordinates reliable keyboard focus and full visibility for native #source-S*
 * fragment navigation on initial arrival, hashchange/Back, and repeated clicks.
 */
export function SourceJumpFocus() {
  useEffect(() => {
    if (parseSourceHash(window.location.hash)) {
      runSourceFocus(window.location.hash, 'initial');
    }

    const handleHashChange = () => {
      runSourceFocus(window.location.hash, 'navigate');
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
        runSourceFocus(hrefHash, 'navigate');
      }
    };

    window.addEventListener('hashchange', handleHashChange);
    document.addEventListener('click', handleSameHashClick);
    return () => {
      window.removeEventListener('hashchange', handleHashChange);
      document.removeEventListener('click', handleSameHashClick);
    };
  }, []);

  return null;
}
