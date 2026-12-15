export type ShortcutTargetLike = {
  tagName?: string;
  isContentEditable?: boolean;
} | null;

export type ShortcutEventLike = {
  key: string;
  keyCode?: number;
  metaKey: boolean;
  ctrlKey: boolean;
  altKey: boolean;
  shiftKey: boolean;
  isComposing?: boolean;
  defaultPrevented?: boolean;
  target?: ShortcutTargetLike;
};

export type EscapeEventLike = {
  key: string;
  keyCode?: number;
  isComposing?: boolean;
  defaultPrevented?: boolean;
  target?: ShortcutTargetLike;
};

const EDITABLE_TAGS = new Set(['INPUT', 'TEXTAREA', 'SELECT']);

export function isEditableElement(target?: ShortcutTargetLike): boolean {
  if (!target) {
    return false;
  }
  if (target.isContentEditable) {
    return true;
  }
  return typeof target.tagName === 'string' && EDITABLE_TAGS.has(target.tagName.toUpperCase());
}

/**
 * Matches Cmd+K / Ctrl+K scoped to the reports queue while guarding active text
 * editing, already-handled events, and IME composition. Rejects bare single-letter triggers.
 */
export function isReportSearchShortcut(event: ShortcutEventLike): boolean {
  if (event.defaultPrevented || event.isComposing || event.keyCode === 229) {
    return false;
  }
  if (!(event.metaKey || event.ctrlKey) || event.altKey || event.shiftKey) {
    return false;
  }
  if (event.key.toLowerCase() !== 'k') {
    return false;
  }
  if (isEditableElement(event.target)) {
    return false;
  }
  return true;
}

/**
 * Matches Escape for dismissing the reports filter panel only when not already
 * handled locally, not composing via IME, and not inside an editable control.
 */
export function isReportEscapeDismiss(event: EscapeEventLike): boolean {
  if (event.defaultPrevented || event.isComposing || event.keyCode === 229) {
    return false;
  }
  if (event.key !== 'Escape') {
    return false;
  }
  if (isEditableElement(event.target)) {
    return false;
  }
  return true;
}
