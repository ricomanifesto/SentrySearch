import type { ClaimAttributionEntry } from './api-contracts';

function citationMarkdown(sourceIds: string[]): string {
  return sourceIds.map((sourceId) => `[${sourceId}](#source-${sourceId})`).join(' ');
}

type CodeRange = { start: number; end: number; kind: 'fenced' | 'inline' };
type AttributionEdit = { start: number; end: number; replacement: string };

function mergeDisjointSortedRanges(
  left: readonly CodeRange[],
  right: readonly CodeRange[],
): CodeRange[] {
  const merged: CodeRange[] = [];
  let leftIndex = 0;
  let rightIndex = 0;

  while (leftIndex < left.length && rightIndex < right.length) {
    if (left[leftIndex].start <= right[rightIndex].start) {
      merged.push(left[leftIndex]);
      leftIndex += 1;
    } else {
      merged.push(right[rightIndex]);
      rightIndex += 1;
    }
  }

  while (leftIndex < left.length) {
    merged.push(left[leftIndex]);
    leftIndex += 1;
  }

  while (rightIndex < right.length) {
    merged.push(right[rightIndex]);
    rightIndex += 1;
  }

  return merged;
}

function markdownCodeRanges(markdown: string): CodeRange[] {
  const fences: CodeRange[] = [];
  const closePatterns = new Map<string, RegExp>();
  const fencePattern = /^ {0,3}(`{3,}|~{3,})[^\n]*(?:\n|$)/gm;
  let opener = fencePattern.exec(markdown);
  while (opener) {
    const delimiter = opener[1];
    let closePattern = closePatterns.get(delimiter);
    if (!closePattern) {
      closePattern = new RegExp(`^ {0,3}${delimiter[0]}{${delimiter.length},}\\s*$`, 'gm');
      closePatterns.set(delimiter, closePattern);
    }
    closePattern.lastIndex = fencePattern.lastIndex;
    const closer = closePattern.exec(markdown);
    const end = closer ? closer.index + closer[0].length : markdown.length;
    fences.push({ start: opener.index, end, kind: 'fenced' });
    fencePattern.lastIndex = end;
    opener = fencePattern.exec(markdown);
  }

  const inlineRanges: CodeRange[] = [];
  const ticks = /`+/g;
  let fenceCursor = 0;
  let inlineOpener = ticks.exec(markdown);
  while (inlineOpener) {
    while (fenceCursor < fences.length && fences[fenceCursor].end <= inlineOpener.index) {
      fenceCursor += 1;
    }
    const activeFence = fences[fenceCursor];
    if (activeFence && inlineOpener.index >= activeFence.start && inlineOpener.index < activeFence.end) {
      ticks.lastIndex = activeFence.end;
      inlineOpener = ticks.exec(markdown);
      continue;
    }
    const delimiter = inlineOpener[0];
    const close = markdown.indexOf(delimiter, ticks.lastIndex);
    if (close < 0 || markdown.slice(ticks.lastIndex, close).includes('\n')) {
      inlineOpener = ticks.exec(markdown);
      continue;
    }
    inlineRanges.push({
      start: inlineOpener.index,
      end: close + delimiter.length,
      kind: 'inline',
    });
    ticks.lastIndex = close + delimiter.length;
    inlineOpener = ticks.exec(markdown);
  }

  return mergeDisjointSortedRanges(fences, inlineRanges);
}

function findContainingCodeRange(
  codeRanges: readonly CodeRange[],
  claimStart: number,
  claimEnd: number,
): CodeRange | undefined {
  let low = 0;
  let high = codeRanges.length - 1;
  let candidate = -1;

  while (low <= high) {
    const mid = (low + high) >>> 1;
    if (codeRanges[mid].start <= claimStart) {
      candidate = mid;
      low = mid + 1;
    } else {
      high = mid - 1;
    }
  }

  if (candidate < 0) {
    return undefined;
  }

  const range = codeRanges[candidate];
  return claimEnd <= range.end ? range : undefined;
}

function findEditInsertionIndex(
  edits: readonly AttributionEdit[],
  start: number,
  end: number,
): number {
  let low = 0;
  let high = edits.length;

  while (low < high) {
    const mid = (low + high) >>> 1;
    if (edits[mid].end <= start) {
      low = mid + 1;
    } else {
      high = mid;
    }
  }

  if (low < edits.length && edits[low].start < end) {
    return -1;
  }

  return low;
}

export function applyClaimAttributions(
  markdown: string,
  claims: ClaimAttributionEntry[] | undefined,
): string {
  if (!claims || claims.length === 0) {
    return markdown;
  }

  const edits: AttributionEdit[] = [];
  const codeRanges = markdownCodeRanges(markdown);
  const orderedClaims = [...claims].sort(
    (left, right) => right.claim.trim().length - left.claim.trim().length,
  );

  for (const claim of orderedClaims) {
    const exactClaim = claim.claim.trim();
    if (!exactClaim) continue;
    const citations = claim.evidence_role === 'general_practice'
      ? '**General practice**'
      : citationMarkdown(claim.source_ids);
    if (!citations) continue;

    let searchFrom = 0;
    while (searchFrom < markdown.length) {
      const claimStart = markdown.indexOf(exactClaim, searchFrom);
      if (claimStart < 0) break;
      const claimEnd = claimStart + exactClaim.length;
      const codeRange = findContainingCodeRange(codeRanges, claimStart, claimEnd);
      if (codeRange?.kind === 'fenced') {
        searchFrom = codeRange.end;
        continue;
      }
      const inlineValue = codeRange?.kind === 'inline'
        ? markdown
          .slice(codeRange.start, codeRange.end)
          .replace(/^`+|`+$/g, '')
          .trim()
        : null;
      if (codeRange?.kind === 'inline' && inlineValue !== exactClaim) {
        searchFrom = codeRange.end;
        continue;
      }
      const start = codeRange?.kind === 'inline' ? codeRange.start : claimStart;
      const end = codeRange?.kind === 'inline' ? codeRange.end : claimEnd;
      const insertAt = findEditInsertionIndex(edits, start, end);
      if (insertAt >= 0) {
        const original = markdown.slice(start, end);
        edits.splice(insertAt, 0, { start, end, replacement: `${original} ${citations}` });
        break;
      }
      searchFrom = claimEnd;
    }
  }

  if (edits.length === 0) {
    return markdown;
  }

  const chunks: string[] = [];
  let cursor = 0;
  for (const edit of edits) {
    chunks.push(markdown.slice(cursor, edit.start), edit.replacement);
    cursor = edit.end;
  }
  chunks.push(markdown.slice(cursor));
  return chunks.join('');
}
