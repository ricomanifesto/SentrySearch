import type { RoutePerformance } from './api-contracts';

export interface RouteQualityPresentation {
  mode: 'binary' | 'legacy' | 'unrecorded';
  /** Pass rate or legacy average with its 95% half-width, or the unrecorded label. */
  summary: string;
  /** Present when another evaluated route sits inside this route's 95% interval. */
  indistinguishableNote: string | null;
  /** [low, high] percentage bounds on [0, 100] for visual interval display. */
  intervalPercent: [number, number] | null;
  /** Point estimate on [0, 100] for visual interval display. */
  pointPercent: number | null;
}

function clampPercent(value: number): number {
  return Math.max(0, Math.min(100, Math.round(value)));
}

/**
 * Present a route's binary rubric pass rate (or legacy 0–5 fallback when no
 * v2 evaluations exist) with its 95% sample-size uncertainty so the comparison
 * does not imply a ranking the evaluated sample cannot support.
 */
export function getRouteQualityPresentation(
  route: RoutePerformance,
  routes: RoutePerformance[],
  routeLabels: Record<RoutePerformance['route'], string>,
): RouteQualityPresentation {
  const evaluatedV2Count = route.evaluated_v2_count ?? 0;

  if (evaluatedV2Count > 0 && route.pass_rate != null) {
    const ratePct = clampPercent(route.pass_rate * 100);
    const summary = route.pass_rate_half_width == null
      ? `${ratePct}% rubric pass rate`
      : `${ratePct}% ± ${clampPercent(route.pass_rate_half_width * 100)}% rubric pass rate`;
    const distinguishable = new Set(route.pass_rate_distinguishable_from ?? []);
    const overlapping = routes.filter((other) => (
      other.route !== route.route
      && (other.evaluated_v2_count ?? 0) > 0
      && other.pass_rate != null
      && !distinguishable.has(other.route)
    ));
    const intervalPercent: [number, number] | null = route.pass_rate_interval
      ? [clampPercent(route.pass_rate_interval[0] * 100), clampPercent(route.pass_rate_interval[1] * 100)]
      : null;

    return {
      mode: 'binary',
      summary,
      indistinguishableNote: overlapping.length === 0
        ? null
        : `Not distinguishable from ${overlapping.map((other) => routeLabels[other.route].toLowerCase()).join(', ')} at 95% confidence`,
      intervalPercent,
      pointPercent: ratePct,
    };
  }

  if (evaluatedV2Count === 0 && route.avg_quality_score != null) {
    const average = route.avg_quality_score.toFixed(2);
    const summary = route.quality_half_width == null
      ? `${average} legacy 0–5 average`
      : `${average} ± ${route.quality_half_width.toFixed(2)} legacy 0–5 average`;
    const distinguishable = new Set(route.distinguishable_from ?? []);
    const overlapping = routes.filter((other) => (
      other.route !== route.route
      && (other.evaluated_v2_count ?? 0) === 0
      && other.avg_quality_score != null
      && !distinguishable.has(other.route)
    ));
    const intervalPercent: [number, number] | null = route.quality_interval
      ? [clampPercent((route.quality_interval[0] / 5) * 100), clampPercent((route.quality_interval[1] / 5) * 100)]
      : null;

    return {
      mode: 'legacy',
      summary,
      indistinguishableNote: overlapping.length === 0
        ? null
        : `Not distinguishable from ${overlapping.map((other) => routeLabels[other.route].toLowerCase()).join(', ')} at 95% confidence`,
      intervalPercent,
      pointPercent: clampPercent((route.avg_quality_score / 5) * 100),
    };
  }

  return {
    mode: 'unrecorded',
    summary: 'Evaluation gate not recorded',
    indistinguishableNote: null,
    intervalPercent: null,
    pointPercent: null,
  };
}
