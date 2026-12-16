export class ExportHandoffEligibilityError extends Error {
  constructor(readonly blockedCount: number) {
    super('The selected handoff scope contains ineligible reports.');
    this.name = 'ExportHandoffEligibilityError';
  }
}

export type ExportPackagePhase =
  | 'checking_scope'
  | 'scope_unavailable'
  | 'empty_scope'
  | 'no_content_layers'
  | 'ready'
  | 'preparing_package'
  | 'eligibility_blocked'
  | 'package_failed';

export type ExportScopeState = {
  phase: ExportPackagePhase;
  recordCount: number;
  packageScope: string;
  queueStatus: string;
  queueDescription: string;
  readinessStatus: string;
  readinessDescription: string;
  actionLabel: string;
  canPrepare: boolean;
  isBusy: boolean;
  errorBanner: string | null;
};

export type ExportScopeInput = {
  loading: boolean;
  failed: boolean;
  matchingCount: number;
  selectedCount: number;
  maxReports?: number;
  hasSelectedContentLayers?: boolean;
  preparing?: boolean;
  blockedCount?: number | null;
  exportFailed?: boolean;
};

function pluralizedRecords(count: number): string {
  return `${count} record${count === 1 ? '' : 's'}`;
}

export function reconcileVisibleSelection(
  selectedIds: readonly string[],
  visibleIds: readonly string[],
): string[] {
  if (selectedIds.length === 0 || visibleIds.length === 0) {
    return [];
  }
  const visibleSet = new Set(visibleIds);
  const seen = new Set<string>();
  const reconciled: string[] = [];
  for (const id of selectedIds) {
    if (visibleSet.has(id) && !seen.has(id)) {
      seen.add(id);
      reconciled.push(id);
    }
  }
  return reconciled;
}

export function areAllVisibleSelected(
  selectedIds: readonly string[],
  visibleIds: readonly string[],
): boolean {
  if (visibleIds.length === 0) {
    return false;
  }
  const selectedSet = new Set(selectedIds);
  return visibleIds.every((id) => selectedSet.has(id));
}

export function toggleAllVisibleSelection(
  selectedIds: readonly string[],
  visibleIds: readonly string[],
): string[] {
  if (visibleIds.length === 0) {
    return [];
  }
  if (areAllVisibleSelected(selectedIds, visibleIds)) {
    return [];
  }
  return Array.from(new Set(visibleIds));
}

export function getExportScopeState({
  loading,
  failed,
  matchingCount,
  selectedCount,
  maxReports,
  hasSelectedContentLayers = true,
  preparing = false,
  blockedCount = null,
  exportFailed = false,
}: ExportScopeInput): ExportScopeState {
  if (loading) {
    return {
      phase: 'checking_scope',
      recordCount: 0,
      packageScope: 'Checking scope',
      queueStatus: 'Checking scope',
      queueDescription: 'Matching report records are still loading.',
      readinessStatus: 'Checking',
      readinessDescription: 'Package readiness will be known after the handoff scope loads.',
      actionLabel: 'Checking package scope…',
      canPrepare: false,
      isBusy: true,
      errorBanner: null,
    };
  }
  if (failed) {
    return {
      phase: 'scope_unavailable',
      recordCount: 0,
      packageScope: 'Scope unavailable',
      queueStatus: 'Unavailable',
      queueDescription: 'The matching report count could not be loaded.',
      readinessStatus: 'Not ready',
      readinessDescription: 'Reload the handoff scope before preparing a package.',
      actionLabel: 'Package unavailable',
      canPrepare: false,
      isBusy: false,
      errorBanner: null,
    };
  }

  const configuredLimit = Number.isFinite(maxReports)
    ? Math.max(1, Math.trunc(maxReports as number))
    : matchingCount;
  const recordCount = Math.min(
    selectedCount > 0 ? selectedCount : matchingCount,
    configuredLimit,
  );

  if (recordCount === 0) {
    return {
      phase: 'empty_scope',
      recordCount: 0,
      packageScope: '0 records',
      queueStatus: '0 records',
      queueDescription: 'No report records match the current handoff constraints.',
      readinessStatus: 'Nothing ready',
      readinessDescription: 'A package can be prepared after at least one report matches.',
      actionLabel: 'No package to prepare',
      canPrepare: false,
      isBusy: false,
      errorBanner: null,
    };
  }

  const scope = selectedCount > 0
    ? `${pluralizedRecords(recordCount)} selected`
    : `${pluralizedRecords(recordCount)} matching`;
  const queueDescription = selectedCount > 0
    ? 'Only selected report records will be packaged.'
    : 'Every matching report record within the configured cap will be packaged.';

  if (preparing) {
    return {
      phase: 'preparing_package',
      recordCount,
      packageScope: scope,
      queueStatus: scope,
      queueDescription,
      readinessStatus: 'Preparing',
      readinessDescription: 'Preparing export package for download.',
      actionLabel: 'Preparing package…',
      canPrepare: false,
      isBusy: true,
      errorBanner: null,
    };
  }

  if (typeof blockedCount === 'number' && blockedCount > 0) {
    const eligibilityBanner = `${blockedCount} selected ${blockedCount === 1 ? 'record is' : 'records are'} no longer eligible for handoff. Refresh the scope before preparing a package.`;
    return {
      phase: 'eligibility_blocked',
      recordCount,
      packageScope: scope,
      queueStatus: scope,
      queueDescription,
      readinessStatus: 'Blocked',
      readinessDescription: eligibilityBanner,
      actionLabel: 'Refresh scope to prepare',
      canPrepare: false,
      isBusy: false,
      errorBanner: eligibilityBanner,
    };
  }

  if (!hasSelectedContentLayers) {
    return {
      phase: 'no_content_layers',
      recordCount,
      packageScope: scope,
      queueStatus: scope,
      queueDescription,
      readinessStatus: 'Not ready',
      readinessDescription: 'Include at least one package content layer before preparing a handoff package.',
      actionLabel: 'Select package contents',
      canPrepare: false,
      isBusy: false,
      errorBanner: null,
    };
  }

  if (exportFailed) {
    const failureBanner = 'The export package could not be prepared. Adjust the package settings and try again.';
    return {
      phase: 'package_failed',
      recordCount,
      packageScope: scope,
      queueStatus: scope,
      queueDescription,
      readinessStatus: 'Failed',
      readinessDescription: failureBanner,
      actionLabel: 'Prepare package',
      canPrepare: true,
      isBusy: false,
      errorBanner: failureBanner,
    };
  }

  return {
    phase: 'ready',
    recordCount,
    packageScope: scope,
    queueStatus: scope,
    queueDescription,
    readinessStatus: 'Ready',
    readinessDescription: `${pluralizedRecords(recordCount)} will be included when generated.`,
    actionLabel: 'Prepare package',
    canPrepare: true,
    isBusy: false,
    errorBanner: null,
  };
}
