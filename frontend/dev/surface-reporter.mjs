export function reportSurfaceSuccess(surface, expectationCount) {
  process.stdout.write(`${surface} surface contract check passed (${expectationCount} expectations).\n`);
}
