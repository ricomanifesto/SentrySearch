import { buildSampleReportMarkdown, SITE_ORIGIN } from '../../lib/public-context';

export const dynamic = 'force-static';

export async function GET(): Promise<Response> {
  return new Response(buildSampleReportMarkdown(), {
    status: 200,
    headers: {
      'Content-Type': 'text/markdown; charset=utf-8',
      'Cache-Control': 'public, max-age=3600, stale-while-revalidate=86400',
      Link: `<${SITE_ORIGIN}/sample>; rel="canonical"`,
    },
  });
}
