import type { NextConfig } from 'next';

const LLMS_TXT_LINK =
  '</llms.txt>; rel="alternate"; type="text/plain"; title="LLM Context Index"';
const SAMPLE_MARKDOWN_LINK =
  '</sample.md>; rel="alternate"; type="text/markdown"; title="Public Sample Report (Markdown)"';

const nextConfig: NextConfig = {
  async headers() {
    return [
      {
        source: '/',
        headers: [
          {
            key: 'Link',
            value: LLMS_TXT_LINK,
          },
        ],
      },
      {
        source: '/sandbox',
        headers: [
          {
            key: 'Link',
            value: LLMS_TXT_LINK,
          },
        ],
      },
      {
        source: '/sample',
        headers: [
          {
            key: 'Link',
            value: `${SAMPLE_MARKDOWN_LINK}, ${LLMS_TXT_LINK}`,
          },
        ],
      },
    ];
  },
};

export default nextConfig;
