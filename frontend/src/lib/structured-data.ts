export const CANONICAL_AUTHOR_ID = 'https://ricomanifesto.com/#michael-rico';
export const REPOSITORY_URL = 'https://github.com/ricomanifesto/SentrySearch';
export const SENTRYSEARCH_DISAMBIGUATING_DESCRIPTION =
  'Independent open-source cybersecurity threat-intelligence and detection-engineering workspace by Michael Rico at sentrysearch.ricomanifesto.com, distinct from application error, crash, or performance monitoring platforms and unrelated third-party domains.';

export const CANONICAL_AUTHOR_SAME_AS = [
  'https://github.com/ricomanifesto',
  'https://www.linkedin.com/in/ricomanifesto',
  'https://x.com/ricomanifesto',
] as const;

export const CANONICAL_AUTHOR = {
  '@type': 'Person',
  '@id': CANONICAL_AUTHOR_ID,
  name: 'Michael Rico',
  url: 'https://ricomanifesto.com/',
  sameAs: [...CANONICAL_AUTHOR_SAME_AS],
} as const;

export const CANONICAL_PUBLISHER = {
  '@type': 'Organization',
  name: 'Rico Manifesto',
  url: 'https://ricomanifesto.com/',
} as const;

export const ROOT_STRUCTURED_DATA = {
  '@context': 'https://schema.org',
  '@type': 'WebApplication',
  name: 'SentrySearch',
  url: 'https://sentrysearch.ricomanifesto.com/',
  description:
    'SentrySearch turns scattered threat research into source-backed security profiles for malware, attack tools, and targeted technologies, with persistent reports, report-library search, and detection guidance in one workspace.',
  disambiguatingDescription: SENTRYSEARCH_DISAMBIGUATING_DESCRIPTION,
  applicationCategory: 'SecurityApplication',
  operatingSystem: 'Web',
  author: CANONICAL_AUTHOR,
  publisher: CANONICAL_PUBLISHER,
  codeRepository: REPOSITORY_URL,
  sameAs: REPOSITORY_URL,
} as const;

export function buildSandboxStructuredData(params: {
  name: string;
  url: string;
  description: string;
}) {
  return {
    '@context': 'https://schema.org',
    '@type': 'SoftwareApplication',
    name: params.name,
    url: params.url,
    description: params.description,
    disambiguatingDescription: SENTRYSEARCH_DISAMBIGUATING_DESCRIPTION,
    applicationCategory: 'SecurityApplication',
    operatingSystem: 'Web',
    isAccessibleForFree: true,
    isPartOf: {
      '@type': 'WebApplication',
      name: 'SentrySearch',
      url: 'https://sentrysearch.ricomanifesto.com/',
      disambiguatingDescription: SENTRYSEARCH_DISAMBIGUATING_DESCRIPTION,
      sameAs: REPOSITORY_URL,
    },
    author: CANONICAL_AUTHOR,
    publisher: CANONICAL_PUBLISHER,
    codeRepository: REPOSITORY_URL,
    sameAs: REPOSITORY_URL,
  } as const;
}

export function serializeJsonLd(data: Record<string, unknown>): string {
  return JSON.stringify(data)
    .replace(/</g, '\\u003c')
    .replace(/>/g, '\\u003e')
    .replace(/&/g, '\\u0026')
    .replace(/\u2028/g, '\\u2028')
    .replace(/\u2029/g, '\\u2029');
}
