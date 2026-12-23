import type { Metadata } from 'next';
import type { ReactNode } from 'react';

const SANDBOX_CANONICAL_URL = 'https://sentrysearch.ricomanifesto.com/sandbox';
const SANDBOX_METADATA_TITLE =
  'Threat Review & Handoff Sandbox | SentrySearch';
const SANDBOX_METADATA_DESCRIPTION =
  'Zero-account browser-local IndexedDB threat profile triage sandbox with multi-report tabular comparison, vintage-bound analyst dispositions, and fail-closed evidence and export gates.';

export const metadata: Metadata = {
  title: SANDBOX_METADATA_TITLE,
  description: SANDBOX_METADATA_DESCRIPTION,
  alternates: {
    canonical: SANDBOX_CANONICAL_URL,
  },
  openGraph: {
    type: 'website',
    locale: 'en_US',
    url: SANDBOX_CANONICAL_URL,
    title: SANDBOX_METADATA_TITLE,
    description: SANDBOX_METADATA_DESCRIPTION,
    siteName: 'SentrySearch',
    images: [
      {
        url: '/social-preview.png',
        width: 1280,
        height: 640,
        alt: 'SentrySearch',
      },
    ],
  },
  twitter: {
    card: 'summary_large_image',
    title: SANDBOX_METADATA_TITLE,
    description: SANDBOX_METADATA_DESCRIPTION,
    images: ['/social-preview.png'],
  },
};

const sandboxStructuredData = {
  '@context': 'https://schema.org',
  '@type': 'SoftwareApplication',
  name: SANDBOX_METADATA_TITLE,
  url: SANDBOX_CANONICAL_URL,
  description: SANDBOX_METADATA_DESCRIPTION,
  applicationCategory: 'SecurityApplication',
  operatingSystem: 'Web',
  isAccessibleForFree: true,
  isPartOf: {
    '@type': 'WebApplication',
    name: 'SentrySearch',
    url: 'https://sentrysearch.ricomanifesto.com/',
  },
  author: {
    '@type': 'Person',
    name: 'Michael Rico',
    url: 'https://ricomanifesto.com/',
  },
  publisher: {
    '@type': 'Organization',
    name: 'Rico Manifesto',
    url: 'https://ricomanifesto.com/',
  },
  codeRepository: 'https://github.com/ricomanifesto/SentrySearch',
};

export default function SandboxLayout({
  children,
}: Readonly<{
  children: ReactNode;
}>) {
  return (
    <>
      <script
        type="application/ld+json"
        dangerouslySetInnerHTML={{
          __html: JSON.stringify(sandboxStructuredData).replace(/</g, '\\u003c'),
        }}
      />
      {children}
    </>
  );
}
