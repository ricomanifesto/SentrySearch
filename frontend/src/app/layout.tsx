import type { Metadata } from "next";
import { Inter, Newsreader } from "next/font/google";
import "./globals.css";
import { Providers } from "@/lib/providers";
import { Navigation } from "@/components/layout/Navigation";

const inter = Inter({
  subsets: ["latin"],
  variable: "--font-inter",
  display: "swap",
});

const newsreader = Newsreader({
  subsets: ["latin"],
  variable: "--font-newsreader",
  display: "swap",
  axes: ["opsz"],
});

export const metadata: Metadata = {
  metadataBase: new URL("https://sentrysearch.ricomanifesto.com"),
  title: "SentrySearch | Threat Intelligence Research Workspace",
  description: "SentrySearch turns scattered threat research into source-backed security profiles for malware, attack tools, and targeted technologies, with persistent reports, report-library search, and detection guidance in one workspace.",
  keywords: ["threat intelligence", "cybersecurity", "AI", "malware analysis", "security research"],
  authors: [{ name: "Michael Rico", url: "https://ricomanifesto.com/" }],
  creator: "Michael Rico",
  publisher: "Rico Manifesto",
  alternates: {
    canonical: "https://sentrysearch.ricomanifesto.com/",
  },
  robots: {
    index: true,
    follow: true,
  },
  openGraph: {
    type: "website",
    locale: "en_US",
    url: "https://sentrysearch.ricomanifesto.com/",
    title: "SentrySearch | Threat Intelligence Research Workspace",
    description: "SentrySearch turns scattered threat research into source-backed security profiles, persistent reports, report-library search, and detection guidance.",
    siteName: "SentrySearch",
    images: [
      {
        url: "/social-preview.png",
        width: 1280,
        height: 640,
        alt: "SentrySearch",
      },
    ],
  },
  twitter: {
    card: "summary_large_image",
    title: "SentrySearch | Threat Intelligence Research Workspace",
    description: "SentrySearch turns scattered threat research into source-backed security profiles, persistent reports, report-library search, and detection guidance.",
    images: ["/social-preview.png"],
  },
};

const structuredData = {
  "@context": "https://schema.org",
  "@type": "WebApplication",
  name: "SentrySearch",
  url: "https://sentrysearch.ricomanifesto.com/",
  description:
    "SentrySearch turns scattered threat research into source-backed security profiles for malware, attack tools, and targeted technologies, with persistent reports, report-library search, and detection guidance in one workspace.",
  applicationCategory: "SecurityApplication",
  operatingSystem: "Web",
  author: {
    "@type": "Person",
    name: "Michael Rico",
    url: "https://ricomanifesto.com/",
  },
  publisher: {
    "@type": "Organization",
    name: "Rico Manifesto",
    url: "https://ricomanifesto.com/",
  },
  codeRepository: "https://github.com/ricomanifesto/SentrySearch",
};

const themeScript = `(function(){try{var t=localStorage.getItem('theme');var d=t?t==='dark':window.matchMedia('(prefers-color-scheme: dark)').matches;if(d)document.documentElement.classList.add('dark');}catch(e){}})();`;

export default function RootLayout({
  children,
}: Readonly<{
  children: React.ReactNode;
}>) {
  return (
    <html lang="en" className={`${inter.variable} ${newsreader.variable} h-full`} suppressHydrationWarning>
      <head>
        <script
          type="application/ld+json"
          dangerouslySetInnerHTML={{
            __html: JSON.stringify(structuredData).replace(/</g, "\\u003c"),
          }}
        />
      </head>
      <body className="font-sans antialiased h-full bg-[var(--surface-0)] text-[var(--text-primary)]">
        <script dangerouslySetInnerHTML={{ __html: themeScript }} />
        <a
          href="#main-content"
          className="skip-link sr-only focus:not-sr-only focus:fixed focus:left-4 focus:top-3 focus:z-50 focus:rounded-md focus:bg-[var(--surface-1)] focus:px-3.5 focus:py-2 focus:text-sm focus:font-medium focus:text-[var(--text-primary)] focus:ring-2 focus:ring-[var(--accent-warm)]"
        >
          Skip to main content
        </a>
        <Providers>
          <div className="flex min-h-full flex-col">
            <Navigation />
            <main id="main-content" tabIndex={-1} className="flex-1 focus:outline-none">
              {children}
            </main>
          </div>
        </Providers>
      </body>
    </html>
  );
}
