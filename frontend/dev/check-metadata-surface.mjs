import { readFile } from 'node:fs/promises';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { inflateSync } from 'node:zlib';

import { reportSurfaceSuccess } from './surface-reporter.mjs';

const here = dirname(fileURLToPath(import.meta.url));
const layoutPath = resolve(here, '../src/app/layout.tsx');
const samplePagePath = resolve(here, '../src/app/sample/page.tsx');
const sandboxLayoutPath = resolve(here, '../src/app/sandbox/layout.tsx');
const structuredDataPath = resolve(here, '../src/lib/structured-data.ts');
const robotsPath = resolve(here, '../src/app/robots.ts');
const sitemapPath = resolve(here, '../src/app/sitemap.ts');
const socialPreviewPath = resolve(here, '../public/social-preview.png');
const iconSvgPath = resolve(here, '../src/app/icon.svg');
const appleIconPath = resolve(here, '../src/app/apple-icon.png');
const faviconPath = resolve(here, '../src/app/favicon.ico');
const readmePath = resolve(here, '../../README.md');
const securityPolicyPath = resolve(here, '../../SECURITY.md');
const securityTxtPath = resolve(here, '../public/.well-known/security.txt');
const lockupLightPath = resolve(here, '../../docs/assets/logo-lockup-light.png');
const lockupDarkPath = resolve(here, '../../docs/assets/logo-lockup-dark.png');
const [
  layout,
  samplePage,
  sandboxLayout,
  structuredData,
  robots,
  sitemap,
  socialPreviewBuffer,
  iconSvg,
  appleIconBuffer,
  faviconBuffer,
  readme,
  securityPolicy,
  securityTxt,
  lockupLightBuffer,
  lockupDarkBuffer,
] = await Promise.all([
  readFile(layoutPath, 'utf8'),
  readFile(samplePagePath, 'utf8'),
  readFile(sandboxLayoutPath, 'utf8'),
  readFile(structuredDataPath, 'utf8'),
  readFile(robotsPath, 'utf8'),
  readFile(sitemapPath, 'utf8'),
  readFile(socialPreviewPath),
  readFile(iconSvgPath, 'utf8'),
  readFile(appleIconPath),
  readFile(faviconPath),
  readFile(readmePath, 'utf8'),
  readFile(securityPolicyPath, 'utf8'),
  readFile(securityTxtPath, 'utf8'),
  readFile(lockupLightPath),
  readFile(lockupDarkPath),
]);

const PNG_SIGNATURE = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);
const ICO_THREE_FRAME_HEADER = Buffer.from([0x00, 0x00, 0x01, 0x00, 0x03, 0x00]);

function paethPredictor(a, b, c) {
  const p = a + b - c;
  const pa = Math.abs(p - a);
  const pb = Math.abs(p - b);
  const pc = Math.abs(p - c);
  if (pa <= pb && pa <= pc) {
    return a;
  }
  if (pb <= pc) {
    return b;
  }
  return c;
}

function decodePng(buffer) {
  if (buffer.length < 33 || !buffer.subarray(0, 8).equals(PNG_SIGNATURE)) {
    throw new Error('invalid PNG signature');
  }

  let offset = 8;
  let ihdr = null;
  const idatChunks = [];
  let sawIend = false;

  while (offset + 8 <= buffer.length) {
    const length = buffer.readUInt32BE(offset);
    const type = buffer.subarray(offset + 4, offset + 8).toString('ascii');
    const dataStart = offset + 8;
    const dataEnd = dataStart + length;
    const chunkEnd = dataEnd + 4;

    if (chunkEnd > buffer.length) {
      throw new Error(`truncated PNG chunk: ${type}`);
    }

    const chunkData = buffer.subarray(dataStart, dataEnd);
    if (type === 'IHDR') {
      if (ihdr !== null || length !== 13) {
        throw new Error('malformed IHDR chunk');
      }
      ihdr = {
        width: chunkData.readUInt32BE(0),
        height: chunkData.readUInt32BE(4),
        bitDepth: chunkData[8],
        colorType: chunkData[9],
        compressionMethod: chunkData[10],
        filterMethod: chunkData[11],
        interlaceMethod: chunkData[12],
      };
    } else if (type === 'IDAT') {
      idatChunks.push(chunkData);
    } else if (type === 'IEND') {
      sawIend = true;
      break;
    }

    offset = chunkEnd;
  }

  if (!ihdr || !sawIend || idatChunks.length === 0) {
    throw new Error('missing required PNG chunks (IHDR, IDAT, IEND)');
  }

  const channels = ihdr.colorType === 2 ? 3 : ihdr.colorType === 6 ? 4 : null;
  if (
    ihdr.bitDepth !== 8 ||
    channels === null ||
    ihdr.compressionMethod !== 0 ||
    ihdr.filterMethod !== 0 ||
    ihdr.interlaceMethod !== 0
  ) {
    return { ...ihdr, channels, pixels: null };
  }

  const inflated = inflateSync(Buffer.concat(idatChunks));
  const stride = ihdr.width * channels;
  const expectedLength = ihdr.height * (1 + stride);
  if (inflated.length !== expectedLength) {
    throw new Error(`unexpected inflated PNG byte length: ${inflated.length} !== ${expectedLength}`);
  }

  const pixels = new Uint8Array(ihdr.height * stride);
  for (let y = 0; y < ihdr.height; y += 1) {
    const rawRowStart = y * (1 + stride);
    const filterType = inflated[rawRowStart];
    const rowStart = y * stride;
    const prevRowStart = (y - 1) * stride;

    for (let i = 0; i < stride; i += 1) {
      const rawByte = inflated[rawRowStart + 1 + i];
      const left = i >= channels ? pixels[rowStart + i - channels] : 0;
      const up = y > 0 ? pixels[prevRowStart + i] : 0;
      const upLeft = y > 0 && i >= channels ? pixels[prevRowStart + i - channels] : 0;

      let value;
      if (filterType === 0) {
        value = rawByte;
      } else if (filterType === 1) {
        value = (rawByte + left) & 0xff;
      } else if (filterType === 2) {
        value = (rawByte + up) & 0xff;
      } else if (filterType === 3) {
        value = (rawByte + ((left + up) >> 1)) & 0xff;
      } else if (filterType === 4) {
        value = (rawByte + paethPredictor(left, up, upLeft)) & 0xff;
      } else {
        throw new Error(`unsupported PNG scanline filter type: ${filterType}`);
      }

      pixels[rowStart + i] = value;
    }
  }

  return { ...ihdr, channels, pixels };
}

function getPixel(png, x, y) {
  const index = (y * png.width + x) * png.channels;
  return {
    r: png.pixels[index],
    g: png.pixels[index + 1],
    b: png.pixels[index + 2],
  };
}

function averageRegion(png, x0, x1, y0, y1) {
  let sumR = 0;
  let sumG = 0;
  let sumB = 0;
  let count = 0;
  for (let y = y0; y <= y1; y += 1) {
    for (let x = x0; x <= x1; x += 1) {
      const pixel = getPixel(png, x, y);
      sumR += pixel.r;
      sumG += pixel.g;
      sumB += pixel.b;
      count += 1;
    }
  }
  return {
    r: sumR / count,
    g: sumG / count,
    b: sumB / count,
  };
}

function meanHorizontalLuminanceVariance(png, x0, x1, y0, y1) {
  let totalVariance = 0;
  let rowCount = 0;
  const width = x1 - x0 + 1;

  for (let y = y0; y <= y1; y += 1) {
    let sum = 0;
    let sumSq = 0;
    for (let x = x0; x <= x1; x += 1) {
      const pixel = getPixel(png, x, y);
      const lum = 0.2126 * pixel.r + 0.7152 * pixel.g + 0.0722 * pixel.b;
      sum += lum;
      sumSq += lum * lum;
    }
    const mean = sum / width;
    totalVariance += Math.max(0, sumSq / width - mean * mean);
    rowCount += 1;
  }

  return totalVariance / rowCount;
}

function tryDecodePng(buffer) {
  try {
    return { parsed: decodePng(buffer), error: null };
  } catch (error) {
    return { parsed: null, error: error instanceof Error ? error.message : String(error) };
  }
}

function isValidLockupPng(decoded) {
  return (
    decoded.error === null &&
    decoded.parsed !== null &&
    decoded.parsed.pixels !== null &&
    decoded.parsed.width === 880 &&
    decoded.parsed.height === 176 &&
    decoded.parsed.bitDepth === 8 &&
    decoded.parsed.colorType === 6 &&
    decoded.parsed.interlaceMethod === 0
  );
}

const SECURITY_TXT_EXPIRES_MIN_MS = Date.parse('2027-01-01T00:00:00.000Z');
const SECURITY_TXT_EXPIRES_MAX_MS = Date.parse('2027-12-30T23:59:59.999Z');
const ALLOWED_SECURITY_RICOMANIFESTO_HOSTS = new Set([
  'sentrysearch.ricomanifesto.com',
  'ricomanifesto.com',
]);

function hasOnlyAllowedSecurityEndpoints(content) {
  const hostMatches = content.match(/\b(?:[a-z0-9-]+\.)*ricomanifesto\.com\b/gi) ?? [];
  const hostsOk = hostMatches.every((host) =>
    ALLOWED_SECURITY_RICOMANIFESTO_HOSTS.has(host.toLowerCase()),
  );
  const emailMatches = content.match(/[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/g) ?? [];
  const emailsOk =
    emailMatches.length > 0 &&
    emailMatches.every((email) => email.toLowerCase() === 'security@ricomanifesto.com');
  const githubMatches = content.match(/https:\/\/github\.com\/[^\s)\]>]+/g) ?? [];
  const githubOk =
    githubMatches.length > 0 &&
    githubMatches.every((url) => url.startsWith('https://github.com/ricomanifesto/SentrySearch/'));
  return hostsOk && emailsOk && githubOk;
}

function parseSecurityTxt(content) {
  if (!content.endsWith('\n') || content.includes('\r')) {
    return null;
  }

  const directives = new Map();
  for (const line of content.slice(0, -1).split('\n')) {
    if (line.length === 0 || line.startsWith('#')) {
      continue;
    }
    const separator = line.indexOf(': ');
    if (separator <= 0) {
      return null;
    }
    const key = line.slice(0, separator);
    const value = line.slice(separator + 2);
    if (!/^[A-Za-z-]+$/.test(key) || value.length === 0 || value.trim() !== value) {
      return null;
    }
    const existing = directives.get(key) ?? [];
    existing.push(value);
    directives.set(key, existing);
  }
  return directives;
}

function isBoundedUtcSecurityTxtExpires(value) {
  const match = /^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})(?:\.(\d{3}))?Z$/.exec(value);
  if (!match) {
    return false;
  }
  const normalized = `${match[1]}.${match[2] ?? '000'}Z`;
  const parsedMs = Date.parse(normalized);
  if (Number.isNaN(parsedMs) || new Date(parsedMs).toISOString() !== normalized) {
    return false;
  }
  return parsedMs >= SECURITY_TXT_EXPIRES_MIN_MS && parsedMs <= SECURITY_TXT_EXPIRES_MAX_MS;
}

const parsedSecurityTxt = parseSecurityTxt(securityTxt);

const { parsed: parsedSocialPreview, error: socialPreviewDecodeError } =
  tryDecodePng(socialPreviewBuffer);
const { parsed: parsedAppleIcon, error: appleIconDecodeError } = tryDecodePng(appleIconBuffer);
const decodedLockupLight = tryDecodePng(lockupLightBuffer);
const decodedLockupDark = tryDecodePng(lockupDarkBuffer);

const expectations = [
  {
    name: 'uses the live application URL as metadata base',
    source: layout,
    pattern: /metadataBase:\s*new URL\("https:\/\/sentrysearch\.ricomanifesto\.com"\)/,
  },
  {
    name: 'uses the live application URL as canonical',
    source: layout,
    pattern: /alternates:\s*\{[\s\S]*canonical:\s*"https:\/\/sentrysearch\.ricomanifesto\.com\/"[\s\S]*\}/,
  },
  {
    name: 'uses the live application URL in Open Graph metadata',
    source: layout,
    pattern: /openGraph:\s*\{[\s\S]*url:\s*"https:\/\/sentrysearch\.ricomanifesto\.com\/"[\s\S]*\}/,
  },
  {
    name: 'links metadata authorship to Michael Rico',
    source: layout,
    pattern: /authors:\s*\[\{\s*name:\s*"Michael Rico",\s*url:\s*"https:\/\/ricomanifesto\.com\/"\s*\}\]/,
  },
  {
    name: 'uses the evidence-backed public project description',
    source: layout,
    pattern: /description:\s*"SentrySearch turns scattered threat research into source-backed security profiles for malware, attack tools, and targeted technologies, with persistent reports, report-library search, and detection guidance in one workspace\."/,
  },
  {
    name: 'removes the incorrect unhyphenated hostname',
    source: `${layout}\n${samplePage}\n${sandboxLayout}\n${structuredData}\n${robots}\n${sitemap}`,
    absentPattern: /https:\/\/sentrysearch\.vercel\.app/,
  },
  {
    name: 'publishes page-local sample title and description distinct from the homepage',
    source: samplePage,
    pattern: /const SAMPLE_METADATA_TITLE =\s*['"]Cobalt Strike Sample Threat Intelligence Report \| SentrySearch['"];[\s\S]*const SAMPLE_METADATA_DESCRIPTION =\s*['"]Abridged public sample threat intelligence report for Cobalt Strike \(ATT&CK S0154\) with inline source citations, detection guidance, and mitigations\.['"];[\s\S]*export const metadata:\s*Metadata\s*=\s*\{[\s\S]*title:\s*SAMPLE_METADATA_TITLE,[\s\S]*description:\s*SAMPLE_METADATA_DESCRIPTION,/,
  },
  {
    name: 'sets an absolute self-canonical URL and text/markdown alternate on /sample',
    source: samplePage,
    pattern: /alternates:\s*\{[\s\S]*canonical:\s*['"]https:\/\/sentrysearch\.ricomanifesto\.com\/sample['"][\s\S]*types:\s*\{[\s\S]*['"]text\/markdown['"]:\s*['"]https:\/\/sentrysearch\.ricomanifesto\.com\/sample\.md['"][\s\S]*\}[\s\S]*\}/,
  },
  {
    name: 'sets matching Open Graph metadata on /sample while preserving social preview assets',
    source: samplePage,
    pattern: /openGraph:\s*\{[\s\S]*type:\s*['"]website['"][\s\S]*locale:\s*['"]en_US['"][\s\S]*url:\s*['"]https:\/\/sentrysearch\.ricomanifesto\.com\/sample['"][\s\S]*title:\s*SAMPLE_METADATA_TITLE[\s\S]*description:\s*SAMPLE_METADATA_DESCRIPTION[\s\S]*siteName:\s*['"]SentrySearch['"][\s\S]*images:\s*\[[\s\S]*url:\s*['"]\/social-preview\.png['"][\s\S]*width:\s*1280[\s\S]*height:\s*640[\s\S]*alt:\s*['"]SentrySearch['"][\s\S]*\][\s\S]*\}/,
  },
  {
    name: 'aligns Twitter card title and description on /sample while preserving card asset',
    source: samplePage,
    pattern: /twitter:\s*\{[\s\S]*card:\s*['"]summary_large_image['"][\s\S]*title:\s*SAMPLE_METADATA_TITLE[\s\S]*description:\s*SAMPLE_METADATA_DESCRIPTION[\s\S]*images:\s*\[\s*['"]\/social-preview\.png['"]\s*\][\s\S]*\}/,
  },
  {
    name: 'publishes route-local /sandbox title and description distinct from the homepage',
    source: sandboxLayout,
    pattern: /const SANDBOX_CANONICAL_URL =\s*['"]https:\/\/sentrysearch\.ricomanifesto\.com\/sandbox['"];[\s\S]*const SANDBOX_METADATA_TITLE =\s*['"]Threat Review & Handoff Sandbox \| SentrySearch['"];[\s\S]*const SANDBOX_METADATA_DESCRIPTION =\s*['"][^'"]*IndexedDB[^'"]*comparison[^'"]*analyst dispositions[^'"]*fail-closed[^'"]*['"];[\s\S]*export const metadata:\s*Metadata\s*=\s*\{[\s\S]*title:\s*SANDBOX_METADATA_TITLE,[\s\S]*description:\s*SANDBOX_METADATA_DESCRIPTION,/,
  },
  {
    name: 'sets an absolute self-canonical URL on /sandbox',
    source: sandboxLayout,
    pattern: /alternates:\s*\{[\s\S]*canonical:\s*SANDBOX_CANONICAL_URL[\s\S]*\}/,
  },
  {
    name: 'sets matching Open Graph metadata on /sandbox while preserving social preview assets',
    source: sandboxLayout,
    pattern: /openGraph:\s*\{[\s\S]*type:\s*['"]website['"][\s\S]*locale:\s*['"]en_US['"][\s\S]*url:\s*SANDBOX_CANONICAL_URL[\s\S]*title:\s*SANDBOX_METADATA_TITLE[\s\S]*description:\s*SANDBOX_METADATA_DESCRIPTION[\s\S]*siteName:\s*['"]SentrySearch['"][\s\S]*images:\s*\[[\s\S]*url:\s*['"]\/social-preview\.png['"][\s\S]*width:\s*1280[\s\S]*height:\s*640[\s\S]*alt:\s*['"]SentrySearch['"][\s\S]*\][\s\S]*\}/,
  },
  {
    name: 'aligns Twitter card title and description on /sandbox while preserving card asset',
    source: sandboxLayout,
    pattern: /twitter:\s*\{[\s\S]*card:\s*['"]summary_large_image['"][\s\S]*title:\s*SANDBOX_METADATA_TITLE[\s\S]*description:\s*SANDBOX_METADATA_DESCRIPTION[\s\S]*images:\s*\[\s*['"]\/social-preview\.png['"]\s*\][\s\S]*\}/,
  },
  {
    name: 'publishes SoftwareApplication structured data with canonical authorship and repository on /sandbox',
    source: `${sandboxLayout}\n${structuredData}`,
    pattern: /buildSandboxStructuredData\(\{[\s\S]*name:\s*SANDBOX_METADATA_TITLE[\s\S]*url:\s*SANDBOX_CANONICAL_URL[\s\S]*description:\s*SANDBOX_METADATA_DESCRIPTION[\s\S]*\}\);[\s\S]*type="application\/ld\+json"[\s\S]*serializeJsonLd\(sandboxStructuredData\)[\s\S]*['"]@type['"]:\s*['"]SoftwareApplication['"][\s\S]*disambiguatingDescription:\s*SENTRYSEARCH_DISAMBIGUATING_DESCRIPTION[\s\S]*isPartOf:\s*\{[\s\S]*disambiguatingDescription:\s*SENTRYSEARCH_DISAMBIGUATING_DESCRIPTION[\s\S]*sameAs:\s*REPOSITORY_URL[\s\S]*\}[\s\S]*author:\s*CANONICAL_AUTHOR[\s\S]*publisher:\s*CANONICAL_PUBLISHER[\s\S]*codeRepository:\s*REPOSITORY_URL[\s\S]*sameAs:\s*REPOSITORY_URL/,
  },
  {
    name: 'publishes WebApplication structured data from root layout via safe JSON-LD serialization',
    source: `${layout}\n${structuredData}`,
    pattern: /type="application\/ld\+json"[\s\S]*serializeJsonLd\(ROOT_STRUCTURED_DATA\)[\s\S]*export const ROOT_STRUCTURED_DATA = \{[\s\S]*['"]@type['"]:\s*['"]WebApplication['"][\s\S]*disambiguatingDescription:\s*SENTRYSEARCH_DISAMBIGUATING_DESCRIPTION[\s\S]*author:\s*CANONICAL_AUTHOR[\s\S]*publisher:\s*CANONICAL_PUBLISHER[\s\S]*codeRepository:\s*REPOSITORY_URL[\s\S]*sameAs:\s*REPOSITORY_URL/,
  },
  {
    name: 'exports SENTRYSEARCH_DISAMBIGUATING_DESCRIPTION distinguishing cybersecurity threat intelligence from error/crash monitoring',
    source: structuredData,
    pattern: /export const SENTRYSEARCH_DISAMBIGUATING_DESCRIPTION =\s*['"]Independent open-source cybersecurity threat-intelligence and detection-engineering workspace by Michael Rico at sentrysearch\.ricomanifesto\.com, distinct from application error, crash, or performance monitoring platforms and unrelated third-party domains\.['"];/,
  },
  {
    name: 'binds structured data authorship to canonical Michael Rico @id and profile sameAs links',
    source: structuredData,
    pattern: /export const CANONICAL_AUTHOR_ID = ['"]https:\/\/ricomanifesto\.com\/#michael-rico['"];[\s\S]*export const CANONICAL_AUTHOR_SAME_AS = \[[\s\S]*['"]https:\/\/github\.com\/ricomanifesto['"][\s\S]*['"]https:\/\/www\.linkedin\.com\/in\/ricomanifesto['"][\s\S]*['"]https:\/\/x\.com\/ricomanifesto['"][\s\S]*\][\s\S]*export const CANONICAL_AUTHOR = \{[\s\S]*['"]@type['"]:\s*['"]Person['"][\s\S]*['"]@id['"]:\s*CANONICAL_AUTHOR_ID[\s\S]*name:\s*['"]Michael Rico['"][\s\S]*url:\s*['"]https:\/\/ricomanifesto\.com\/['"][\s\S]*sameAs:/,
  },
  {
    name: 'declares the canonical GitHub repository URL and safe JSON-LD serializer',
    source: structuredData,
    pattern: /export const REPOSITORY_URL = ['"]https:\/\/github\.com\/ricomanifesto\/SentrySearch['"];[\s\S]*export function serializeJsonLd[\s\S]*\\u003c[\s\S]*\\u003e[\s\S]*\\u0026/,
  },
  {
    name: 'serves an origin-level crawler policy',
    source: robots,
    pattern: /sitemap:\s*['"]https:\/\/sentrysearch\.ricomanifesto\.com\/sitemap\.xml['"]/,
  },
  {
    name: 'allows the public sample and sandbox routes',
    source: robots,
    pattern: /allow:\s*\[['"]\/['"],\s*['"]\/sample['"],\s*['"]\/sandbox['"]\]/,
  },
  {
    name: 'keeps authenticated application routes out of crawler access',
    source: robots,
    pattern: /disallow:\s*\[[\s\S]*['"]\/admin['"][\s\S]*['"]\/auth['"][\s\S]*['"]\/dashboard['"][\s\S]*['"]\/export['"][\s\S]*['"]\/generate['"][\s\S]*['"]\/reports['"][\s\S]*['"]\/search['"][\s\S]*['"]\/settings['"][\s\S]*\]/,
  },
  {
    name: 'includes the public landing page in the sitemap',
    source: sitemap,
    pattern: /url:\s*['"]https:\/\/sentrysearch\.ricomanifesto\.com\/['"]/,
  },
  {
    name: 'includes the public sample in the sitemap',
    source: sitemap,
    pattern: /url:\s*['"]https:\/\/sentrysearch\.ricomanifesto\.com\/sample['"]/,
  },
  {
    name: 'includes the public sandbox in the sitemap',
    source: sitemap,
    pattern: /url:\s*['"]https:\/\/sentrysearch\.ricomanifesto\.com\/sandbox['"]/,
  },
  {
    name: 'ships a valid 1280x640 8-bit non-interlaced RGB/RGBA social preview PNG within size bounds',
    check: () =>
      socialPreviewDecodeError === null &&
      parsedSocialPreview !== null &&
      parsedSocialPreview.pixels !== null &&
      parsedSocialPreview.width === 1280 &&
      parsedSocialPreview.height === 640 &&
      parsedSocialPreview.bitDepth === 8 &&
      (parsedSocialPreview.colorType === 2 || parsedSocialPreview.colorType === 6) &&
      parsedSocialPreview.interlaceMethod === 0 &&
      socialPreviewBuffer.length >= 20_000 &&
      socialPreviewBuffer.length <= 900_000,
  },
  {
    name: 'renders a light neutral editorial background in the social preview',
    check: () => {
      if (!parsedSocialPreview?.pixels) {
        return false;
      }
      const editorialPixel = getPixel(parsedSocialPreview, 64, 40);
      return editorialPixel.r > 240 && editorialPixel.g > 240 && editorialPixel.b > 240;
    },
  },
  {
    name: 'renders the upper specimen plate region in the deep slate-cobalt range',
    check: () => {
      if (!parsedSocialPreview?.pixels) {
        return false;
      }
      const upper = averageRegion(parsedSocialPreview, 900, 1120, 95, 125);
      return upper.b > upper.r + 20 && upper.r < 95;
    },
  },
  {
    name: 'renders the lower specimen plate region in the warm ochre-sand range',
    check: () => {
      if (!parsedSocialPreview?.pixels) {
        return false;
      }
      const lower = averageRegion(parsedSocialPreview, 900, 1120, 530, 555);
      return lower.r > lower.b + 45 && lower.r > 140;
    },
  },
  {
    name: 'includes mezzotint grain variance across the midtone specimen plate band',
    check: () => {
      if (!parsedSocialPreview?.pixels) {
        return false;
      }
      const leftBandVariance = meanHorizontalLuminanceVariance(
        parsedSocialPreview,
        832,
        860,
        240,
        400,
      );
      const rightBandVariance = meanHorizontalLuminanceVariance(
        parsedSocialPreview,
        1156,
        1188,
        240,
        400,
      );
      return leftBandVariance > 15 && rightBandVariance > 15;
    },
  },
  {
    name: 'ships the editorial reticle-lens vector mark in icon.svg with the canonical palette',
    check: () =>
      iconSvg.includes('data-mark="editorial-reticle-lens"') &&
      iconSvg.includes('#11151b') &&
      iconSvg.includes('#f1eee7') &&
      iconSvg.includes('#8db7df'),
  },
  {
    name: 'removes legacy red shield palette values from icon.svg',
    source: iconSvg,
    absentPattern: /#ef4444|#991b1b/i,
  },
  {
    name: 'ships a valid 180x180 8-bit RGB apple-icon.png',
    check: () =>
      appleIconDecodeError === null &&
      parsedAppleIcon !== null &&
      parsedAppleIcon.pixels !== null &&
      parsedAppleIcon.width === 180 &&
      parsedAppleIcon.height === 180 &&
      parsedAppleIcon.bitDepth === 8 &&
      parsedAppleIcon.colorType === 2 &&
      parsedAppleIcon.interlaceMethod === 0,
  },
  {
    name: 'ships a 3-frame multi-resolution favicon.ico',
    check: () =>
      faviconBuffer.length >= ICO_THREE_FRAME_HEADER.length &&
      faviconBuffer.subarray(0, ICO_THREE_FRAME_HEADER.length).equals(ICO_THREE_FRAME_HEADER),
  },
  {
    name: 'renders light and dark README brand lockups at width 440',
    source: readme,
    pattern:
      /<source\s+media="\(prefers-color-scheme:\s*dark\)"\s+srcset="docs\/assets\/logo-lockup-dark\.png"\s*\/?>[\s\S]*<img\s+src="docs\/assets\/logo-lockup-light\.png"\s+alt="SentrySearch"\s+width="440"\s*\/?>/,
  },
  {
    name: 'links homepage, /sandbox, and /sample from README.md',
    check: () =>
      readme.includes('(https://sentrysearch.ricomanifesto.com/)') &&
      readme.includes('(https://sentrysearch.ricomanifesto.com/sandbox)') &&
      readme.includes('(https://sentrysearch.ricomanifesto.com/sample)'),
  },
  {
    name: 'ships a valid 880x176 8-bit non-interlaced RGBA light README lockup PNG',
    check: () => isValidLockupPng(decodedLockupLight),
  },
  {
    name: 'ships a valid 880x176 8-bit non-interlaced RGBA dark README lockup PNG',
    check: () => isValidLockupPng(decodedLockupDark),
  },
  {
    name: 'publishes SECURITY.md with canonical sections, private channels, safe-testing scope, and Issues link',
    check: () =>
      securityPolicy.includes('# Security Policy') &&
      securityPolicy.includes('## Reporting a Vulnerability') &&
      securityPolicy.includes('## Scope') &&
      securityPolicy.includes('## What to Expect') &&
      securityPolicy.includes('mailto:security@ricomanifesto.com') &&
      securityPolicy.includes(
        'https://github.com/ricomanifesto/SentrySearch/security/advisories/new',
      ) &&
      securityPolicy.includes('/sandbox') &&
      securityPolicy.includes('https://github.com/ricomanifesto/SentrySearch/issues'),
  },
  {
    name: 'forbids personal Gmail addresses and disabled Discussions links in SECURITY.md',
    source: securityPolicy,
    absentPattern: /@gmail\.com|\/discussions\b/i,
  },
  {
    name: 'restricts SECURITY.md hosts, emails, and GitHub links to the SentrySearch public allowlist',
    check: () => hasOnlyAllowedSecurityEndpoints(securityPolicy),
  },
  {
    name: 'ships RFC 9116 /.well-known/security.txt with canonical contacts, policy, and bounded UTC Expires',
    check: () => {
      if (parsedSecurityTxt === null) {
        return false;
      }
      const contacts = parsedSecurityTxt.get('Contact') ?? [];
      const expires = parsedSecurityTxt.get('Expires') ?? [];
      const languages = parsedSecurityTxt.get('Preferred-Languages') ?? [];
      const canonical = parsedSecurityTxt.get('Canonical') ?? [];
      const policy = parsedSecurityTxt.get('Policy') ?? [];
      return (
        contacts.length === 2 &&
        contacts.includes('mailto:security@ricomanifesto.com') &&
        contacts.includes(
          'https://github.com/ricomanifesto/SentrySearch/security/advisories/new',
        ) &&
        expires.length === 1 &&
        isBoundedUtcSecurityTxtExpires(expires[0]) &&
        languages.length === 1 &&
        languages[0] === 'en' &&
        canonical.length === 1 &&
        canonical[0] === 'https://sentrysearch.ricomanifesto.com/.well-known/security.txt' &&
        policy.length === 1 &&
        policy[0] === 'https://github.com/ricomanifesto/SentrySearch/blob/main/SECURITY.md'
      );
    },
  },
  {
    name: 'forbids personal Gmail addresses and disabled Discussions links in /.well-known/security.txt',
    source: securityTxt,
    absentPattern: /@gmail\.com|\/discussions\b/i,
  },
  {
    name: 'restricts /.well-known/security.txt hosts, emails, and GitHub links to the SentrySearch public allowlist',
    check: () => hasOnlyAllowedSecurityEndpoints(securityTxt),
  },
  {
    name: 'keeps /.well-known paths allowed in robots.ts',
    source: robots,
    absentPattern: /['"]\/\.well-known/i,
  },
];

const failures = expectations.filter(({ source, pattern, absentPattern, check }) => {
  if (typeof check === 'function') {
    return !check();
  }
  if (pattern && !pattern.test(source)) {
    return true;
  }
  return Boolean(absentPattern && absentPattern.test(source));
});

if (failures.length > 0) {
  console.error('Metadata surface contract check failed:');
  for (const failure of failures) {
    console.error(`- ${failure.name}`);
  }
  if (socialPreviewDecodeError) {
    console.error(`  (social-preview.png decode error: ${socialPreviewDecodeError})`);
  }
  if (appleIconDecodeError) {
    console.error(`  (apple-icon.png decode error: ${appleIconDecodeError})`);
  }
  if (decodedLockupLight.error) {
    console.error(`  (logo-lockup-light.png decode error: ${decodedLockupLight.error})`);
  }
  if (decodedLockupDark.error) {
    console.error(`  (logo-lockup-dark.png decode error: ${decodedLockupDark.error})`);
  }
  process.exit(1);
}

reportSurfaceSuccess('Metadata', expectations.length);
