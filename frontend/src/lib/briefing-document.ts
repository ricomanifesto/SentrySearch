import { briefingDate, type LibraryBriefing } from './library-briefing';
import { claimLabels } from './report-briefing';
import { getSafeExternalUrl } from '../components/report/report-links';

export type BriefingFormat = 'slides' | 'executive';

// Everything from a report is text or a validated external URL. The standalone
// deck uses only fixed controls and never serializes the source report.
function escapeText(text: string) {
  return text
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;')
    .replaceAll("'", '&#39;');
}

const styles = `
*{box-sizing:border-box}body{margin:auto;background:#f4f5f7;color:#172335;font:1.1rem/1.5 system-ui,sans-serif;overflow-wrap:anywhere}
main{background:white;margin:auto;max-width:76rem;padding:5%}
header,.label,nav,.source{font:600 .92em/1.5 system-ui,sans-serif}
header,nav{display:flex;justify-content:space-between;align-items:center;gap:.6em;flex-wrap:wrap}
header{border-top:5px solid #164ca4;padding-top:1em;color:#334660}
h1,h2{font-family:Georgia,serif;line-height:1.15;margin:.5em 0}
h1{font-size:2.1em}h2{font-size:1.4em}section{padding:1.25em 0;border-bottom:1px solid #a1acbb}
.basis{padding:.45em .75em;background:#eef4ff;border-left:4px solid #164ca4;color:#14335f}.label,a{color:#174c99}.label{letter-spacing:.08em;text-transform:uppercase}
h2,blockquote{white-space:pre-wrap}
p,blockquote{margin:.55em 0}blockquote{padding-left:1em;border-left:3px solid #a6bbd9}
small,code{display:block;font-size:.78em;color:#334660}
nav{max-width:76rem;margin:auto;padding:1em;background:#172335;color:white}
button{min-height:44px;background:white;color:#172335;font:inherit;border:0;border-radius:4px;padding:0 1em}
button:disabled{opacity:.6}button:focus-visible{outline:3px solid #ffc354;outline-offset:3px}
@media screen{.slides{font-size:clamp(1rem,1.8vw,1.7rem)}.slides main{min-height:80vh}.slides section{border:0}}
@media print{body{font-size:11pt;background:white}main{max-width:none;padding:0}
nav{display:none}section,section[hidden]{display:block;break-inside:avoid}
.slides{font-size:14pt}.slides section{break-after:page;border:0}.slides section:last-child{break-after:auto}
.slides section:first-of-type{break-before:auto}a{color:inherit}}
`;

const controls = `
const pages = Array.from(document.querySelectorAll('section'));
const [back, next, printDeck] = document.querySelectorAll('button');
let current = 0;
function show(index, focus = true) {
  current = Math.max(0, Math.min(pages.length - 1, index));
  pages.forEach((page, i) => { page.hidden = i !== current; });
  back.disabled = current === 0;
  next.disabled = current === pages.length - 1;
  document.querySelector('output').textContent = (current + 1) + ' / ' + pages.length;
  if (focus) pages[current].focus();
  window.scrollTo(0, 0);
}
back.onclick = () => show(current - 1);
next.onclick = () => show(current + 1);
printDeck.onclick = () => window.print();
document.addEventListener('keydown', event => {
  if (event.altKey || event.ctrlKey || event.metaKey || event.shiftKey) return;
  const targets = {ArrowRight:current+1,ArrowLeft:current-1,Home:0,End:pages.length-1};
  if (Object.hasOwn(targets,event.key)) {
    event.preventDefault();
    show(targets[event.key]);
  }
});
show(0, false);
`;

export function briefingDocument(report: LibraryBriefing, format: BriefingFormat) {
  const deck = format === 'slides';
  const { judgments, gaps, conflicts, plan } = report.briefing;
  const title = escapeText(report.tool_name);
  const date = escapeText(report.created_at);
  const excerpts = judgments.flatMap((item) => item.evidence);
  const count = new Set(excerpts.map((source) => source.url)).size;
  const lead = judgments[0];
  const verdict = report.evaluation_verdict === 'pass' ? 'Passed' : 'Needs enhancement';
  const sections = [
    `<h1>${title}</h1><p class="label">${deck ? 'Intelligence briefing' : 'Executive brief'} · ${judgments.length} key finding${judgments.length === 1 ? '' : 's'} · ${count} cited source${count === 1 ? '' : 's'}<span> · ${excerpts.length} excerpt${excerpts.length === 1 ? '' : 's'}</span></p>
     <h2>${escapeText(lead.headline)}</h2>
     <p><strong>First decision</strong> · ${escapeText(lead.action)}</p>
     <p class="basis">Finding 1 · ${lead.confidence} confidence · ${lead.sourceIds.map(escapeText).join(' / ')}</p>
     <p><time datetime="${date}">${briefingDate(report.created_at)}</time> · Accepted for reuse · Evaluation gate — ${verdict}</p>
     <p>${escapeText(plan?.method ?? 'Research method unrecorded')} · Report ${escapeText(report.id)}</p>
     <p>Confidence reflects the cited evidence. Confirm local exposure independently.</p>`,
    ...judgments.map(
      (item, index) =>
        `<div class="label">${index + 1} · ${claimLabels[item.claimClass]} · ${item.sourceIds.map(escapeText).join(' / ')}</div>
       <h2>${escapeText(item.headline)}</h2>
       <p><strong>Confidence — ${item.confidence}</strong> · ${escapeText(item.reason)}</p>
       <p><strong>Next action</strong> · ${escapeText(item.action)}</p>`,
    ),
    `<h2>Limits and open questions</h2>
     ${gaps.map((gap) => `<p>${escapeText(gap)}</p>`).join('')}
     <p>${conflicts.length ? `${conflicts.length} conflicting ${conflicts.length === 1 ? 'pair requires' : 'pairs require'} review.` : 'Other accounts may disagree. Check the original sources before acting.'}</p>
     <p>Missing coverage cannot rule out a risk. Capture dates show when sources were saved. Event dates may differ.</p>`,
    ...judgments.flatMap((item, index) =>
      item.evidence.map((source, position) => {
        const url = getSafeExternalUrl(source.url);
        if (!url) throw new Error('Invalid evidence URL');
        return `<div class="label">Evidence for finding ${index + 1} · Excerpt ${position + 1} · ${escapeText(source.sourceId)}</div>
        <blockquote>${escapeText(source.excerpt)}</blockquote>
        <a class="source" rel="noopener noreferrer" target="_blank" href="${escapeText(url)}">${escapeText(url)}</a>
        <small><time datetime="${escapeText(source.capturedAt ?? '')}">${briefingDate(source.capturedAt)}</time></small>
        <code>SHA-256 ${escapeText(source.snapshotSha256)}</code>`;
      }),
    ),
  ];
  return `<!doctype html><html lang="en"><head><meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <meta name="referrer" content="no-referrer">
    <meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; script-src ${deck ? "'unsafe-inline'" : "'none'"}; base-uri 'none'; form-action 'none'">
    <title>${title} · SentrySearch</title><style>${styles}@page{size:${deck ? 'landscape' : 'portrait'};margin:15mm}</style></head>
    <body class="${format}">
    ${deck ? `<nav aria-label="Slide controls"><button aria-keyshortcuts="ArrowLeft">Previous</button><output aria-live="polite"></output><button aria-keyshortcuts="ArrowRight">Next</button><button>Print slides</button></nav>` : ''}
    <main><header><span>SentrySearch</span><span>${title} · ${date.slice(0, 10)}</span></header>
    ${sections.map((section, index) => `<section tabindex="-1" aria-label="Page ${index + 1}">${section}</section>`).join('')}</main>
    ${deck ? `<script>${controls}</script>` : ''}</body></html>`;
}
