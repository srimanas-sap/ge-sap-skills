/**
 * GE <-> SAP Setup Studio — Formatted HTML Document Viewer
 * Renders SAP_BASIS_HANDOFF.md, CLOUD_PLATFORM_HANDOFF.md, and TROUBLESHOOTING.md
 * as clean, print-ready Google Material 3 HTML with zero inline scripts (strict CSP safe).
 */

export function escapeHtml(str) {
  return String(str ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function renderInline(raw) {
  // 1. Extract inline code spans first so bold/italic/link rules don't touch code contents
  const codeTokens = [];
  let text = String(raw || '').replace(/`([^`]+)`/g, (_, code) => {
    const idx = codeTokens.length;
    codeTokens.push(`<code>${escapeHtml(code)}</code>`);
    return `\u0000CODE${idx}\u0000`;
  });

  // 2. Escape remaining HTML
  text = escapeHtml(text);

  // 3. Unescape markdown backslash-escaped punctuation (e.g., \*)
  text = text.replace(/\\([*_`[\]()#+-])/g, '$1');

  // 4. Safe HTTPS/HTTP links [label](url)
  text = text.replace(/\[([^\]]+)\]\((https?:\/\/[^\s)]+)\)/g, (_, label, url) => {
    return `<a href="${url}" target="_blank" rel="noopener noreferrer">${label}</a>`;
  });

  // 5. Bold (**...**) and Italic (*...*)
  text = text.replace(/\*\*([^*]+)\*\*/g, '<strong>$1</strong>');
  text = text.replace(/(^|[\s(>])\*([^*\n]+)\*(?=$|[\s).,;:!?<])/g, '$1<em>$2</em>');

  // 6. Restore inline code spans
  text = text.replace(/\u0000CODE(\d+)\u0000/g, (_, idx) => codeTokens[Number(idx)] || '');

  return text;
}

function splitTableRow(line) {
  let trimmed = line.trim();
  if (trimmed.startsWith('|')) trimmed = trimmed.slice(1);
  if (trimmed.endsWith('|')) trimmed = trimmed.slice(0, -1);
  const cells = [];
  let cur = '';
  let inCode = false;
  for (let i = 0; i < trimmed.length; i += 1) {
    const ch = trimmed[i];
    if (ch === '\\' && i + 1 < trimmed.length && trimmed[i + 1] === '|') {
      cur += '|';
      i += 1;
      continue;
    }
    if (ch === '`') {
      inCode = !inCode;
      cur += ch;
      continue;
    }
    if (ch === '|' && !inCode) {
      cells.push(cur.trim());
      cur = '';
    } else {
      cur += ch;
    }
  }
  cells.push(cur.trim());
  return cells;
}

function isTableSeparator(line) {
  const t = line.trim();
  if (!t.includes('|')) return false;
  const cells = splitTableRow(t);
  return cells.length >= 2 && cells.every((c) => /^:?-{3,}:?$/.test(c));
}

function decorateCellHtml(rawCell) {
  const plain = rawCell.trim();
  if (/^Confirmed Enabled$/i.test(plain)) {
    return '<span class="status-pill ok">Confirmed Enabled</span>';
  }
  if (/^Pending Basis/i.test(plain)) {
    return `<span class="status-pill pending">${escapeHtml(plain)}</span>`;
  }
  return renderInline(rawCell);
}

export function renderMarkdownToHtml(markdown) {
  const lines = String(markdown || '').replace(/\r\n/g, '\n').split('\n');
  const out = [];
  let i = 0;
  let seenH1 = false;
  let metaRendered = false;

  while (i < lines.length) {
    const line = lines[i];
    const trimmed = line.trim();

    if (!trimmed) {
      i += 1;
      continue;
    }

    // Fenced code blocks
    const fenceMatch = trimmed.match(/^```([\w-]*)/);
    if (fenceMatch) {
      const lang = fenceMatch[1] || '';
      const codeLines = [];
      i += 1;
      while (i < lines.length && !lines[i].trim().startsWith('```')) {
        codeLines.push(lines[i]);
        i += 1;
      }
      if (i < lines.length) i += 1;
      out.push(`<pre><code${lang ? ` class="lang-${escapeHtml(lang)}"` : ''}>${escapeHtml(codeLines.join('\n'))}</code></pre>`);
      continue;
    }

    // Horizontal rule
    if (/^(-{3,}|\*{3,}|_{3,})$/.test(trimmed)) {
      out.push('<hr>');
      i += 1;
      continue;
    }

    // Headings
    const hMatch = trimmed.match(/^(#{1,4})\s+(.+)$/);
    if (hMatch) {
      const level = hMatch[1].length;
      if (level === 1) seenH1 = true;
      out.push(`<h${level}>${renderInline(hMatch[2])}</h${level}>`);
      i += 1;
      continue;
    }

    // Leading key-value metadata block right after H1 (**Label**: Value)
    if (seenH1 && !metaRendered && /^\*\*[^*]+\*\*:\s*/.test(trimmed)) {
      const metaItems = [];
      while (i < lines.length && /^\*\*[^*]+\*\*:\s*/.test(lines[i].trim())) {
        const m = lines[i].trim().match(/^\*\*([^*]+)\*\*:\s*(.*)$/);
        if (m) {
          metaItems.push(
            `<div class="doc-meta-item"><div class="doc-meta-label">${escapeHtml(m[1])}</div><div class="doc-meta-value">${renderInline(m[2])}</div></div>`
          );
        }
        i += 1;
      }
      if (metaItems.length) {
        out.push(`<div class="doc-meta-grid">${metaItems.join('')}</div>`);
        metaRendered = true;
        continue;
      }
    }

    // Tables (header row followed by separator row)
    if (trimmed.includes('|') && i + 1 < lines.length && isTableSeparator(lines[i + 1])) {
      const headers = splitTableRow(lines[i]);
      i += 2;
      const bodyRows = [];
      while (i < lines.length && lines[i].trim().includes('|') && !/^\s*$/.test(lines[i])) {
        bodyRows.push(splitTableRow(lines[i]));
        i += 1;
      }
      const thead = `<thead><tr>${headers.map((h) => `<th>${renderInline(h)}</th>`).join('')}</tr></thead>`;
      const tbody = `<tbody>${bodyRows
        .map((r) => `<tr>${headers.map((_, idx) => `<td>${decorateCellHtml(r[idx] || '')}</td>`).join('')}</tr>`)
        .join('')}</tbody>`;
      out.push(`<div class="doc-table-wrap"><table>${thead}${tbody}</table></div>`);
      continue;
    }

    // Blockquotes / Callouts
    if (trimmed.startsWith('>')) {
      const qLines = [];
      while (i < lines.length && lines[i].trim().startsWith('>')) {
        qLines.push(lines[i].trim().replace(/^>\s?/, ''));
        i += 1;
      }
      const joined = qLines.join(' ');
      const tone = /Security Notice|Warning|Caution|Critical|Non-Production/i.test(joined)
        ? 'warn'
        : /Open-Source Community Accelerator Notice/i.test(joined)
        ? 'neutral'
        : '';
      out.push(`<blockquote class="doc-callout${tone ? ` ${tone}` : ''}"><p>${renderInline(joined)}</p></blockquote>`);
      continue;
    }

    // Task list (- [ ] or - [x])
    if (/^[-*]\s+\[[ xX]\]\s+/.test(trimmed)) {
      const items = [];
      while (i < lines.length && /^[-*]\s+\[[ xX]\]\s+/.test(lines[i].trim())) {
        const m = lines[i].trim().match(/^[-*]\s+\[([ xX])\]\s+(.*)$/);
        const checked = m && m[1].toLowerCase() === 'x';
        items.push(
          `<li class="task-item${checked ? ' is-done' : ''}"><input type="checkbox"${checked ? ' checked' : ''}><span>${renderInline(m ? m[2] : '')}</span></li>`
        );
        i += 1;
      }
      out.push(`<ul class="task-list">${items.join('')}</ul>`);
      continue;
    }

    // Ordered list (supporting nested unordered sub-bullets like "   - ...")
    if (/^\d+\.\s+/.test(trimmed)) {
      const items = [];
      while (i < lines.length && /^\d+\.\s+/.test(lines[i].trim())) {
        const mainText = lines[i].trim().replace(/^\d+\.\s+/, '');
        i += 1;
        const subBullets = [];
        while (i < lines.length && /^\s{2,}[-*]\s+/.test(lines[i])) {
          subBullets.push(`<li>${renderInline(lines[i].trim().replace(/^[-*]\s+/, ''))}</li>`);
          i += 1;
        }
        items.push(`<li>${renderInline(mainText)}${subBullets.length ? `<ul>${subBullets.join('')}</ul>` : ''}</li>`);
      }
      out.push(`<ol>${items.join('')}</ol>`);
      continue;
    }

    // Unordered list (- or *)
    if (/^[-*]\s+/.test(trimmed)) {
      const items = [];
      while (i < lines.length && /^[-*]\s+/.test(lines[i].trim()) && !/^[-*]\s+\[[ xX]\]\s+/.test(lines[i].trim())) {
        const mainText = lines[i].trim().replace(/^[-*]\s+/, '');
        i += 1;
        const subBullets = [];
        while (i < lines.length && /^\s{2,}[-*]\s+/.test(lines[i])) {
          subBullets.push(`<li>${renderInline(lines[i].trim().replace(/^[-*]\s+/, ''))}</li>`);
          i += 1;
        }
        items.push(`<li>${renderInline(mainText)}${subBullets.length ? `<ul>${subBullets.join('')}</ul>` : ''}</li>`);
      }
      out.push(`<ul>${items.join('')}</ul>`);
      continue;
    }

    // Paragraph (collect consecutive plain lines)
    const pLines = [];
    while (
      i < lines.length &&
      lines[i].trim() &&
      !/^(#{1,4}\s+|```|>|[-*]\s+|\d+\.\s+|---|\*\*\*|___)/.test(lines[i].trim()) &&
      !(lines[i].trim().includes('|') && i + 1 < lines.length && isTableSeparator(lines[i + 1]))
    ) {
      pLines.push(lines[i].trim());
      i += 1;
    }
    if (pLines.length) {
      out.push(`<p>${pLines.map((l) => renderInline(l)).join('<br>')}</p>`);
    } else {
      i += 1;
    }
  }

  return out.join('\n');
}

const STANDALONE_CSS = `
  *, *::before, *::after { box-sizing: border-box; }
  body { margin: 0; padding: 28px 20px 56px; background: #f8fafd; color: #1f1f1f; font-family: 'Google Sans Text', -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif; font-size: 14.5px; line-height: 1.65; }
  .doc-sheet { max-width: 1020px; margin: 0 auto; background: #fff; border: 1px solid #dde3ea; border-radius: 18px; padding: 38px 42px 46px; box-shadow: 0 4px 12px rgba(11,87,208,.07); }
  h1 { margin: 0 0 18px; font-size: 25px; color: #001944; line-height: 1.25; }
  h2 { margin: 26px 0 12px; padding-bottom: 8px; border-bottom: 2px solid #e7f2ff; font-size: 18px; color: #04409f; }
  h3 { margin: 18px 0 8px; font-size: 15.5px; color: #1f1f1f; }
  hr { border: 0; height: 1px; background: #dde3ea; margin: 22px 0; }
  a { color: #0b57d0; }
  code { font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace; font-size: 0.88em; background: #f0f4f9; color: #04409f; padding: 1.5px 5.5px; border-radius: 5px; border: 1px solid #e1e8f2; word-break: break-word; }
  .doc-meta-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(270px, 1fr)); gap: 10px 18px; padding: 16px 20px; margin: 0 0 22px; background: #f5faff; border: 1px solid #d0e4ff; border-radius: 12px; }
  .doc-meta-label { font-size: 11px; font-weight: 600; text-transform: uppercase; letter-spacing: .04em; color: #04409f; }
  .doc-meta-value { font-size: 13.5px; line-height: 1.45; }
  .doc-table-wrap { overflow-x: auto; margin: 14px 0 18px; border: 1px solid #dde3ea; border-radius: 12px; }
  table { width: 100%; border-collapse: collapse; font-size: 13px; }
  thead th { background: #f0f4f9; color: #001944; font-weight: 600; text-align: left; padding: 10px 12px; border-bottom: 1.5px solid #dde3ea; white-space: nowrap; }
  tbody td { padding: 10px 12px; border-bottom: 1px solid #edf1f7; vertical-align: top; }
  tbody tr:nth-child(even) { background: #fafcff; }
  td code { font-size: 12px; overflow-wrap: anywhere; }
  .status-pill { display: inline-block; padding: 2px 9px; border-radius: 999px; font-size: 11.5px; font-weight: 600; white-space: nowrap; }
  .status-pill.ok { background: #ddf8d8; color: #00522c; border: 1px solid #beefbb; }
  .status-pill.pending { background: #ffefd6; color: #5f4100; border: 1px solid #ffdea6; }
  ul, ol { margin: 8px 0 14px; padding-left: 24px; }
  li { margin-bottom: 7px; }
  ul.task-list { list-style: none; padding-left: 0; }
  li.task-item { display: flex; align-items: flex-start; gap: 10px; padding: 8px 12px; margin-bottom: 8px; border-radius: 10px; background: #f8f9fa; border: 1px solid #dde3ea; }
  .doc-callout { margin: 14px 0 18px; padding: 13px 16px; border-radius: 10px; border-left: 4px solid #0b57d0; background: #f5faff; font-size: 13.5px; }
  .doc-callout.warn { border-left-color: #7e5700; background: #ffefd6; }
  .doc-callout.neutral { border-left-color: #777; background: #f8f9fa; color: #444746; font-size: 12.5px; }
  pre { margin: 12px 0 16px; padding: 14px 18px; border-radius: 12px; background: #161b26; color: #e6edf7; overflow-x: auto; font-size: 12.5px; }
  pre code { background: transparent; color: inherit; border: none; padding: 0; }
  @media print { body { background: #fff; padding: 0; } .doc-sheet { border: none; box-shadow: none; padding: 0; max-width: none; } }
`;

export function buildStandaloneHtmlFile(doc) {
  const title = doc?.title || 'SAP Handoff Document';
  const bodyHtml = renderMarkdownToHtml(doc?.markdown || '');
  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>${escapeHtml(title)}</title>
  <style>${STANDALONE_CSS}</style>
</head>
<body>
  <article class="doc-sheet">
${bodyHtml}
  </article>
</body>
</html>
`;
}

function triggerDownload(filename, content, mime) {
  const blob = new Blob([content], { type: mime });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

function showViewerToast(msg) {
  const el = document.getElementById('viewer-toast');
  if (!el) return;
  el.textContent = msg;
  el.classList.add('show');
  clearTimeout(showViewerToast._timer);
  showViewerToast._timer = setTimeout(() => el.classList.remove('show'), 2600);
}

function bootViewerPage() {
  if (typeof window === 'undefined' || typeof document === 'undefined') return;
  const article = document.getElementById('doc-article');
  if (!article) return;

  const qs = new URLSearchParams(window.location.search);
  const docId = qs.get('id') || '';
  const storageKey = docId ? `ge_sap_doc_preview_${docId}` : 'ge_sap_doc_preview_latest';

  let payload = null;
  try {
    const raw = localStorage.getItem(storageKey) || localStorage.getItem('ge_sap_doc_preview_latest');
    if (raw) payload = JSON.parse(raw);
  } catch {
    payload = null;
  }

  if (!payload || !payload.markdown) {
    article.innerHTML =
      '<div class="doc-empty"><h2>No Handoff Document Loaded</h2><p>Return to <strong>GE ↔ SAP Setup Studio</strong> and click <em>View HTML</em> on any generated handoff checklist to open it here.</p></div>';
    return;
  }

  const title = payload.title || 'SAP Handoff Document';
  const filename = payload.filename || 'SAP_BASIS_HANDOFF.md';
  const htmlFilename = filename.replace(/\.md$/i, '.html');
  const badge = payload.badge || 'Handoff Checklist';

  document.title = `${title} · GE ↔ SAP Setup Studio`;
  const titleEl = document.getElementById('doc-title');
  const badgeEl = document.getElementById('doc-badge');
  const fileEl = document.getElementById('doc-filename');
  const genEl = document.getElementById('doc-generated-at');
  if (titleEl) titleEl.textContent = title;
  if (badgeEl) badgeEl.textContent = badge;
  if (fileEl) fileEl.textContent = filename;
  if (genEl && payload.generatedAt) genEl.textContent = `Generated ${payload.generatedAt}`;

  article.innerHTML = renderMarkdownToHtml(payload.markdown);

  // Interactive checklist state toggle
  article.querySelectorAll('li.task-item input[type="checkbox"]').forEach((cb) => {
    cb.addEventListener('change', () => {
      cb.closest('li.task-item')?.classList.toggle('is-done', cb.checked);
    });
  });

  document.getElementById('btn-print-pdf')?.addEventListener('click', () => {
    window.print();
  });

  document.getElementById('btn-download-html')?.addEventListener('click', () => {
    triggerDownload(htmlFilename, buildStandaloneHtmlFile(payload), 'text/html;charset=utf-8');
    showViewerToast(`Downloaded standalone ${htmlFilename}`);
  });

  document.getElementById('btn-download-md')?.addEventListener('click', () => {
    triggerDownload(filename, payload.markdown, 'text/markdown;charset=utf-8');
    showViewerToast(`Downloaded ${filename}`);
  });

  document.getElementById('btn-copy-md')?.addEventListener('click', async () => {
    try {
      await navigator.clipboard.writeText(payload.markdown);
      showViewerToast(`Copied ${filename} to clipboard`);
    } catch {
      showViewerToast('Clipboard copy blocked by browser');
    }
  });
}

bootViewerPage();
