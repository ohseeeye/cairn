import {
  FileDiff,
  parsePatchFiles,
  type AnnotationSide,
  type DiffLineAnnotation,
  type FileContents,
  type FileDiffLoadedFiles,
  type FileDiffMetadata,
  type SelectedLineRange,
} from '@pierre/diffs';
import {
  getOrCreateWorkerPoolSingleton,
  type WorkerPoolManager,
} from '@pierre/diffs/worker';

interface InlineComment {
  id: string;
  author: string;
  body: string;
  created_at: string;
  file_path: string;
  line: number;
  side: AnnotationSide;
}

interface CIAnnotation {
  job: string;
  file_path: string;
  line: number;
  level: 'error' | 'warning';
  message: string;
}

interface CairnDiffResponse {
  patch: string;
  base_sha: string;
  head_sha: string;
  total_files: number;
  total_add: number;
  total_del: number;
  truncated?: boolean;
  comments?: InlineComment[];
  ci_annotations?: CIAnnotation[];
}

interface FileContentsAPIResponse {
  old_contents?: string;
  new_contents?: string;
  has_old?: boolean;
  has_new?: boolean;
}

type CairnAnnotationData =
  | { kind: 'comment'; comment: InlineComment }
  | { kind: 'ci'; annotation: CIAnnotation }
  | { kind: 'composer'; filePath: string; line: number; side: AnnotationSide };

let sharedWorkerPool: WorkerPoolManager | undefined;

function currentThemeType(): 'light' | 'dark' | 'system' {
  const attr = document.documentElement.getAttribute('data-theme');
  if (attr === 'light' || attr === 'dark') {
    return attr;
  }
  return 'system';
}

function getWorkerPool(): WorkerPoolManager | undefined {
  if (sharedWorkerPool) return sharedWorkerPool;
  try {
    sharedWorkerPool = getOrCreateWorkerPoolSingleton({
      poolOptions: {
        workerFactory: () =>
          new Worker('/assets/cairn-diffs-worker.js', { type: 'module' }),
        poolSize: 2,
      },
      highlighterOptions: {
        theme: { light: 'pierre-light', dark: 'pierre-dark' },
        preferredHighlighter: 'shiki-js',
        lineDiffType: 'word-alt',
      },
    });
  } catch {
    sharedWorkerPool = undefined;
  }
  return sharedWorkerPool;
}

function fileStats(fd: FileDiffMetadata): { added: number; deleted: number } {
  let added = 0;
  let deleted = 0;
  for (const h of fd.hunks) {
    added += h.additionLines;
    deleted += h.deletionLines;
  }
  return { added, deleted };
}

function statusBadge(fd: FileDiffMetadata): { letter: string; cls: string; title: string } {
  switch (fd.type) {
    case 'new':
      return { letter: 'A', cls: 'cd-st-add', title: 'Added' };
    case 'deleted':
      return { letter: 'D', cls: 'cd-st-del', title: 'Deleted' };
    case 'rename-pure':
    case 'rename-changed':
      return { letter: 'R', cls: 'cd-st-ren', title: 'Renamed' };
    default:
      return { letter: 'M', cls: 'cd-st-mod', title: 'Modified' };
  }
}

function loadViewedSet(storageKey: string): Set<string> {
  try {
    const raw = localStorage.getItem(storageKey);
    if (!raw) return new Set();
    const arr = JSON.parse(raw);
    return Array.isArray(arr) ? new Set(arr.filter((x) => typeof x === 'string')) : new Set();
  } catch {
    return new Set();
  }
}

function saveViewedSet(storageKey: string, set: Set<string>): void {
  try {
    localStorage.setItem(storageKey, JSON.stringify([...set]));
  } catch {
    // ignore storage quota / private mode
  }
}

function getPref(key: string, fallback: string): string {
  try {
    return localStorage.getItem(key) || fallback;
  } catch {
    return fallback;
  }
}

function setPref(key: string, val: string): void {
  try {
    localStorage.setItem(key, val);
  } catch {
    // ignore
  }
}

function el<K extends keyof HTMLElementTagNameMap>(
  tag: K,
  className?: string,
  text?: string,
): HTMLElementTagNameMap[K] {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined) node.textContent = text;
  return node;
}

interface MountedFileEntry {
  meta: FileDiffMetadata;
  card: HTMLElement;
  host: HTMLElement;
  sidebarRow: HTMLElement;
  viewedCheck: HTMLInputElement | null;
  instance: FileDiff<CairnAnnotationData>;
  stats: { added: number; deleted: number };
}

async function mountDiffApp(root: HTMLElement): Promise<void> {
  const diffURL = root.dataset.diffUrl || '';
  const fileURL = root.dataset.fileUrl || '';
  const commentURL = root.dataset.commentUrl || '';
  const canComment = root.dataset.canComment === 'true' && commentURL !== '';
  const scopeKey = root.dataset.scopeKey || diffURL;
  if (!diffURL) return;

  root.innerHTML = '';
  const loading = el('div', 'card cd-loading', 'Loading diff...');
  root.appendChild(loading);

  let data: CairnDiffResponse;
  try {
    const resp = await fetch(diffURL, { credentials: 'same-origin' });
    if (!resp.ok) {
      throw new Error(`HTTP ${resp.status}`);
    }
    data = (await resp.json()) as CairnDiffResponse;
  } catch (err) {
    root.innerHTML = '';
    root.appendChild(
      el(
        'div',
        'alert',
        `Failed to load diff: ${err instanceof Error ? err.message : String(err)}`,
      ),
    );
    return;
  }

  root.innerHTML = '';

  const parsedPatches = data.patch ? parsePatchFiles(data.patch) : [];
  const files: FileDiffMetadata[] = [];
  for (const p of parsedPatches) {
    for (const f of p.files) {
      f.cacheKey = `${data.base_sha}:${data.head_sha}:${f.prevName || ''}:${f.name}`;
      files.push(f);
    }
  }

  if (files.length === 0) {
    root.appendChild(el('div', 'card empty', 'No changed files to display.'));
    return;
  }

  const viewedStorageKey = `cairn.viewed.${scopeKey}.${data.head_sha.slice(0, 12)}`;
  const viewedFiles = loadViewedSet(viewedStorageKey);

  let diffStyle: 'split' | 'unified' =
    getPref('cairn.diff.style', window.innerWidth >= 1080 ? 'split' : 'unified') === 'split'
      ? 'split'
      : 'unified';
  let overflow: 'scroll' | 'wrap' =
    getPref('cairn.diff.overflow', 'scroll') === 'wrap' ? 'wrap' : 'scroll';

  const comments: InlineComment[] = [...(data.comments || [])];
  const ciAnnotations: CIAnnotation[] = [...(data.ci_annotations || [])];
  let activeComposer: { filePath: string; line: number; side: AnnotationSide } | null = null;

  // Build Toolbar
  const toolbar = el('div', 'cd-toolbar');
  const statsWrap = el('div', 'cd-stats');
  statsWrap.appendChild(
    el('strong', '', `${files.length} file${files.length === 1 ? '' : 's'} changed`),
  );
  const addSpan = el('span', 'cd-add', `+${data.total_add}`);
  const delSpan = el('span', 'cd-del', `-${data.total_del}`);
  statsWrap.append(' ', addSpan, ' ', delSpan);
  if (data.truncated) {
    statsWrap.append(' ', el('span', 'badge badge-tag', 'large patch truncated'));
  }
  if (ciAnnotations.length > 0) {
    statsWrap.append(
      ' ',
      el(
        'span',
        'badge badge-warn',
        `${ciAnnotations.length} CI issue${ciAnnotations.length === 1 ? '' : 's'}`,
      ),
    );
  }
  const viewedCounter = el('span', 'cd-viewed-count');
  statsWrap.append(' ', viewedCounter);

  const controls = el('div', 'cd-controls');
  const filterInput = el('input', 'cd-filter');
  filterInput.type = 'search';
  filterInput.placeholder = 'Filter files...';
  filterInput.setAttribute('aria-label', 'Filter changed files');

  const styleGroup = el('div', 'cd-seg');
  const btnUnified = el('button', 'cd-seg-btn', 'Unified');
  btnUnified.type = 'button';
  const btnSplit = el('button', 'cd-seg-btn', 'Split');
  btnSplit.type = 'button';
  styleGroup.append(btnUnified, btnSplit);

  const btnWrap = el('button', 'btn cd-btn', 'Wrap');
  btnWrap.type = 'button';

  const btnCollapseAll = el('button', 'btn cd-btn', 'Collapse all');
  btnCollapseAll.type = 'button';
  let allCollapsed = false;

  controls.append(filterInput, styleGroup, btnWrap, btnCollapseAll);
  toolbar.append(statsWrap, controls);
  root.appendChild(toolbar);

  // Build Workspace: Left Sidebar + Right Diff Stream
  const workspace = el('div', 'cd-workspace');
  const sidebar = el('aside', 'cd-sidebar');
  const sidebarList = el('div', 'cd-file-list');
  sidebar.appendChild(sidebarList);

  const stream = el('div', 'cd-stream');
  workspace.append(sidebar, stream);
  root.appendChild(workspace);

  const workerPool = getWorkerPool();
  const entries: MountedFileEntry[] = [];
  const fileContentsCache = new Map<string, Promise<FileDiffLoadedFiles>>();

  function updateToolbarState(): void {
    btnUnified.classList.toggle('active', diffStyle === 'unified');
    btnSplit.classList.toggle('active', diffStyle === 'split');
    btnWrap.classList.toggle('active', overflow === 'wrap');
    viewedCounter.textContent = `${viewedFiles.size}/${files.length} viewed`;
  }

  function annotationsForFile(filePath: string): DiffLineAnnotation<CairnAnnotationData>[] {
    const out: DiffLineAnnotation<CairnAnnotationData>[] = [];
    for (const ann of ciAnnotations) {
      if (ann.file_path === filePath && ann.line > 0) {
        out.push({
          side: 'additions',
          lineNumber: ann.line,
          metadata: { kind: 'ci', annotation: ann },
        });
      }
    }
    for (const c of comments) {
      if (c.file_path === filePath && c.line > 0) {
        out.push({
          side: c.side === 'deletions' ? 'deletions' : 'additions',
          lineNumber: c.line,
          metadata: { kind: 'comment', comment: c },
        });
      }
    }
    if (activeComposer && activeComposer.filePath === filePath) {
      out.push({
        side: activeComposer.side,
        lineNumber: activeComposer.line,
        metadata: {
          kind: 'composer',
          filePath: activeComposer.filePath,
          line: activeComposer.line,
          side: activeComposer.side,
        },
      });
    }
    return out;
  }

  function refreshFileAnnotations(filePath: string): void {
    for (const entry of entries) {
      if (entry.meta.name === filePath) {
        entry.instance.setLineAnnotations(annotationsForFile(filePath));
        entry.instance.rerender();
        updateSidebarBadges(entry);
      }
    }
  }

  function updateSidebarBadges(entry: MountedFileEntry): void {
    const oldBadges = entry.sidebarRow.querySelector('.cd-sb-badges');
    if (oldBadges) oldBadges.remove();
    const wrap = el('span', 'cd-sb-badges');
    const ciCount = ciAnnotations.filter((a) => a.file_path === entry.meta.name).length;
    const cmCount = comments.filter((c) => c.file_path === entry.meta.name).length;
    if (ciCount > 0) {
      wrap.appendChild(el('span', 'cd-dot-err', String(ciCount)));
    }
    if (cmCount > 0) {
      wrap.appendChild(el('span', 'cd-dot-cm', String(cmCount)));
    }
    if (wrap.childElementCount > 0) {
      entry.sidebarRow.appendChild(wrap);
    }
  }

  function renderAnnotationElement(
    ann: DiffLineAnnotation<CairnAnnotationData>,
  ): HTMLElement | undefined {
    const meta = ann.metadata;
    if (!meta) return undefined;

    if (meta.kind === 'ci') {
      const box = el('div', `cd-ann cd-ann-ci cd-ann-${meta.annotation.level}`);
      const head = el('div', 'cd-ann-head');
      head.appendChild(el('span', 'cd-ann-badge', `CI · ${meta.annotation.job}`));
      head.appendChild(
        el('span', 'cd-ann-loc', `${meta.annotation.file_path}:${meta.annotation.line}`),
      );
      const body = el('div', 'cd-ann-body', meta.annotation.message);
      box.append(head, body);
      return box;
    }

    if (meta.kind === 'comment') {
      const c = meta.comment;
      const box = el('div', 'cd-ann cd-ann-comment');
      const head = el('div', 'cd-ann-head');
      const left = el('div', '');
      left.appendChild(el('strong', '', c.author));
      left.appendChild(el('span', 'cd-ann-time', ` · ${c.created_at}`));
      head.appendChild(left);
      if (canComment) {
        const replyBtn = el('button', 'cd-ann-reply', 'Reply');
        replyBtn.type = 'button';
        replyBtn.addEventListener('click', (ev) => {
          ev.stopPropagation();
          const prevFile = activeComposer?.filePath;
          activeComposer = { filePath: c.file_path, line: c.line, side: c.side };
          if (prevFile && prevFile !== c.file_path) refreshFileAnnotations(prevFile);
          refreshFileAnnotations(c.file_path);
        });
        head.appendChild(replyBtn);
      }
      const body = el('div', 'cd-ann-body', c.body);
      box.append(head, body);
      return box;
    }

    if (meta.kind === 'composer') {
      const form = el('form', 'cd-ann cd-ann-composer');
      const header = el(
        'div',
        'cd-ann-head',
        `Add review comment on ${meta.filePath}:${meta.line} (${meta.side})`,
      );
      const textarea = el('textarea', 'cd-ann-input');
      textarea.rows = 3;
      textarea.placeholder = 'Write an inline review comment...';
      textarea.required = true;

      const actions = el('div', 'cd-ann-actions');
      const errMsg = el('span', 'cd-ann-err');
      const cancelBtn = el('button', 'cd-ann-cancel', 'Cancel');
      cancelBtn.type = 'button';
      cancelBtn.addEventListener('click', () => {
        const fp = meta.filePath;
        activeComposer = null;
        refreshFileAnnotations(fp);
      });
      const submitBtn = el('button', 'cd-ann-submit', 'Comment');
      submitBtn.type = 'submit';
      actions.append(errMsg, cancelBtn, submitBtn);
      form.append(header, textarea, actions);

      form.addEventListener('submit', async (ev) => {
        ev.preventDefault();
        const bodyText = textarea.value.trim();
        if (!bodyText) return;
        submitBtn.disabled = true;
        errMsg.textContent = '';
        try {
          const resp = await fetch(commentURL, {
            method: 'POST',
            credentials: 'same-origin',
            headers: {
              'Content-Type': 'application/json',
              Accept: 'application/json',
            },
            body: JSON.stringify({
              body: bodyText,
              file_path: meta.filePath,
              line: meta.line,
              side: meta.side,
            }),
          });
          if (!resp.ok) {
            const msg = await resp.text();
            throw new Error(msg.trim() || `HTTP ${resp.status}`);
          }
          const created = (await resp.json()) as InlineComment;
          comments.push(created);
          activeComposer = null;
          refreshFileAnnotations(meta.filePath);
        } catch (e) {
          errMsg.textContent = e instanceof Error ? e.message : String(e);
          submitBtn.disabled = false;
        }
      });

      queueMicrotask(() => textarea.focus());
      return form;
    }

    return undefined;
  }

  async function loadFullFiles(fd: FileDiffMetadata): Promise<FileDiffLoadedFiles> {
    const key = `${fd.prevName || ''}\0${fd.name}`;
    let pending = fileContentsCache.get(key);
    if (!pending) {
      pending = (async (): Promise<FileDiffLoadedFiles> => {
        const params = new URLSearchParams({
          base: data.base_sha,
          head: data.head_sha,
          path: fd.name,
        });
        if (fd.prevName && fd.prevName !== fd.name) {
          params.set('old_path', fd.prevName);
        }
        const resp = await fetch(`${fileURL}?${params.toString()}`, {
          credentials: 'same-origin',
        });
        if (!resp.ok) {
          throw new Error(`HTTP ${resp.status}`);
        }
        const payload = (await resp.json()) as FileContentsAPIResponse;
        const newFile: FileContents = {
          name: fd.name,
          contents: payload.new_contents ?? '',
          cacheKey: `${data.head_sha}:${fd.name}`,
        };
        if (fd.type === 'rename-pure') {
          return { oldFile: null, newFile };
        }
        const oldFile: FileContents = {
          name: fd.prevName || fd.name,
          contents: payload.old_contents ?? '',
          cacheKey: `${data.base_sha}:${fd.prevName || fd.name}`,
        };
        return { oldFile, newFile };
      })();
      fileContentsCache.set(key, pending);
    }
    return pending;
  }

  const annotationShadowCSS = `
    .cd-ann {
      margin: 6px 12px;
      border-radius: 8px;
      border: 1px solid var(--diffs-line-number-color, rgba(128,128,128,0.28));
      background: var(--diffs-bg, #ffffff);
      color: var(--diffs-fg, #111827);
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
      font-size: 13px;
      line-height: 1.45;
      overflow: hidden;
    }
    .cd-ann-ci {
      border-left: 3px solid #dc2626;
    }
    .cd-ann-warning {
      border-left-color: #d97706;
    }
    .cd-ann-comment {
      border-left: 3px solid #2563eb;
    }
    .cd-ann-composer {
      border-left: 3px solid #2563eb;
      padding: 10px 12px;
    }
    .cd-ann-head {
      display: flex;
      justify-content: space-between;
      align-items: center;
      gap: 8px;
      padding: 6px 10px;
      font-size: 12px;
      border-bottom: 1px solid rgba(128,128,128,0.18);
      opacity: 0.92;
    }
    .cd-ann-composer .cd-ann-head {
      padding: 0 0 8px 0;
      border-bottom: 0;
      font-weight: 600;
    }
    .cd-ann-badge {
      display: inline-block;
      padding: 1px 7px;
      border-radius: 999px;
      background: rgba(220, 38, 38, 0.14);
      color: #dc2626;
      font-weight: 600;
      font-size: 11px;
    }
    .cd-ann-loc, .cd-ann-time {
      opacity: 0.7;
      font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
      font-size: 11px;
    }
    .cd-ann-body {
      padding: 8px 10px;
      white-space: pre-wrap;
      word-break: break-word;
    }
    .cd-ann-reply {
      border: 1px solid rgba(128,128,128,0.3);
      background: transparent;
      color: inherit;
      border-radius: 6px;
      padding: 2px 8px;
      font-size: 11px;
      cursor: pointer;
    }
    .cd-ann-input {
      width: 100%;
      box-sizing: border-box;
      border-radius: 6px;
      border: 1px solid rgba(128,128,128,0.35);
      background: transparent;
      color: inherit;
      font: inherit;
      padding: 8px 10px;
      resize: vertical;
    }
    .cd-ann-actions {
      display: flex;
      justify-content: flex-end;
      align-items: center;
      gap: 8px;
      margin-top: 8px;
    }
    .cd-ann-err {
      margin-right: auto;
      color: #dc2626;
      font-size: 12px;
    }
    .cd-ann-cancel, .cd-ann-submit {
      border-radius: 6px;
      padding: 5px 12px;
      font-size: 12px;
      font-weight: 600;
      cursor: pointer;
    }
    .cd-ann-cancel {
      border: 1px solid rgba(128,128,128,0.35);
      background: transparent;
      color: inherit;
    }
    .cd-ann-submit {
      border: 1px solid #2563eb;
      background: #2563eb;
      color: #ffffff;
    }
    .cd-hdr-viewed {
      display: inline-flex;
      align-items: center;
      gap: 5px;
      font-size: 12px;
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
      cursor: pointer;
      user-select: none;
      margin-left: 10px;
      opacity: 0.85;
    }
  `;

  for (let i = 0; i < files.length; i++) {
    const fd = files[i];
    const stats = fileStats(fd);
    const st = statusBadge(fd);
    const isViewed = viewedFiles.has(fd.name);

    // Sidebar row
    const sbRow = el('button', `cd-file-row${isViewed ? ' viewed' : ''}`);
    sbRow.type = 'button';
    sbRow.title = fd.name;

    const stSpan = el('span', `cd-st ${st.cls}`, st.letter);
    stSpan.title = st.title;

    const slashIdx = fd.name.lastIndexOf('/');
    const baseName = slashIdx >= 0 ? fd.name.slice(slashIdx + 1) : fd.name;
    const dirName = slashIdx >= 0 ? fd.name.slice(0, slashIdx + 1) : '';
    const nameWrap = el('span', 'cd-sb-name');
    if (dirName) {
      nameWrap.appendChild(el('span', 'cd-sb-dir', dirName));
    }
    nameWrap.appendChild(el('span', 'cd-sb-base', baseName));

    const statMini = el('span', 'cd-sb-stat');
    if (stats.added > 0) statMini.appendChild(el('span', 'cd-add', `+${stats.added}`));
    if (stats.deleted > 0) statMini.appendChild(el('span', 'cd-del', `-${stats.deleted}`));

    sbRow.append(stSpan, nameWrap, statMini);
    sidebarList.appendChild(sbRow);

    // Diff card
    const card = el('div', `cd-file-card${isViewed ? ' is-viewed' : ''}`);
    card.id = `diff-file-${i}`;
    const host = el('div', 'cd-file-host');
    card.appendChild(host);
    stream.appendChild(card);

    let viewedCheckbox: HTMLInputElement | null = null;

    const instance = new FileDiff<CairnAnnotationData>(
      {
        theme: { light: 'pierre-light', dark: 'pierre-dark' },
        themeType: currentThemeType(),
        diffStyle,
        overflow,
        diffIndicators: 'bars',
        hunkSeparators: 'line-info',
        collapsed: isViewed,
        loadDiffFiles: fileURL ? loadFullFiles : undefined,
        enableGutterUtility: canComment,
        onGutterUtilityClick: canComment
          ? (range: SelectedLineRange) => {
              const prevFile = activeComposer?.filePath;
              const side: AnnotationSide = range.side === 'deletions' ? 'deletions' : 'additions';
              activeComposer = { filePath: fd.name, line: range.end || range.start, side };
              if (prevFile && prevFile !== fd.name) refreshFileAnnotations(prevFile);
              refreshFileAnnotations(fd.name);
            }
          : undefined,
        renderAnnotation: (ann) => renderAnnotationElement(ann),
        renderHeaderMetadata: () => {
          const lbl = el('label', 'cd-hdr-viewed');
          const chk = el('input');
          chk.type = 'checkbox';
          chk.checked = viewedFiles.has(fd.name);
          viewedCheckbox = chk;
          chk.addEventListener('change', () => {
            if (chk.checked) {
              viewedFiles.add(fd.name);
            } else {
              viewedFiles.delete(fd.name);
            }
            saveViewedSet(viewedStorageKey, viewedFiles);
            card.classList.toggle('is-viewed', chk.checked);
            sbRow.classList.toggle('viewed', chk.checked);
            instance.setOptions({ ...instance.options, collapsed: chk.checked });
            instance.rerender();
            updateToolbarState();
          });
          lbl.append(chk, document.createTextNode('Viewed'));
          return lbl;
        },
        unsafeCSS: annotationShadowCSS,
      },
      workerPool,
    );

    instance.render({
      fileDiff: fd,
      containerWrapper: host,
      lineAnnotations: annotationsForFile(fd.name),
    });

    const entry: MountedFileEntry = {
      meta: fd,
      card,
      host,
      sidebarRow: sbRow,
      viewedCheck: viewedCheckbox,
      instance,
      stats,
    };
    entries.push(entry);
    updateSidebarBadges(entry);

    sbRow.addEventListener('click', () => {
      if (instance.options.collapsed) {
        instance.setOptions({ ...instance.options, collapsed: false });
        instance.rerender();
      }
      card.scrollIntoView({ behavior: 'smooth', block: 'start' });
    });
  }

  function applyGlobalOptions(): void {
    for (const entry of entries) {
      entry.instance.setOptions({
        ...entry.instance.options,
        diffStyle,
        overflow,
      });
      entry.instance.rerender();
    }
    updateToolbarState();
  }

  btnUnified.addEventListener('click', () => {
    diffStyle = 'unified';
    setPref('cairn.diff.style', diffStyle);
    applyGlobalOptions();
  });

  btnSplit.addEventListener('click', () => {
    diffStyle = 'split';
    setPref('cairn.diff.style', diffStyle);
    applyGlobalOptions();
  });

  btnWrap.addEventListener('click', () => {
    overflow = overflow === 'wrap' ? 'scroll' : 'wrap';
    setPref('cairn.diff.overflow', overflow);
    applyGlobalOptions();
  });

  btnCollapseAll.addEventListener('click', () => {
    allCollapsed = !allCollapsed;
    btnCollapseAll.textContent = allCollapsed ? 'Expand all' : 'Collapse all';
    for (const entry of entries) {
      entry.instance.setOptions({
        ...entry.instance.options,
        collapsed: allCollapsed,
      });
      entry.instance.rerender();
    }
  });

  filterInput.addEventListener('input', () => {
    const q = filterInput.value.trim().toLowerCase();
    for (const entry of entries) {
      const match =
        !q ||
        entry.meta.name.toLowerCase().includes(q) ||
        (entry.meta.prevName?.toLowerCase().includes(q) ?? false);
      entry.card.style.display = match ? '' : 'none';
      entry.sidebarRow.style.display = match ? '' : 'none';
    }
  });

  window.addEventListener('cairn:themechange', () => {
    const nextTheme = currentThemeType();
    for (const entry of entries) {
      entry.instance.setOptions({
        ...entry.instance.options,
        themeType: nextTheme,
      });
      entry.instance.rerender();
    }
  });

  updateToolbarState();
}

function boot(): void {
  const roots = document.querySelectorAll<HTMLElement>('.cairn-diff-app');
  for (const root of roots) {
    void mountDiffApp(root);
  }
}

if (document.readyState === 'loading') {
  document.addEventListener('DOMContentLoaded', boot);
} else {
  boot();
}
