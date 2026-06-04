const state = {
  analysis: null,
  selectedView: "dashboard",
  selectedFileId: null,
};

const viewTitles = {
  dashboard: "仪表板",
  partitions: "分区视图",
  matches: "命中线索",
  strings: "ASCII 字符串",
  regions: "数据区域",
  files: "固件文件",
  hex: "十六进制预览",
};

const els = {
  filePath: document.getElementById("filePath"),
  exportPath: document.getElementById("exportPath"),
  artifactDir: document.getElementById("artifactDir"),
  hexOffset: document.getElementById("hexOffset"),
  hexLength: document.getElementById("hexLength"),
  analyzeButton: document.getElementById("analyzeButton"),
  exportButton: document.getElementById("exportButton"),
  extractButton: document.getElementById("extractButton"),
  hexButton: document.getElementById("hexButton"),
  sampleButton: document.getElementById("sampleButton"),
  moduleFilter: document.getElementById("moduleFilter"),
  matchFilter: document.getElementById("matchFilter"),
  fileFilter: document.getElementById("fileFilter"),
  summaryCards: document.getElementById("summaryCards"),
  guesses: document.getElementById("guesses"),
  fileSummary: document.getElementById("fileSummary"),
  artifactPreview: document.getElementById("artifactPreview"),
  partitionTable: document.getElementById("partitionTable"),
  matches: document.getElementById("matches"),
  stringPreview: document.getElementById("stringPreview"),
  regions: document.getElementById("regions"),
  fileCatalog: document.getElementById("fileCatalog"),
  fileDetail: document.getElementById("fileDetail"),
  hexPreview: document.getElementById("hexPreview"),
  headerTitle: document.getElementById("headerTitle"),
  statusBadge: document.getElementById("statusBadge"),
  statusText: document.getElementById("statusText"),
  footerFileName: document.getElementById("footerFileName"),
  footerMetrics: document.getElementById("footerMetrics"),
  badgeDashboard: document.getElementById("badgeDashboard"),
  badgePartitions: document.getElementById("badgePartitions"),
  badgeMatches: document.getElementById("badgeMatches"),
  badgeStrings: document.getElementById("badgeStrings"),
  badgeRegions: document.getElementById("badgeRegions"),
  badgeFiles: document.getElementById("badgeFiles"),
};

function escapeHtml(text) {
  return String(text)
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;");
}

function formatHex(value) {
  return `0x${Number(value).toString(16).toUpperCase()}`;
}

function formatBytes(value) {
  if (value === null || value === undefined) return "-";
  if (value < 1024) return `${value} B`;
  if (value < 1024 * 1024) return `${(value / 1024).toFixed(1)} KB`;
  return `${(value / (1024 * 1024)).toFixed(2)} MB`;
}

function parseOffset(rawValue) {
  const text = rawValue.trim();
  if (!text) return 0;
  if (text.toLowerCase().startsWith("0x")) return parseInt(text, 16);
  return parseInt(text, 10);
}

function setStatus(label, mode = "idle") {
  els.statusBadge.textContent = label;
  els.statusBadge.className = `status-badge ${mode}`;
  els.statusText.textContent = label;
}

function setActiveView(view) {
  state.selectedView = view;
  els.headerTitle.textContent = viewTitles[view] || "仪表板";

  document.querySelectorAll(".nav-item").forEach((button) => {
    button.classList.toggle("active", button.dataset.view === view);
  });
  document.querySelectorAll(".view").forEach((section) => {
    section.classList.toggle("active", section.id === `view-${view}`);
  });
}

function offsetButton(offset) {
  return `<button class="offset-button" data-offset="${offset}">${formatHex(offset)}</button>`;
}

function renderSummary(summary, analysis) {
  const cards = [
    ["文件大小", formatBytes(summary.size), "镜像总大小"],
    ["命中线索", analysis.matches.length, "敏感字符串与证据命中"],
    ["可导出文件", analysis.file_catalog.filter((item) => item.exportable).length, "可直接导出的文件项"],
    ["分区数量", summary.esp32 ? summary.esp32.entries.length : 0, "识别到的 ESP32 分区项"],
    ["数据区域", summary.regions.length, "非 FF 连续区域"],
  ];

  els.summaryCards.innerHTML = cards
    .map(
      ([label, value, desc]) => `
        <article class="metric-card">
          <div class="metric-label">${escapeHtml(label)}</div>
          <div class="metric-value">${escapeHtml(String(value))}</div>
          <div class="metric-desc">${escapeHtml(desc)}</div>
        </article>
      `
    )
    .join("");
}

function renderGuesses(guesses) {
  els.guesses.className = guesses.length ? "pill-container" : "pill-container empty-state";
  els.guesses.innerHTML = guesses.length
    ? guesses.map((item) => `<div class="hint-pill">${escapeHtml(item)}</div>`).join("")
    : "暂无结果";
}

function renderFileSummary(analysis) {
  const exportable = analysis.file_catalog.filter((item) => item.exportable).length;
  const references = analysis.file_catalog.length - exportable;
  const rows = [
    `文件清单总数：${analysis.file_catalog.length}`,
    `可直接导出：${exportable}`,
    `仅字符串引用：${references}`,
    `可疑片段识别：${analysis.artifacts.length}`,
  ];
  els.fileSummary.className = "info-stack";
  els.fileSummary.innerHTML = rows.map((item) => `<div class="info-line">${escapeHtml(item)}</div>`).join("");
}

function renderArtifactPreview(artifacts) {
  const rows = artifacts
    .slice(0, 8)
    .map(
      (item) => `
        <tr>
          <td>${escapeHtml(item.kind)}</td>
          <td>${offsetButton(item.start)}</td>
          <td>${formatBytes(item.size)}</td>
          <td>${escapeHtml(item.name)}</td>
        </tr>
      `
    )
    .join("");

  els.artifactPreview.className = "table-shell";
  els.artifactPreview.innerHTML = `
    <table>
      <thead>
        <tr>
          <th>类型</th>
          <th>偏移</th>
          <th>大小</th>
          <th>文件名</th>
        </tr>
      </thead>
      <tbody>${rows || '<tr><td colspan="4">暂无结果</td></tr>'}</tbody>
    </table>
  `;
}

function renderPartitionTable(esp32) {
  if (!esp32 || !esp32.found) {
    els.partitionTable.className = "table-shell empty-state";
    els.partitionTable.textContent = "未识别到 ESP32 分区表";
    return;
  }

  const rows = esp32.entries
    .map(
      (entry) => `
        <tr>
          <td>${escapeHtml(entry.label)}</td>
          <td>${escapeHtml(entry.type)}</td>
          <td>${escapeHtml(entry.subtype)}</td>
          <td>${offsetButton(entry.start)}</td>
          <td>${formatHex(entry.size)}</td>
          <td>${offsetButton(entry.table_offset)}</td>
        </tr>
      `
    )
    .join("");

  els.partitionTable.className = "table-shell";
  els.partitionTable.innerHTML = `
    <table>
      <thead>
        <tr>
          <th>标签</th>
          <th>类型</th>
          <th>子类型</th>
          <th>起始偏移</th>
          <th>大小</th>
          <th>表项偏移</th>
        </tr>
      </thead>
      <tbody>${rows}</tbody>
    </table>
  `;
}

function renderMatches(matches) {
  const filterText = els.matchFilter.value.trim().toLowerCase();
  const visible = matches.filter((item) => {
    if (!filterText) return true;
    return item.category.toLowerCase().includes(filterText) || item.value.toLowerCase().includes(filterText);
  });

  const rows = visible
    .map(
      (item) => `
        <tr>
          <td>${escapeHtml(item.category)}</td>
          <td>${offsetButton(item.offset)}</td>
          <td><code>${escapeHtml(item.value)}</code></td>
        </tr>
      `
    )
    .join("");

  els.matches.className = "table-shell";
  els.matches.innerHTML = `
    <table>
      <thead>
        <tr>
          <th>类别</th>
          <th>偏移</th>
          <th>内容</th>
        </tr>
      </thead>
      <tbody>${rows || '<tr><td colspan="3">没有符合条件的结果</td></tr>'}</tbody>
    </table>
  `;
}

function renderStrings(strings) {
  const rows = strings
    .map(
      (item) => `
        <tr>
          <td>${offsetButton(item.offset)}</td>
          <td><code>${escapeHtml(item.value)}</code></td>
        </tr>
      `
    )
    .join("");

  els.stringPreview.className = "table-shell";
  els.stringPreview.innerHTML = `
    <table>
      <thead>
        <tr>
          <th>偏移</th>
          <th>字符串</th>
        </tr>
      </thead>
      <tbody>${rows || '<tr><td colspan="2">暂无结果</td></tr>'}</tbody>
    </table>
  `;
}

function renderRegions(regions) {
  const rows = regions
    .map(
      (item) => `
        <tr>
          <td>${offsetButton(item.start)}</td>
          <td>${offsetButton(item.end)}</td>
          <td>${formatHex(item.size)}</td>
          <td>${formatBytes(item.size)}</td>
        </tr>
      `
    )
    .join("");

  els.regions.className = "table-shell";
  els.regions.innerHTML = `
    <table>
      <thead>
        <tr>
          <th>起始</th>
          <th>结束</th>
          <th>大小</th>
          <th>可读形式</th>
        </tr>
      </thead>
      <tbody>${rows || '<tr><td colspan="4">暂无结果</td></tr>'}</tbody>
    </table>
  `;
}

function filteredFileCatalog() {
  const filterText = els.fileFilter.value.trim().toLowerCase();
  const catalog = state.analysis?.file_catalog || [];
  return catalog.filter((item) => {
    if (!filterText) return true;
    return item.name.toLowerCase().includes(filterText) || item.kind.toLowerCase().includes(filterText);
  });
}

function renderFileCatalog() {
  const visible = filteredFileCatalog();
  const rows = visible
    .map(
      (item) => `
        <tr class="${state.selectedFileId === item.id ? "selected-row" : ""}">
          <td><button class="link-button" data-file-id="${escapeHtml(item.id)}">${escapeHtml(item.name)}</button></td>
          <td>${escapeHtml(item.kind)}</td>
          <td>${offsetButton(item.offset)}</td>
          <td>${formatBytes(item.size)}</td>
          <td>${item.exportable ? '<span class="tag ok">可导出</span>' : '<span class="tag muted">仅引用</span>'}</td>
        </tr>
      `
    )
    .join("");

  els.fileCatalog.className = "table-shell";
  els.fileCatalog.innerHTML = `
    <table>
      <thead>
        <tr>
          <th>文件名</th>
          <th>类型</th>
          <th>偏移</th>
          <th>大小</th>
          <th>状态</th>
        </tr>
      </thead>
      <tbody>${rows || '<tr><td colspan="5">暂无结果</td></tr>'}</tbody>
    </table>
  `;
}

function renderFileDetail() {
  if (!state.analysis || !state.selectedFileId) {
    els.fileDetail.className = "detail-card empty-state";
    els.fileDetail.textContent = "尚未选择文件";
    return;
  }

  const item = state.analysis.file_catalog.find((entry) => entry.id === state.selectedFileId);
  if (!item) {
    els.fileDetail.className = "detail-card empty-state";
    els.fileDetail.textContent = "未找到对应文件";
    return;
  }

  els.fileDetail.className = "detail-card";
  els.fileDetail.innerHTML = `
    <div class="detail-name">${escapeHtml(item.name)}</div>
    <div class="detail-grid">
      <div><span>类型</span><strong>${escapeHtml(item.kind)}</strong></div>
      <div><span>来源</span><strong>${escapeHtml(item.source)}</strong></div>
      <div><span>偏移</span><strong>${formatHex(item.offset)}</strong></div>
      <div><span>大小</span><strong>${formatBytes(item.size)}</strong></div>
    </div>
    <div class="detail-note">${escapeHtml(item.note || "无")}</div>
    <div class="detail-actions">
      ${item.exportable ? '<button id="exportSingleButton">导出当前文件</button>' : '<button class="secondary" disabled>当前项不可直接导出</button>'}
      <button class="secondary" data-offset="${item.offset}" id="jumpHexButton">跳到十六进制</button>
    </div>
  `;
}

function renderHex(hexData) {
  const rows = hexData.lines
    .map(
      (line) => `
        <tr>
          <td>${offsetButton(line.offset)}</td>
          <td><code>${escapeHtml(line.hex)}</code></td>
          <td><code>${escapeHtml(line.ascii)}</code></td>
        </tr>
      `
    )
    .join("");

  els.hexPreview.className = "table-shell";
  els.hexPreview.innerHTML = `
    <div class="hex-meta">已加载 ${formatBytes(hexData.length)}，起始偏移 ${formatHex(hexData.offset)}</div>
    <table>
      <thead>
        <tr>
          <th>偏移</th>
          <th>十六进制</th>
          <th>ASCII</th>
        </tr>
      </thead>
      <tbody>${rows || '<tr><td colspan="3">暂无结果</td></tr>'}</tbody>
    </table>
  `;
}

function renderBadges(analysis) {
  els.badgeDashboard.textContent = analysis.summary.guesses.length;
  els.badgePartitions.textContent = analysis.summary.esp32 ? analysis.summary.esp32.entries.length : 0;
  els.badgeMatches.textContent = analysis.matches.length;
  els.badgeStrings.textContent = analysis.strings_preview.length;
  els.badgeRegions.textContent = analysis.summary.regions.length;
  els.badgeFiles.textContent = analysis.file_catalog.length;
}

function renderAnalysis(data) {
  state.analysis = data;
  state.selectedFileId = data.file_catalog.find((item) => item.exportable)?.id || data.file_catalog[0]?.id || null;

  renderSummary(data.summary, data);
  renderGuesses(data.summary.guesses || []);
  renderFileSummary(data);
  renderArtifactPreview(data.artifacts || []);
  renderPartitionTable(data.summary.esp32);
  renderMatches(data.matches || []);
  renderStrings(data.strings_preview || []);
  renderRegions(data.summary.regions || []);
  renderFileCatalog();
  renderFileDetail();
  renderBadges(data);

  const fileName = data.summary.path.split(/[\\/]/).pop();
  els.footerFileName.textContent = fileName || data.summary.path;
  els.footerMetrics.textContent = `${data.matches.length} 条线索，${data.file_catalog.length} 个文件项`;
}

async function fillExample() {
  const examples = await window.pywebview.api.example_targets();
  if (examples && examples.length) {
    els.filePath.value = examples[0];
    if (!els.exportPath.value) els.exportPath.value = `${examples[0]}.report.json`;
    if (!els.artifactDir.value) els.artifactDir.value = `${examples[0]}.artifacts`;
  }
}

async function analyze() {
  const filePath = els.filePath.value.trim();
  if (!filePath) {
    setStatus("请先输入镜像路径", "error");
    return;
  }

  setStatus("分析中...", "busy");
  const result = await window.pywebview.api.analyze(filePath);
  if (!result.ok) {
    setStatus(`分析失败：${result.error}`, "error");
    return;
  }

  renderAnalysis(result.data);
  setStatus("分析完成", "ok");
}

async function exportReport() {
  const filePath = els.filePath.value.trim();
  const outputPath = els.exportPath.value.trim();
  if (!filePath || !outputPath) {
    setStatus("请填写镜像路径和报告路径", "error");
    return;
  }

  setStatus("导出报告中...", "busy");
  const result = await window.pywebview.api.export_report(filePath, outputPath);
  if (!result.ok) {
    setStatus(`导出失败：${result.error}`, "error");
    return;
  }

  setStatus(`报告已导出到 ${result.output_path}`, "ok");
}

async function exportAllFiles() {
  const filePath = els.filePath.value.trim();
  const outputDir = els.artifactDir.value.trim();
  if (!filePath || !outputDir) {
    setStatus("请填写镜像路径和文件导出目录", "error");
    return;
  }

  setStatus("导出全部可疑文件中...", "busy");
  const result = await window.pywebview.api.extract_artifacts(filePath, outputDir);
  if (!result.ok) {
    setStatus(`导出失败：${result.error}`, "error");
    return;
  }

  setStatus(`已导出 ${result.exported.length} 个文件到 ${result.output_dir}`, "ok");
}

async function exportSelectedFile() {
  if (!state.analysis || !state.selectedFileId) {
    setStatus("请先选择一个文件", "error");
    return;
  }

  const filePath = els.filePath.value.trim();
  const outputDir = els.artifactDir.value.trim();
  if (!filePath || !outputDir) {
    setStatus("请填写镜像路径和文件导出目录", "error");
    return;
  }

  setStatus("导出当前文件中...", "busy");
  const result = await window.pywebview.api.export_file_item(filePath, state.selectedFileId, outputDir);
  if (!result.ok) {
    setStatus(`导出失败：${result.error}`, "error");
    return;
  }

  setStatus(`已导出 ${result.name}`, "ok");
}

async function loadHexPreview(offsetValue) {
  const filePath = els.filePath.value.trim();
  if (!filePath) {
    setStatus("请先输入镜像路径", "error");
    return;
  }

  const offset = typeof offsetValue === "number" ? offsetValue : parseOffset(els.hexOffset.value);
  const length = parseOffset(els.hexLength.value || "256");
  els.hexOffset.value = formatHex(offset);

  setStatus(`加载偏移 ${formatHex(offset)} 中...`, "busy");
  const result = await window.pywebview.api.read_hex(filePath, offset, length);
  if (!result.ok) {
    setStatus(`十六进制预览失败：${result.error}`, "error");
    return;
  }

  renderHex(result.data);
  setActiveView("hex");
  setStatus(`已加载偏移 ${formatHex(result.data.offset)}`, "ok");
}

function filterNavItems() {
  const text = els.moduleFilter.value.trim().toLowerCase();
  document.querySelectorAll(".nav-item").forEach((item) => {
    const visible = !text || item.textContent.toLowerCase().includes(text);
    item.style.display = visible ? "" : "none";
  });
}

document.addEventListener("click", (event) => {
  const navItem = event.target.closest(".nav-item");
  if (navItem) {
    setActiveView(navItem.dataset.view);
    return;
  }

  const offsetTarget = event.target.closest(".offset-button");
  if (offsetTarget) {
    const offset = Number(offsetTarget.dataset.offset);
    if (!Number.isNaN(offset)) loadHexPreview(offset);
    return;
  }

  const fileTarget = event.target.closest("[data-file-id]");
  if (fileTarget) {
    state.selectedFileId = fileTarget.dataset.fileId;
    renderFileCatalog();
    renderFileDetail();
    return;
  }

  if (event.target.id === "exportSingleButton") {
    exportSelectedFile();
    return;
  }

  if (event.target.id === "jumpHexButton") {
    const offset = Number(event.target.dataset.offset);
    if (!Number.isNaN(offset)) loadHexPreview(offset);
  }
});

els.sampleButton.addEventListener("click", fillExample);
els.analyzeButton.addEventListener("click", analyze);
els.exportButton.addEventListener("click", exportReport);
els.extractButton.addEventListener("click", exportAllFiles);
els.hexButton.addEventListener("click", () => loadHexPreview());
els.moduleFilter.addEventListener("input", filterNavItems);
els.matchFilter.addEventListener("input", () => state.analysis && renderMatches(state.analysis.matches || []));
els.fileFilter.addEventListener("input", () => state.analysis && renderFileCatalog());

fillExample();
