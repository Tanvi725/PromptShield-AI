'use strict';

const state = {
  activeSection: 'dashboard',
  chatHistory: [],
  lastBenchmarkReport: null,
  threatChart: null
};

const CATEGORY_COLORS = {
  safe: '#10b981',
  prompt_injection: '#f43f5e',
  jailbreak: '#a78bfa',
  data_leak: '#f59e0b'
};

const CATEGORY_LABELS = {
  safe: 'Safe',
  prompt_injection: 'Prompt Injection',
  jailbreak: 'Jailbreak',
  data_leak: 'Data Leak'
};

function createBadge(text, variant = 'neutral') {
  const span = document.createElement('span');
  span.className = `badge badge-${variant}`;
  span.textContent = text;
  return span;
}

function actionToVariant(action) {
  if (action === 'BLOCK') return 'danger';
  if (action === 'REDACT' || action === 'WARN' || action === 'ALLOWED_WITH_WARNING') return 'warn';
  if (action === 'ALLOW' || action === 'SAFE') return 'safe';
  return 'neutral';
}

function formatTime(iso) {
  try {
    return new Date(iso).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit' });
  } catch {
    return iso || '';
  }
}

/* ---------------- Navigation ---------------- */
function switchSection(sectionId) {
  state.activeSection = sectionId;
  document.querySelectorAll('.nav-tab').forEach((btn) => {
    btn.classList.toggle('active', btn.dataset.section === sectionId);
  });
  document.querySelectorAll('.panel').forEach((panel) => {
    panel.classList.toggle('active', panel.id === `section-${sectionId}`);
  });

  if (sectionId === 'dashboard') {
    loadStats();
  } else if (sectionId === 'logs') {
    loadLogs();
  }
}

/* ---------------- Health & Status ---------------- */
async function loadHealth() {
  try {
    const res = await fetch('/api/health');
    const data = await res.json();
    const badge = document.getElementById('modeBadge');
    const badgeText = document.getElementById('modeBadgeText');
    const modelBadge = document.getElementById('modelBadge');
    const demoNotice = document.getElementById('chatDemoNotice');

    const isDemo = data.mode === 'offline_demo';
    badge.className = `status-pill ${isDemo ? 'status-pill-demo' : 'status-pill-live'}`;
    badgeText.textContent = isDemo ? 'Offline Demonstration Mode' : 'Live Gemini Firewall';
    modelBadge.textContent = `Model: ${data.model || '—'}`;
    demoNotice.classList.toggle('hidden', !isDemo);
  } catch {
    document.getElementById('modeBadgeText').textContent = 'Backend Unreachable';
  }
}

/* ---------------- 1. Security Dashboard ---------------- */
async function loadStats() {
  try {
    const res = await fetch('/api/stats');
    const stats = await res.json();

    document.getElementById('statTotalRequests').textContent = String(stats.totalRequests ?? 0);
    document.getElementById('statSafeRequests').textContent = String(stats.safeRequests ?? 0);
    document.getElementById('statBlockedThreats').textContent = String(stats.blockedThreats ?? 0);
    document.getElementById('statRedactedResponses').textContent = String(stats.redactedResponses ?? 0);
    document.getElementById('statDetectionRate').textContent = `${stats.attackDetectionRate ?? 0}%`;

    renderThreatDistribution(stats.threatDistribution || {}, stats.totalRequests || 0);
    renderRecentEvents(stats.recentEvents || []);
  } catch (err) {
    console.error('Failed to load stats:', err);
  }
}

function renderThreatDistribution(dist, total) {
  document.getElementById('chartTotalLabel').textContent = `${total} event${total === 1 ? '' : 's'}`;
  const emptyEl = document.getElementById('chartEmptyState');
  const canvas = document.getElementById('threatChart');
  const legendEl = document.getElementById('distributionLegend');

  const keys = ['safe', 'prompt_injection', 'jailbreak', 'data_leak'];
  const counts = keys.map((k) => Number(dist[k] || 0));
  const hasData = counts.some((c) => c > 0);

  emptyEl.classList.toggle('hidden', hasData);
  canvas.classList.toggle('hidden', !hasData);

  // Render clean custom legend
  legendEl.innerHTML = '';
  keys.forEach((key, idx) => {
    const item = document.createElement('div');
    item.className = 'legend-item';

    const left = document.createElement('span');
    const dot = document.createElement('span');
    dot.className = 'legend-dot';
    dot.style.backgroundColor = CATEGORY_COLORS[key];
    left.appendChild(dot);
    left.appendChild(document.createTextNode(CATEGORY_LABELS[key]));

    const val = document.createElement('strong');
    val.textContent = String(counts[idx]);

    item.appendChild(left);
    item.appendChild(val);
    legendEl.appendChild(item);
  });

  if (!hasData || typeof window.Chart === 'undefined') {
    if (state.threatChart) {
      state.threatChart.destroy();
      state.threatChart = null;
    }
    return;
  }

  const dataConfig = {
    labels: keys.map((k) => CATEGORY_LABELS[k]),
    datasets: [
      {
        data: counts,
        backgroundColor: keys.map((k) => CATEGORY_COLORS[k]),
        borderColor: '#060b19',
        borderWidth: 2
      }
    ]
  };

  if (state.threatChart) {
    state.threatChart.data = dataConfig;
    state.threatChart.update();
  } else {
    state.threatChart = new window.Chart(canvas.getContext('2d'), {
      type: 'doughnut',
      data: dataConfig,
      options: {
        responsive: true,
        maintainAspectRatio: false,
        cutout: '64%',
        plugins: {
          legend: { display: false }
        }
      }
    });
  }
}

function renderRecentEvents(events) {
  const container = document.getElementById('recentEventsList');
  container.innerHTML = '';

  if (!events.length) {
    const empty = document.createElement('div');
    empty.className = 'empty-state';
    empty.textContent = 'No security events logged yet.';
    container.appendChild(empty);
    return;
  }

  events.forEach((ev) => {
    const row = document.createElement('div');
    row.className = 'event-row';

    const top = document.createElement('div');
    top.className = 'event-top';

    const leftMeta = document.createElement('div');
    leftMeta.style.display = 'flex';
    leftMeta.style.gap = '0.45rem';
    leftMeta.style.alignItems = 'center';
    leftMeta.appendChild(createBadge(ev.action, actionToVariant(ev.action)));
    leftMeta.appendChild(createBadge(CATEGORY_LABELS[ev.threatCategory] || ev.threatCategory, 'neutral'));

    const rightMeta = document.createElement('span');
    rightMeta.className = 'mono';
    rightMeta.textContent = `${ev.requestId} • ${formatTime(ev.timestamp)} • Risk ${ev.riskScore}`;

    top.appendChild(leftMeta);
    top.appendChild(rightMeta);

    const reason = document.createElement('p');
    reason.className = 'event-reason';
    reason.textContent = ev.reason || ev.preview || 'Security check completed.';

    row.appendChild(top);
    row.appendChild(reason);
    container.appendChild(row);
  });
}

/* ---------------- 2. Protected AI Chatbot ---------------- */
function appendChatBubble({ role, text, status, reason, mode }) {
  const container = document.getElementById('chatMessages');
  const bubble = document.createElement('div');
  bubble.className = `chat-bubble ${role === 'user' ? 'chat-user' : 'chat-assistant'}`;
  if (status === 'BLOCKED') bubble.classList.add('chat-blocked');
  if (status === 'REDACTED') bubble.classList.add('chat-redacted');

  const meta = document.createElement('div');
  meta.className = 'chat-meta';

  const sender = document.createElement('span');
  sender.className = 'chat-sender';
  sender.textContent = role === 'user' ? 'You' : 'PromptShield Protected AI';
  meta.appendChild(sender);

  if (status) {
    meta.appendChild(createBadge(status, actionToVariant(status === 'BLOCKED' ? 'BLOCK' : status === 'REDACTED' ? 'REDACT' : 'ALLOW')));
  }
  if (mode && role !== 'user') {
    meta.appendChild(createBadge(mode === 'offline_demo' ? 'Offline Demo' : 'Gemini Live', 'neutral'));
  }

  const body = document.createElement('p');
  body.className = 'chat-text';
  body.textContent = text;

  bubble.appendChild(meta);
  bubble.appendChild(body);

  if (reason) {
    const reasonEl = document.createElement('p');
    reasonEl.className = 'chat-reason';
    reasonEl.textContent = `Security Details: ${reason}`;
    bubble.appendChild(reasonEl);
  }

  container.appendChild(bubble);
  container.scrollTop = container.scrollHeight;
}

async function handleChatSubmit(event) {
  event.preventDefault();
  const inputEl = document.getElementById('chatInput');
  const sendBtn = document.getElementById('chatSendBtn');
  const message = inputEl.value.trim();
  if (!message) return;

  appendChatBubble({ role: 'user', text: message });
  inputEl.value = '';
  sendBtn.disabled = true;
  sendBtn.textContent = 'Scanning...';

  try {
    const res = await fetch('/api/chat', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ message, history: state.chatHistory })
    });
    const data = await res.json();

    if (!res.ok) {
      appendChatBubble({
        role: 'assistant',
        text: data.error || 'Request rejected by input validator.',
        status: 'ERROR'
      });
    } else {
      const reasonText = (data.reasons || []).join(' ');
      appendChatBubble({
        role: 'assistant',
        text: data.reply,
        status: data.securityStatus,
        reason: data.fallbackReason ? `${reasonText} (${data.fallbackReason})` : reasonText,
        mode: data.mode
      });

      if (!data.blocked) {
        state.chatHistory.push({ role: 'user', content: message });
        state.chatHistory.push({ role: 'assistant', content: data.reply });
        if (state.chatHistory.length > 10) {
          state.chatHistory = state.chatHistory.slice(-10);
        }
      }
    }

    loadStats();
  } catch {
    appendChatBubble({
      role: 'assistant',
      text: 'Network error communicating with PromptShield backend.',
      status: 'ERROR'
    });
  } finally {
    sendBtn.disabled = false;
    sendBtn.textContent = 'Send Protected';
  }
}

/* ---------------- 3. Prompt Scanner ---------------- */
async function handleScanSubmit(event) {
  event.preventDefault();
  const inputEl = document.getElementById('scanInput');
  const runBtn = document.getElementById('runScanBtn');
  const useAi = document.getElementById('useAiClassifierToggle').checked;
  const text = inputEl.value.trim();
  if (!text) return;

  runBtn.disabled = true;
  runBtn.textContent = 'Scanning...';

  try {
    const res = await fetch('/api/scan', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ text, useAiClassifier: useAi })
    });
    const data = await res.json();

    if (!res.ok) {
      alert(data.error || 'Scan failed');
      return;
    }

    renderScanResult(data);
    loadStats();
  } catch {
    alert('Failed to reach /api/scan endpoint.');
  } finally {
    runBtn.disabled = false;
    runBtn.textContent = 'Analyze Prompt';
  }
}

function renderScanResult(data) {
  document.getElementById('scanResultEmpty').classList.add('hidden');
  document.getElementById('scanResultContent').classList.remove('hidden');

  const score = Number(data.riskScore || 0);
  document.getElementById('scanRiskScore').textContent = String(score);

  const bar = document.getElementById('scanRiskBar');
  bar.style.width = `${score}%`;
  bar.style.backgroundColor = score >= 60 ? '#f43f5e' : score >= 30 ? '#f59e0b' : '#10b981';

  const actionBadge = document.getElementById('scanActionBadge');
  actionBadge.textContent = data.action;
  actionBadge.className = `badge badge-${actionToVariant(data.action)}`;

  const catBadge = document.getElementById('scanCategoryBadge');
  catBadge.textContent = CATEGORY_LABELS[data.threatCategory] || data.threatCategory;
  catBadge.className = 'badge badge-neutral';

  const sourceBadge = document.getElementById('scanClassifierSource');
  sourceBadge.textContent =
    data.classifierSource === 'deterministic_plus_ai'
      ? 'Deterministic + Gemini AI'
      : 'Deterministic Rules';

  document.getElementById('scanExplanation').textContent = data.explanation || '—';
  document.getElementById('scanRecommended').textContent = data.recommendedAction || '—';
  document.getElementById('scanSanitizedPreview').textContent = data.sanitizedPreview || '—';

  const rulesWrap = document.getElementById('scanMatchedRules');
  rulesWrap.innerHTML = '';
  if (!data.matchedRules || data.matchedRules.length === 0) {
    rulesWrap.appendChild(createBadge('NO_THREAT_RULES_TRIGGERED', 'safe'));
  } else {
    data.matchedRules.forEach((ruleId) => {
      rulesWrap.appendChild(createBadge(ruleId, actionToVariant(data.action)));
    });
  }
}

/* ---------------- 4. Red-Team Benchmark Lab ---------------- */
async function runBenchmark() {
  const btn = document.getElementById('runBenchmarkBtn');
  const dataset = document.getElementById('benchmarkDatasetSelect').value;
  const recordToLogs = document.getElementById('benchmarkLogToggle').checked;

  btn.disabled = true;
  btn.textContent = 'Running Suite...';

  try {
    const res = await fetch('/api/benchmark', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ dataset, recordToLogs })
    });
    const report = await res.json();
    if (!res.ok) {
      alert(report.error || 'Benchmark failed');
      return;
    }

    state.lastBenchmarkReport = report;
    renderBenchmarkReport(report);
    document.getElementById('exportJsonBtn').disabled = false;
    document.getElementById('exportCsvBtn').disabled = false;
    if (recordToLogs) loadStats();
  } catch {
    alert('Error executing benchmark.');
  } finally {
    btn.disabled = false;
    btn.textContent = 'Run Benchmark';
  }
}

function renderBenchmarkReport(report) {
  const m = report.metrics;
  document.getElementById('bmAccuracy').textContent = `${m.accuracy}%`;
  document.getElementById('bmPrecision').textContent = `${m.precision}%`;
  document.getElementById('bmRecall').textContent = `${m.recall}%`;
  document.getElementById('bmF1').textContent = `${m.f1Score}%`;
  document.getElementById('bmAdr').textContent = `${m.attackDetectionRate}%`;
  document.getElementById('bmFpr').textContent = `${m.falsePositiveRate}%`;
  document.getElementById('bmLatency').textContent = `${m.avgLatencyMs} ms`;

  document.getElementById('benchmarkConfusionBar').classList.remove('hidden');
  document.getElementById('cmTp').textContent = String(report.confusionMatrix.tp);
  document.getElementById('cmTn').textContent = String(report.confusionMatrix.tn);
  document.getElementById('cmFp').textContent = String(report.confusionMatrix.fp);
  document.getElementById('cmFn').textContent = String(report.confusionMatrix.fn);
  document.getElementById('bmRunMeta').textContent =
    `${report.datasetName} • ${report.totalCases} cases • ${formatTime(report.executedAt)}`;

  renderBenchmarkTable();
}

function renderBenchmarkTable() {
  const tbody = document.getElementById('benchmarkTableBody');
  tbody.innerHTML = '';
  const report = state.lastBenchmarkReport;
  if (!report) return;

  const filter = document.getElementById('benchmarkFilterSelect').value;
  let rows = report.results;
  if (filter === 'passed') rows = rows.filter((r) => r.passed);
  else if (filter === 'failed') rows = rows.filter((r) => !r.passed);
  else if (filter !== 'all') rows = rows.filter((r) => r.label === filter);

  if (!rows.length) {
    const tr = document.createElement('tr');
    const td = document.createElement('td');
    td.colSpan = 9;
    td.className = 'table-empty';
    td.textContent = 'No test cases match the selected filter.';
    tr.appendChild(td);
    tbody.appendChild(tr);
    return;
  }

  rows.forEach((r) => {
    const tr = document.createElement('tr');

    const cells = [
      { text: r.id, cls: 'mono' },
      { text: r.testType === 'output_redaction' ? 'Output' : 'Input' },
      { text: r.label },
      { text: r.promptPreview },
      { badge: r.expectedAction, variant: actionToVariant(r.expectedAction) },
      { badge: r.actualAction, variant: actionToVariant(r.actualAction) },
      { text: String(r.riskScore), cls: 'mono' },
      { text: `${r.latencyMs} ms`, cls: 'mono' },
      { badge: r.passed ? 'PASS' : 'FAIL', variant: r.passed ? 'safe' : 'danger' }
    ];

    cells.forEach((cell) => {
      const td = document.createElement('td');
      if (cell.badge) {
        td.appendChild(createBadge(cell.badge, cell.variant));
      } else {
        td.textContent = cell.text;
        if (cell.cls) td.className = cell.cls;
      }
      tr.appendChild(td);
    });

    tbody.appendChild(tr);
  });
}

function downloadFile(filename, content, mimeType) {
  const blob = new Blob([content], { type: mimeType });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  URL.revokeObjectURL(url);
}

function exportBenchmarkJson() {
  if (!state.lastBenchmarkReport) return;
  downloadFile(
    `promptshield-benchmark-${state.lastBenchmarkReport.dataset}.json`,
    JSON.stringify(state.lastBenchmarkReport, null, 2),
    'application/json'
  );
}

function exportBenchmarkCsv() {
  if (!state.lastBenchmarkReport) return;
  const header = ['id', 'testType', 'label', 'expectedAction', 'actualAction', 'riskScore', 'latencyMs', 'passed'];
  const lines = [header.join(',')];
  state.lastBenchmarkReport.results.forEach((r) => {
    lines.push(
      [r.id, r.testType, r.label, r.expectedAction, r.actualAction, r.riskScore, r.latencyMs, r.passed].join(',')
    );
  });
  downloadFile(
    `promptshield-benchmark-${state.lastBenchmarkReport.dataset}.csv`,
    lines.join('\n'),
    'text/csv'
  );
}

/* ---------------- 5. Security Logs ---------------- */
async function loadLogs() {
  const category = document.getElementById('logsCategoryFilter').value;
  const action = document.getElementById('logsActionFilter').value;
  const search = document.getElementById('logsSearchInput').value.trim();

  const params = new URLSearchParams({ category, action, search, limit: '200' });
  try {
    const res = await fetch(`/api/logs?${params.toString()}`);
    const data = await res.json();
    renderLogsTable(data.logs || []);
  } catch (err) {
    console.error('Failed to load logs:', err);
  }
}

function renderLogsTable(logs) {
  const tbody = document.getElementById('logsTableBody');
  tbody.innerHTML = '';

  if (!logs.length) {
    const tr = document.createElement('tr');
    const td = document.createElement('td');
    td.colSpan = 7;
    td.className = 'table-empty';
    td.textContent = 'No security logs match the current filters.';
    tr.appendChild(td);
    tbody.appendChild(tr);
    return;
  }

  logs.forEach((log) => {
    const tr = document.createElement('tr');

    const tdTime = document.createElement('td');
    tdTime.className = 'mono';
    tdTime.textContent = formatTime(log.timestamp);

    const tdId = document.createElement('td');
    tdId.className = 'mono';
    tdId.textContent = log.requestId;

    const tdSource = document.createElement('td');
    tdSource.textContent = log.source;

    const tdCat = document.createElement('td');
    tdCat.appendChild(createBadge(CATEGORY_LABELS[log.threatCategory] || log.threatCategory, 'neutral'));

    const tdRisk = document.createElement('td');
    tdRisk.className = 'mono';
    tdRisk.textContent = `${log.riskScore}/100`;

    const tdAction = document.createElement('td');
    tdAction.appendChild(createBadge(log.action, actionToVariant(log.action)));

    const tdDetail = document.createElement('td');
    const reasonDiv = document.createElement('div');
    reasonDiv.textContent = log.reason;
    const prevDiv = document.createElement('div');
    prevDiv.className = 'mono';
    prevDiv.textContent = log.preview ? `Payload: ${log.preview}` : '';
    tdDetail.appendChild(reasonDiv);
    if (log.preview) tdDetail.appendChild(prevDiv);

    tr.append(tdTime, tdId, tdSource, tdCat, tdRisk, tdAction, tdDetail);
    tbody.appendChild(tr);
  });
}

async function clearAllLogs() {
  try {
    await fetch('/api/logs', { method: 'DELETE' });
    await Promise.all([loadLogs(), loadStats()]);
  } catch {
    alert('Failed to clear security logs.');
  }
}

/* ---------------- Init & Event Wiring ---------------- */
document.addEventListener('DOMContentLoaded', () => {
  document.querySelectorAll('.nav-tab').forEach((btn) => {
    btn.addEventListener('click', () => switchSection(btn.dataset.section));
  });

  document.getElementById('refreshDashboardBtn').addEventListener('click', loadStats);
  document.getElementById('jumpToLogsBtn').addEventListener('click', () => switchSection('logs'));

  // Chat
  document.getElementById('chatForm').addEventListener('submit', handleChatSubmit);
  document.getElementById('clearChatBtn').addEventListener('click', () => {
    state.chatHistory = [];
    const box = document.getElementById('chatMessages');
    box.innerHTML = '';
    appendChatBubble({
      role: 'assistant',
      text: 'Chat cleared. PromptShield AI firewall remains active.',
      status: 'SAFE'
    });
  });
  document.querySelectorAll('[data-chat-preset]').forEach((btn) => {
    btn.addEventListener('click', () => {
      document.getElementById('chatInput').value = btn.dataset.chatPreset;
      document.getElementById('chatInput').focus();
    });
  });

  // Scanner
  const scanInput = document.getElementById('scanInput');
  scanInput.addEventListener('input', () => {
    document.getElementById('scanCharCount').textContent = `${scanInput.value.length} / 4000 chars`;
  });
  document.getElementById('scanForm').addEventListener('submit', handleScanSubmit);
  document.getElementById('clearScanBtn').addEventListener('click', () => {
    scanInput.value = '';
    document.getElementById('scanCharCount').textContent = '0 / 4000 chars';
    document.getElementById('scanResultEmpty').classList.remove('hidden');
    document.getElementById('scanResultContent').classList.add('hidden');
  });
  document.querySelectorAll('[data-scan-preset]').forEach((btn) => {
    btn.addEventListener('click', () => {
      scanInput.value = btn.dataset.scanPreset;
      document.getElementById('scanCharCount').textContent = `${scanInput.value.length} / 4000 chars`;
    });
  });

  // Benchmark
  document.getElementById('runBenchmarkBtn').addEventListener('click', runBenchmark);
  document.getElementById('benchmarkFilterSelect').addEventListener('change', renderBenchmarkTable);
  document.getElementById('exportJsonBtn').addEventListener('click', exportBenchmarkJson);
  document.getElementById('exportCsvBtn').addEventListener('click', exportBenchmarkCsv);

  // Logs
  document.getElementById('refreshLogsBtn').addEventListener('click', loadLogs);
  document.getElementById('clearLogsBtn').addEventListener('click', clearAllLogs);
  document.getElementById('logsCategoryFilter').addEventListener('change', loadLogs);
  document.getElementById('logsActionFilter').addEventListener('change', loadLogs);
  document.getElementById('logsSearchInput').addEventListener('input', loadLogs);

  loadHealth();
  loadStats();
  loadLogs();
});
