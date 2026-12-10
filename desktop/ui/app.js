const { invoke } = window.__TAURI__.core;
const { listen } = window.__TAURI__.event;

const RECENT_STORAGE_KEY = "veripii-desktop-recent";
const THEME_STORAGE_KEY = "veripii-desktop-theme";
const LEFT_HIDDEN_KEY = "veripii-desktop-left-hidden";
const RIGHT_HIDDEN_KEY = "veripii-desktop-right-hidden";
const TABS = ["overview", "findings", "unique", "logs", "rules", "config"];

const state = {
  running: false,
  starting: false,
  // Id, target and mode of the scan whose results are on screen.
  scan: null,
  mode: "fs",
  gitKind: "git_history",
  selectedCategories: new Set(["pci", "national_id", "contact", "binary_dump"]),
  activeTab: "overview",
  tabHistory: [],
  verdictFilter: "all",
  categoryFilter: null,
  fileFilter: null,
  fingerprintFilter: null,
  fingerprintLabel: null,
  searchQuery: "",
  renderLimit: 200,
  throttleMs: 150,
  selectedFindingIdx: null,

  uniqueMap: new Map(),
  uniqueTypeFilter: "all",
  uniqueIncludeIgnored: false,
  uniqueSearch: "",

  rules: [],
  rulesCategory: "all",
  rulesSearch: "",
  recentScans: [],

  pendingFindings: [],
  pendingLogs: [],
  pendingProgress: null,
  pendingSummary: null,
  dirtyUi: false,

  findings: [],
  logs: [],
  summary: null,

  counts: { hard: 0, block: 0, warn: 0, ai: 0, ignored: 0, skipped: 0 },
  byCategory: new Map(),
  byFileCat: new Map(),
};

const el = (id) => document.getElementById(id);

function escapeHtml(str) {
  return String(str)
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;");
}

function splitFilePath(fullPath) {
  const normalized = String(fullPath);
  const slash = Math.max(normalized.lastIndexOf("/"), normalized.lastIndexOf("\\"));
  if (slash < 0) return { name: normalized, dir: "" };
  return {
    name: normalized.slice(slash + 1),
    dir: normalized.slice(0, slash),
  };
}

let toastTimer = null;
function showToast(msg) {
  const t = el("toast");
  t.textContent = msg;
  t.classList.remove("hidden");
  if (toastTimer) clearTimeout(toastTimer);
  toastTimer = setTimeout(() => t.classList.add("hidden"), 2600);
}

function applyTheme(theme) {
  if (theme === "light") {
    document.documentElement.setAttribute("data-theme", "light");
    el("icon-theme-sun").classList.remove("hidden");
    el("icon-theme-moon").classList.add("hidden");
  } else {
    document.documentElement.removeAttribute("data-theme");
    el("icon-theme-sun").classList.add("hidden");
    el("icon-theme-moon").classList.remove("hidden");
  }
  try {
    localStorage.setItem(THEME_STORAGE_KEY, theme);
  } catch (_) {}
}

function loadTheme() {
  let saved = "dark";
  try {
    saved = localStorage.getItem(THEME_STORAGE_KEY) || "dark";
  } catch (_) {}
  applyTheme(saved);
}

function applySidebarState(side, hidden) {
  const sidebar = el(side === "left" ? "left-sidebar" : "right-sidebar");
  const toggleBtn = el(side === "left" ? "btn-toggle-left" : "btn-toggle-right");
  if (sidebar) sidebar.classList.toggle("hidden", hidden);
  if (toggleBtn) toggleBtn.classList.toggle("active", !hidden);
  try {
    localStorage.setItem(side === "left" ? LEFT_HIDDEN_KEY : RIGHT_HIDDEN_KEY, hidden ? "1" : "0");
  } catch (_) {}
}

function loadSidebarStates() {
  try {
    applySidebarState("left", localStorage.getItem(LEFT_HIDDEN_KEY) === "1");
    applySidebarState("right", localStorage.getItem(RIGHT_HIDDEN_KEY) === "1");
  } catch (_) {}
}

function setTab(tab, pushHistory = true) {
  if (pushHistory && state.activeTab && state.activeTab !== tab) {
    state.tabHistory.push(state.activeTab);
    if (state.tabHistory.length > 20) state.tabHistory.shift();
  }
  state.activeTab = tab;
  document.querySelectorAll(".nav-btn").forEach((b) => {
    b.classList.toggle("active", b.dataset.tab === tab);
  });
  document.querySelectorAll(".view").forEach((v) => {
    v.classList.toggle("active", v.id === `view-${tab}`);
  });
  renderActiveView();
}

function setMode(mode) {
  state.mode = mode;
  document.querySelectorAll(".seg-btn").forEach((b) => {
    b.classList.toggle("active", b.dataset.mode === mode);
  });
  el("git-sub-panel").classList.toggle("hidden", mode !== "git_history");
  el("image-sub-panel").classList.toggle("hidden", mode !== "image");
}

function setGitKind(kind) {
  state.gitKind = kind;
  document.querySelectorAll(".sub-seg-btn").forEach((b) => {
    b.classList.toggle("active", b.dataset.gitKind === kind);
  });
  el("git-diff-fields").classList.toggle("hidden", kind !== "git_diff");
}

function setVerdictFilter(verdict) {
  state.verdictFilter = verdict;
  document.querySelectorAll(".filter-pill[data-verdict]").forEach((p) => {
    p.classList.toggle("active", p.dataset.verdict === verdict);
  });
}

function buildScanRequest() {
  const effectiveMode = state.mode === "git_history" ? state.gitKind : state.mode;
  const maxPerFile = Number(el("opt-max-per-file").value);
  const maxAiCalls = Number(el("opt-max-ai-calls").value);
  return {
    binary: el("binary-input").value.trim(),
    target: el("target-input").value.trim(),
    mode: effectiveMode,
    git_diff_mode: el("git-diff-mode").value,
    git_base: el("git-base").value.trim() || null,
    git_head: el("git-head").value.trim() || null,
    scan_commit_trailers: el("opt-trailers").checked,
    image_base: el("image-base").value.trim() || null,
    image_platform: el("image-platform").value.trim() || null,
    ai: el("opt-ai").checked,
    ai_threshold: Number(el("ai-threshold").value),
    max_ai_calls: Number.isFinite(maxAiCalls) ? maxAiCalls : null,
    only_categories: Array.from(state.selectedCategories),
    decode_base64: el("opt-base64").checked,
    warn_exit_code: el("opt-warn-exit").checked,
    fail_on_skipped: el("opt-fail-skipped").checked,
    fail_on_inline_allow: el("opt-fail-allow").checked,
    no_path_ignores: el("opt-no-path-ignores").checked,
    name_email_line: el("opt-name-email").value || null,
    max_findings_per_file: Number.isFinite(maxPerFile) ? maxPerFile : null,
    unsafe_unredacted: el("opt-unredacted").checked,
  };
}

function verdictRank(v) {
  switch (v) {
    case "HardBlock":
      return 5;
    case "Block":
      return 4;
    case "Warn":
      return 3;
    case "SuppressedByAi":
      return 2;
    default:
      return 1;
  }
}

function classifyEntityType(ruleId, category) {
  const id = (ruleId || "").toLowerCase();
  if (id.includes("email")) return "email";
  if (id.includes("phone")) return "phone";
  if (category === "pci") return "pci";
  if (category === "national_id") return "national_id";
  return "other";
}

function ingestFinding(f) {
  state.findings.push(f);
  switch (f.verdict) {
    case "HardBlock":
      state.counts.hard++;
      break;
    case "Block":
      state.counts.block++;
      break;
    case "Warn":
      state.counts.warn++;
      break;
    case "SuppressedByAi":
      state.counts.ai++;
      break;
    case "Ignored":
      state.counts.ignored++;
      break;
  }
  if (f.verdict === "HardBlock" || f.verdict === "Block" || f.verdict === "Warn") {
    state.byCategory.set(f.category, (state.byCategory.get(f.category) || 0) + 1);
    let fileMap = state.byFileCat.get(f.location.path);
    if (!fileMap) {
      fileMap = new Map();
      state.byFileCat.set(f.location.path, fileMap);
    }
    fileMap.set(f.category, (fileMap.get(f.category) || 0) + 1);
  }

  const key = `${f.rule_id}::${f.redacted.fingerprint}`;
  let entry = state.uniqueMap.get(key);
  if (!entry) {
    entry = {
      key,
      rule_id: f.rule_id,
      category: f.category,
      entityType: classifyEntityType(f.rule_id, f.category),
      fingerprint: f.redacted.fingerprint,
      length: f.redacted.length,
      preview: f.redacted.preview || null,
      topVerdict: f.verdict,
      count: 0,
      files: new Set(),
    };
    state.uniqueMap.set(key, entry);
  }
  entry.count++;
  entry.files.add(f.location.path);
  if (!entry.preview && f.redacted.preview) {
    entry.preview = f.redacted.preview;
  }
  if (verdictRank(f.verdict) > verdictRank(entry.topVerdict)) {
    entry.topVerdict = f.verdict;
  }
}

function flushPending() {
  if (state.pendingFindings.length > 0) {
    for (const f of state.pendingFindings) ingestFinding(f);
    state.pendingFindings = [];
    state.dirtyUi = true;
  }
  if (state.pendingLogs.length > 0) {
    state.logs.push(...state.pendingLogs);
    if (state.logs.length > 1000) state.logs = state.logs.slice(-1000);
    state.pendingLogs = [];
    state.dirtyUi = true;
  }
  if (state.pendingProgress !== null) {
    updateProgressLine(state.pendingProgress);
    state.pendingProgress = null;
  }
  if (state.pendingSummary !== null) {
    state.summary = state.pendingSummary;
    state.counts.hard = state.summary.hard_blocks;
    state.counts.block = state.summary.blocks;
    state.counts.warn = state.summary.warns;
    state.counts.ai = state.summary.suppressed_by_ai;
    state.counts.ignored = state.summary.ignored;
    state.counts.skipped = state.summary.skipped;
    state.pendingSummary = null;
    state.dirtyUi = true;
  }
  if (state.dirtyUi) {
    state.dirtyUi = false;
    renderAll();
  }
}

function updateProgressLine(line) {
  const dateMatch = line.match(/\b(\d{4}-\d{2}-\d{2})\b/);
  const pill = el("commit-date-pill");
  if (dateMatch) {
    pill.textContent = dateMatch[1];
    pill.classList.remove("hidden");
  }
  el("progress-detail").textContent = line;
}

function renderAll() {
  el("kpi-hard").textContent = state.counts.hard;
  el("kpi-block").textContent = state.counts.block;
  el("kpi-warn").textContent = state.counts.warn;
  el("kpi-ai").textContent = state.counts.ai;
  el("kpi-ignored").textContent = state.counts.ignored;
  el("kpi-skipped").textContent = state.counts.skipped;

  el("nav-cat-count").textContent = state.byCategory.size;
  el("nav-findings-count").textContent = state.findings.length;
  el("nav-unique-count").textContent = state.uniqueMap.size;
  el("nav-logs-count").textContent = state.logs.length;

  renderActiveView();
}

function renderActiveView() {
  if (state.activeTab === "overview") renderOverview();
  else if (state.activeTab === "findings") renderFindings();
  else if (state.activeTab === "unique") renderUnique();
  else if (state.activeTab === "logs") renderLogs();
  else if (state.activeTab === "rules") renderRules();
}

function loadRecentScans() {
  try {
    const raw = localStorage.getItem(RECENT_STORAGE_KEY);
    state.recentScans = raw ? JSON.parse(raw) : [];
    if (!Array.isArray(state.recentScans)) state.recentScans = [];
  } catch (_) {
    state.recentScans = [];
  }
  renderRecentScans();
}

function saveRecentScan(entry) {
  const deduped = state.recentScans.filter(
    (s) => !(s.target === entry.target && s.mode === entry.mode)
  );
  state.recentScans = [entry, ...deduped].slice(0, 6);
  try {
    localStorage.setItem(RECENT_STORAGE_KEY, JSON.stringify(state.recentScans));
  } catch (_) {}
  renderRecentScans();
}

function renderRecentScans() {
  const wrap = el("recent-scans-wrap");
  const list = el("recent-scans");
  const countEl = el("recent-count");
  if (countEl) countEl.textContent = state.recentScans.length;
  if (state.recentScans.length === 0) {
    wrap.classList.add("hidden");
    list.innerHTML = "";
    return;
  }
  wrap.classList.remove("hidden");
  list.innerHTML = state.recentScans
    .map((s, idx) => {
      const [badgeCls, label] = {
        alert: ["badge-hard", s.blocking ? `${s.blocking} block` : "policy"],
        warn: ["badge-warn", `${s.warn} warn`],
        failed: ["badge-hard", "failed"],
        incomplete: ["badge-hard", "incomplete"],
        clean: ["badge-ai", "clean"],
      }[s.verdict] || ["badge-ignored", "unknown"];
      return `<div class="recent-chip" title="${escapeHtml(s.target)}">
        <button class="recent-chip-main" data-recent-idx="${idx}">
          <span class="mono">${escapeHtml(s.name)}</span>
          <span class="recent-mode">${escapeHtml(s.mode)}</span>
          <span class="badge ${badgeCls}">${escapeHtml(label)}</span>
        </button>
        <button class="recent-chip-del" data-del-idx="${idx}" title="Remove from Recent Scans">&times;</button>
      </div>`;
    })
    .join("");

  list.querySelectorAll(".recent-chip-main").forEach((btn) => {
    btn.addEventListener("click", async () => {
      const entry = state.recentScans[Number(btn.dataset.recentIdx)];
      if (!entry) return;
      if (state.running || state.starting) {
        showToast("A scan is already running. Stop it first.");
        return;
      }
      el("target-input").value = entry.target;
      if (entry.mode === "git_diff") {
        setMode("git_history");
        setGitKind("git_diff");
      } else if (entry.mode === "git_history") {
        setMode("git_history");
        setGitKind("git_history");
      } else {
        setMode(entry.mode);
      }
      await loadConfig();
      startScan();
    });
  });

  list.querySelectorAll(".recent-chip-del").forEach((btn) => {
    btn.addEventListener("click", (e) => {
      e.stopPropagation();
      const idx = Number(btn.dataset.delIdx);
      if (Number.isNaN(idx)) return;
      state.recentScans.splice(idx, 1);
      try {
        localStorage.setItem(RECENT_STORAGE_KEY, JSON.stringify(state.recentScans));
      } catch (_) {}
      renderRecentScans();
    });
  });
}

function renderOverview() {
  const cats = Array.from(state.byCategory.entries()).sort((a, b) => b[1] - a[1]);
  const strip = el("category-strip");
  const catWrap = el("category-bars");
  if (cats.length === 0) {
    strip.classList.add("hidden");
    catWrap.innerHTML = "";
  } else {
    strip.classList.remove("hidden");
    catWrap.innerHTML = cats
      .map(
        ([cat, count]) => `<button class="cat-stat-pill" data-cat="${escapeHtml(cat)}">
          <span class="mono">${escapeHtml(cat)}</span>
          <span class="pill">${count}</span>
        </button>`
      )
      .join("");
    catWrap.querySelectorAll(".cat-stat-pill").forEach((btn) => {
      btn.addEventListener("click", () => {
        state.categoryFilter = btn.dataset.cat;
        state.fileFilter = null;
        state.fingerprintFilter = null;
        setTab("findings");
      });
    });
  }

  const hmWrap = el("heatmap-matrix");
  if (state.byFileCat.size === 0) {
    hmWrap.innerHTML = '<div class="empty-state">Run a scan to populate the heatmap.</div>';
    return;
  }

  const catNames = cats.map((c) => c[0]).slice(0, 5);
  const files = Array.from(state.byFileCat.entries())
    .map(([path, map]) => {
      let total = 0;
      for (const v of map.values()) total += v;
      return { path, map, total };
    })
    .sort((a, b) => b.total - a.total)
    .slice(0, 20);

  const maxCell = Math.max(1, ...files.map((f) => f.total));
  const head = `<tr><th>File</th>${catNames.map((c) => `<th>${escapeHtml(c)}</th>`).join("")}<th>Total</th></tr>`;
  const rows = files
    .map((f) => {
      const { name } = splitFilePath(f.path);
      const cells = catNames
        .map((c) => {
          const val = f.map.get(c) || 0;
          if (!val) return `<td class="hm-cell muted">&middot;</td>`;
          const alpha = (0.18 + 0.72 * (Math.log(val + 1) / Math.log(maxCell + 1))).toFixed(2);
          return `<td class="hm-cell" data-file="${escapeHtml(f.path)}" data-cat="${escapeHtml(c)}" style="background:rgba(239,68,68,${alpha})">${val}</td>`;
        })
        .join("");
      return `<tr>
        <td class="hm-file" data-file="${escapeHtml(f.path)}" title="${escapeHtml(f.path)}">${escapeHtml(name)}</td>
        ${cells}
        <td class="hm-cell">${f.total}</td>
      </tr>`;
    })
    .join("");

  hmWrap.innerHTML = `<table class="hm-table"><thead>${head}</thead><tbody>${rows}</tbody></table>`;
  hmWrap.querySelectorAll(".hm-file").forEach((cell) => {
    cell.addEventListener("click", () => {
      state.fileFilter = cell.dataset.file;
      state.categoryFilter = null;
      setTab("findings");
    });
  });
  hmWrap.querySelectorAll(".hm-cell[data-file]").forEach((cell) => {
    cell.addEventListener("click", () => {
      state.fileFilter = cell.dataset.file;
      state.categoryFilter = cell.dataset.cat;
      setTab("findings");
    });
  });
}

function formatRuleName(ruleId) {
  const s = String(ruleId || "");
  if (s.startsWith("contact.")) return s.slice("contact.".length);
  if (s.startsWith("pci.")) return s.slice("pci.".length);
  return s;
}

// What each finding means and what to do about it. Keyed by rule id, then by
// category as a fallback. The CLI's JSON carries no prose, so this lives here.
const SSN_HELP = ["US Social Security Number", "An SSN is enough to open credit in someone's name. A leak can trigger breach-notification duties.", "Remove it from the file and from Git history. An SSN cannot be reissued, so if it is real, report the exposure to whoever handles privacy for you."];
const RULE_HELP = {
  "pci.pan": ["Payment card number", "Matches a valid payment card number (passes the Luhn check). Storing unencrypted cardholder data in code or logs violates PCI DSS.", "Delete it from the file and from Git history. Use a test card number or a tokenized value instead."],
  "pci.iban": ["Bank account number (IBAN)", "A valid IBAN identifies a real bank account and its owner's country and bank.", "Remove it, or replace it with a documented example IBAN."],
  "pci.cvv": ["Card security code", "A CVV next to a card number is enough for card-not-present fraud. PCI DSS forbids storing it at all after authorization.", "Delete it everywhere. It must never be stored, not even encrypted."],
  "contact.email": ["Email address", "Personal data under GDPR and similar laws. Real customer addresses should not sit in a repository.", "Replace with an address on example.com. Run with AI mode to drop obvious non-personal addresses."],
  "contact.phone_e164": ["Phone number", "A phone number in international format links a record to a real person.", "Use a reserved fictional number such as +1 555 0100."],
  "contact.person_full_name": ["Person's name", "A full name next to other fields identifies a real person.", "Replace it with a generated name, or drop the column."],
  "us.ssn_dashed": SSN_HELP,
  "us.ssn_plain": SSN_HELP,
  "composite.pii_table_dump": ["Table of personal data", "Several personal columns in one file, typically a customer export. This is the shape of a real data leak.", "Remove the file. If it is already committed, scan the history and rewrite it."],
  "composite.multi_pii_line": ["Several kinds of personal data on one line", "One line that mixes, for example, a name, an email and a phone number is a complete personal record.", "Remove the line, or replace the values with generated ones."],
  "binary.sqlite_db": ["SQLite database", "A database file inside the repository usually holds real records, and the values are not visible in a diff.", "Keep it out of Git (add it to .gitignore) and ship a schema plus seed data instead."],
  "binary.archive": ["Archive or compressed dump", "Archives hide their contents from code review and may contain uninspected personal data.", "Remove the archive, or unpack and clean it before committing."],
};
const CATEGORY_HELP = {
  pci: ["Payment data", "Payment details can be used for fraud and are regulated by PCI DSS.", "Remove it and use test values or tokens."],
  national_id: ["Government identifier", "National ID numbers identify a person for life and cannot be replaced.", "Remove it, and use documented fake numbers in tests."],
  contact: ["Personal contact data", "Contact details link a record to a real person.", "Replace with generated values."],
  binary_dump: ["Binary data file", "Binary files hide their content from review.", "Keep it out of Git and ship synthetic data."],
};

function ruleHelp(f) {
  const own = RULE_HELP[f.rule_id] || CATEGORY_HELP[f.category];
  const catalog = state.rules.find((r) => r.id === f.rule_id);
  if (own) return { title: own[0], what: catalog ? catalog.description : "", why: own[1], fix: own[2] };
  return {
    title: formatRuleName(f.rule_id),
    what: catalog ? catalog.description : "",
    why: "This matches a pattern for personal or payment data.",
    fix: "Check the value. If it is real, remove it; if it is test data, ignore it.",
  };
}

function verdictBadge(v) {
  switch (v) {
    case "HardBlock":
      return '<span class="badge badge-hard">HARD_BLOCK</span>';
    case "Block":
      return '<span class="badge badge-block">BLOCK</span>';
    case "Warn":
      return '<span class="badge badge-warn">WARN</span>';
    case "SuppressedByAi":
      return '<span class="badge badge-ai">SUPPRESSED_AI</span>';
    default:
      return '<span class="badge badge-ignored">IGNORED</span>';
  }
}

function renderFindings() {
  const chip = el("active-filter-chip");
  const chipParts = [];
  if (state.categoryFilter) chipParts.push(`category=${state.categoryFilter}`);
  if (state.fileFilter) chipParts.push(`file=${splitFilePath(state.fileFilter).name}`);
  if (state.fingerprintFilter) chipParts.push(`value=${state.fingerprintLabel || "selected"}`);
  if (chipParts.length > 0) {
    el("active-filter-text").textContent = chipParts.join(" · ");
    chip.classList.remove("hidden");
  } else {
    chip.classList.add("hidden");
  }

  const q = state.searchQuery.trim().toLowerCase();
  const filtered = [];
  for (let i = 0; i < state.findings.length; i++) {
    const f = state.findings[i];
    if (state.verdictFilter === "blocking" && f.verdict !== "HardBlock" && f.verdict !== "Block") continue;
    if (state.verdictFilter === "warn" && f.verdict !== "Warn") continue;
    if (state.verdictFilter === "ignored" && f.verdict !== "Ignored" && f.verdict !== "SuppressedByAi") continue;
    if (state.categoryFilter && f.category !== state.categoryFilter) continue;
    if (state.fileFilter && f.location.path !== state.fileFilter) continue;
    if (state.fingerprintFilter && f.redacted.fingerprint !== state.fingerprintFilter) continue;
    if (q) {
      const oid = f.location.commit_oid || "";
      if (
        !f.location.path.toLowerCase().includes(q) &&
        !f.rule_id.toLowerCase().includes(q) &&
        !oid.toLowerCase().includes(q)
      ) {
        continue;
      }
    }
    filtered.push({ f, idx: i });
  }

  const shown = filtered.slice(0, state.renderLimit);
  el("findings-meta").textContent = `Showing ${shown.length} of ${filtered.length} matching findings (click a row for details)`;

  const tbody = el("findings-tbody");
  tbody.innerHTML = shown
    .map(({ f, idx }) => {
      const { name } = splitFilePath(f.location.path);
      const line = f.location.line ? `:${f.location.line}` : "";
      const oid = f.location.commit_oid ? ` @${f.location.commit_oid.slice(0, 7)}` : "";
      const matchCell = f.redacted.preview
        ? `<span class="unique-val mono">${escapeHtml(f.redacted.preview)}</span>`
        : `<span class="muted">Hidden (${f.redacted.length} chars)</span>`;
      const selectedCls = state.selectedFindingIdx === idx ? "selected" : "";
      return `<tr class="${selectedCls}" data-idx="${idx}">
        <td>${verdictBadge(f.verdict)}</td>
        <td class="mono" title="${escapeHtml(f.rule_id)}">${escapeHtml(formatRuleName(f.rule_id))}</td>
        <td class="mono" title="${escapeHtml(f.location.path)}"><span class="file-name">${escapeHtml(name)}${escapeHtml(line)}${escapeHtml(oid)}</span></td>
        <td class="mono muted">${escapeHtml(f.category)}</td>
        <td>${matchCell}</td>
      </tr>`;
    })
    .join("");

  tbody.querySelectorAll("tr").forEach((tr) => {
    tr.addEventListener("click", () => {
      state.selectedFindingIdx = Number(tr.dataset.idx);
      renderFindings();
      renderInspector();
    });
  });

  const moreWrap = el("findings-more-wrap");
  if (filtered.length > shown.length) moreWrap.classList.remove("hidden");
  else moreWrap.classList.add("hidden");
}

function renderInspector() {
  const insp = el("inspector");
  if (state.selectedFindingIdx === null || !state.findings[state.selectedFindingIdx]) {
    insp.classList.add("hidden");
    return;
  }
  const f = state.findings[state.selectedFindingIdx];
  insp.classList.remove("hidden");
  el("insp-verdict").innerHTML = verdictBadge(f.verdict);
  const help = ruleHelp(f);
  el("insp-rule").textContent = help.title;
  el("insp-id").textContent = f.rule_id;
  const desc = f.rule_description || help.what;
  el("insp-desc").textContent = desc;
  el("insp-desc").classList.toggle("hidden", !desc);
  el("insp-why").textContent = help.why;
  el("insp-fix").textContent = help.fix;
  el("insp-full-path").textContent = f.location.path;
  const virtual = f.location.path.startsWith("<");
  el("btn-insp-reveal").disabled = virtual;
  el("btn-insp-ignore").disabled = virtual;
  el("insp-linecol").textContent = f.location.line
    ? `${f.location.line}${f.location.column ? `:${f.location.column}` : ""}`
    : "—";
  el("insp-cat").textContent = f.category;
  el("insp-len").textContent = `${f.redacted.length} chars`;
  el("insp-oid").textContent = f.location.commit_oid ? f.location.commit_oid.slice(0, 12) : "—";
  el("insp-fp").textContent = f.redacted.fingerprint;

  if (f.redacted.preview) {
    el("insp-preview").textContent = f.redacted.preview;
    el("insp-preview-wrap").classList.remove("hidden");
  } else {
    el("insp-preview-wrap").classList.add("hidden");
  }

  const reasons = [];
  if (f.suppression_reason) reasons.push(`suppression=${f.suppression_reason}`);
  if (f.ai_decision) reasons.push(`ai=${JSON.stringify(f.ai_decision)}`);
  if (reasons.length > 0) {
    el("insp-reason").textContent = reasons.join(" | ");
    el("insp-reason-wrap").classList.remove("hidden");
  } else {
    el("insp-reason-wrap").classList.add("hidden");
  }
}

function getFilteredUnique() {
  const q = state.uniqueSearch.trim().toLowerCase();
  const list = [];
  for (const entry of state.uniqueMap.values()) {
    if (!state.uniqueIncludeIgnored && verdictRank(entry.topVerdict) < 3) continue;
    if (state.uniqueTypeFilter !== "all" && entry.entityType !== state.uniqueTypeFilter) continue;
    if (q) {
      const valMatch = entry.preview && entry.preview.toLowerCase().includes(q);
      const ruleMatch = entry.rule_id.toLowerCase().includes(q);
      const fpMatch = entry.fingerprint.toLowerCase().includes(q);
      let fileMatch = false;
      if (!valMatch && !ruleMatch && !fpMatch) {
        for (const p of entry.files) {
          if (p.toLowerCase().includes(q)) {
            fileMatch = true;
            break;
          }
        }
      }
      if (!valMatch && !ruleMatch && !fpMatch && !fileMatch) continue;
    }
    list.push(entry);
  }
  list.sort((a, b) => {
    const vd = verdictRank(b.topVerdict) - verdictRank(a.topVerdict);
    if (vd !== 0) return vd;
    if (b.count !== a.count) return b.count - a.count;
    return a.rule_id.localeCompare(b.rule_id);
  });
  return list;
}

function renderUnique() {
  const filtered = getFilteredUnique();
  const shown = filtered.slice(0, 500);
  const meta = el("unique-meta");
  if (state.uniqueMap.size === 0) {
    meta.textContent = "Run a scan to collect unique emails, phones, cards, and IDs.";
  } else {
    meta.textContent = `Showing ${shown.length} of ${filtered.length} unique values (${state.uniqueMap.size} total deduplicated)`;
  }

  const tbody = el("unique-tbody");
  tbody.innerHTML = shown
    .map((e) => {
      const displayVal = e.preview
        ? `<span class="unique-val mono">${escapeHtml(e.preview)}</span>`
        : `<span class="muted">Hidden (${e.length} chars)</span>`;
      const copyVal = e.preview || e.fingerprint;
      return `<tr data-fp="${escapeHtml(e.fingerprint)}" data-label="${escapeHtml(e.preview || "")}">
        <td>${displayVal}</td>
        <td class="mono" title="${escapeHtml(e.rule_id)}">${escapeHtml(formatRuleName(e.rule_id))}</td>
        <td>${verdictBadge(e.topVerdict)}</td>
        <td class="mono">${e.count}</td>
        <td class="mono">${e.files.size}</td>
        <td><button class="btn-secondary btn-copy-mini" data-copy="${escapeHtml(copyVal)}">Copy</button></td>
      </tr>`;
    })
    .join("");

  tbody.querySelectorAll(".btn-copy-mini").forEach((btn) => {
    btn.addEventListener("click", (ev) => {
      ev.stopPropagation();
      navigator.clipboard?.writeText(btn.dataset.copy);
      showToast("Copied value to clipboard");
    });
  });

  tbody.querySelectorAll("tr").forEach((tr) => {
    tr.addEventListener("click", () => {
      state.fingerprintFilter = tr.dataset.fp;
      state.fingerprintLabel = tr.dataset.label || null;
      state.categoryFilter = null;
      state.fileFilter = null;
      setVerdictFilter("all");
      setTab("findings");
    });
  });
}

function renderLogs() {
  const viewer = el("logs-viewer");
  viewer.textContent = state.logs.join("\n");
  if (el("opt-autoscroll").checked) {
    viewer.scrollTop = viewer.scrollHeight;
  }

  const badges = el("skipped-badges");
  if (state.summary && state.summary.skipped > 0) {
    el("skipped-total-label").textContent = `${state.summary.skipped} total`;
    badges.innerHTML = Object.entries(state.summary.skipped_by_reason || {})
      .map(([k, v]) => `<span class="skip-badge">${escapeHtml(k)}=${v}</span>`)
      .join("");
  } else {
    el("skipped-total-label").textContent = "0 total";
    badges.innerHTML = '<span class="muted">No skipped files reported.</span>';
  }
}

function renderRules() {
  const q = state.rulesSearch.trim().toLowerCase();
  const filtered = state.rules.filter((r) => {
    if (state.rulesCategory !== "all" && r.category !== state.rulesCategory) return false;
    if (q && !r.id.toLowerCase().includes(q) && !r.description.toLowerCase().includes(q)) return false;
    return true;
  });
  el("rules-meta").textContent =
    state.rules.length === 0
      ? "No rules loaded — verify veripii binary path in Advanced Options."
      : `Showing ${filtered.length} of ${state.rules.length} built-in rules`;
  el("rules-tbody").innerHTML = filtered
    .map(
      (r) => `<tr>
        <td class="mono" title="${escapeHtml(r.id)}">${escapeHtml(formatRuleName(r.id))}</td>
        <td class="mono muted">${escapeHtml(r.category)}</td>
        <td>${escapeHtml(r.description)}</td>
      </tr>`
    )
    .join("");
}

async function refreshEngineAndRules() {
  const binary = el("binary-input").value.trim();
  try {
    const info = await invoke("check_engine", { binary });
    const dot = el("engine-dot");
    const label = el("engine-label");
    if (info.found) {
      const custom = info.trust === "custom";
      dot.className = custom ? "engine-dot err" : "engine-dot ok";
      label.textContent = (info.version || "veripii ready") + (custom ? " · custom, not verified" : "");
      el("modal-model-info").textContent = info.model_info || "Built-in weights active.";
      try {
        state.rules = await invoke("list_rules", { binary });
        el("nav-rules-count").textContent = state.rules.length;
        if (state.activeTab === "rules") renderRules();
        if (state.selectedFindingIdx !== null) renderInspector();
      } catch (_) {}
    } else {
      dot.className = "engine-dot err";
      label.textContent = "Scanner unavailable";
      if (info.error) showToast(info.error);
      el("modal-model-info").textContent = info.error || "veripii binary not found.";
    }
  } catch (err) {
    el("engine-dot").className = "engine-dot err";
    el("engine-label").textContent = "CLI error";
    el("modal-model-info").textContent = String(err);
  }
}

function buildMarkdownReport() {
  const target = state.scan?.target || ".";
  const mode = state.scan?.mode || "—";
  const now = new Date().toISOString();
  const lines = [
    `# veripii Security Audit Report`,
    ``,
    `- **Target:** \`${target}\``,
    `- **Mode:** \`${mode}\``,
    `- **Generated:** ${now}`,
    `- **Verdict:** ${el("verdict-title").textContent}`,
    ``,
    `## Summary`,
    ``,
    `| Metric | Count |`,
    `| :--- | ---: |`,
    `| HARD_BLOCK | ${state.counts.hard} |`,
    `| BLOCK | ${state.counts.block} |`,
    `| WARN | ${state.counts.warn} |`,
    `| AI Suppressed | ${state.counts.ai} |`,
    `| Ignored | ${state.counts.ignored} |`,
    `| Skipped | ${state.counts.skipped} |`,
    ``,
  ];
  if (state.findings.length > 0) {
    lines.push(
      `## Findings (${state.findings.length})`,
      ``,
      `| Verdict | Rule | Location | Line | Length | Fingerprint |`,
      `| :--- | :--- | :--- | ---: | ---: | :--- |`
    );
    for (const f of state.findings.slice(0, 1000)) {
      const loc = f.location.path.replaceAll("|", "\\|");
      lines.push(
        `| ${f.verdict} | \`${f.rule_id}\` | \`${loc}\` | ${f.location.line ?? "—"} | ${f.redacted.length} | \`${f.redacted.fingerprint.slice(0, 12)}\` |`
      );
    }
    if (state.findings.length > 1000) {
      lines.push(``, `_Truncated to first 1,000 findings._`);
    }
  }
  return lines.join("\n");
}

function csvCell(v) {
  const s = String(v ?? "");
  if (s.includes(",") || s.includes('"') || s.includes("\n")) {
    return `"${s.replaceAll('"', '""')}"`;
  }
  return s;
}

function buildCsvReport() {
  const header = ["verdict", "rule_id", "category", "path", "line", "column", "commit_oid", "length", "fingerprint"].join(",");
  const rows = state.findings.map((f) =>
    [
      f.verdict,
      f.rule_id,
      f.category,
      f.location.path,
      f.location.line ?? "",
      f.location.column ?? "",
      f.location.commit_oid ?? "",
      f.redacted.length,
      f.redacted.fingerprint,
    ]
      .map(csvCell)
      .join(",")
  );
  return [header, ...rows].join("\n");
}

async function runExport(kind) {
  el("export-menu").classList.add("hidden");
  let defaultName = "veripii-report.json";
  let content = "";
  if (kind === "md") {
    defaultName = "veripii-audit-report.md";
    content = buildMarkdownReport();
  } else if (kind === "csv") {
    defaultName = "veripii-findings.csv";
    content = buildCsvReport();
  } else {
    content = JSON.stringify({ summary: state.summary, findings: state.findings }, null, 2);
  }
  try {
    const savedPath = await invoke("export_report", { defaultName, content });
    if (savedPath) showToast(`Saved ${splitFilePath(savedPath).name}`);
  } catch (err) {
    showToast(String(err));
  }
}

let timerId = null;
function resetThrottleTimer() {
  if (timerId) clearInterval(timerId);
  timerId = setInterval(() => {
    if (
      state.running ||
      state.dirtyUi ||
      state.pendingFindings.length > 0 ||
      state.pendingLogs.length > 0 ||
      state.pendingSummary !== null
    ) {
      flushPending();
    }
  }, state.throttleMs);
}

function showScanNotice(msg) {
  const noticeEl = el("fallback-notice");
  noticeEl.textContent = msg;
  noticeEl.classList.toggle("hidden", !msg);
  if (msg) showToast(msg);
}

// Returns false when the Git audit must not start. Never switches to a Files
// scan on its own: that would skip history and could report "Clean".
async function prepareGitTarget(targetPath) {
  const meta = await invoke("inspect_target", { path: targetPath });
  const { kind, root, error } = meta.git;
  if (kind === "none") {
    const reason = meta.exists ? error : "Target path does not exist.";
    showScanNotice(`Git audit not started: ${reason} Choose Files to scan without history.`);
    return false;
  }
  if (kind === "bare" && state.gitKind === "git_diff" && el("git-diff-mode").value === "staged") {
    showScanNotice("Git audit not started: a bare repository has no staged changes.");
    return false;
  }
  if (kind === "subdir") {
    el("target-input").value = root;
    await loadConfig();
    showScanNotice(`${targetPath} is inside a repository. Auditing the whole repository: ${root}`);
  }
  return true;
}

async function startScan() {
  if (state.running || state.starting) return;
  state.starting = true;
  try {
    await runScan();
  } catch (err) {
    showScanNotice(String(err));
  } finally {
    state.starting = false;
  }
}

async function runScan() {
  const targetPath = el("target-input").value.trim();
  if (!targetPath) {
    showToast("Please choose a folder, file, or path to scan.");
    return;
  }
  showScanNotice("");
  if (state.mode === "git_history" && !(await prepareGitTarget(targetPath))) return;
  const req = { ...buildScanRequest(), scan_id: Date.now() };
  state.scan = { id: req.scan_id, target: req.target, mode: req.mode };
  state.findings = [];
  state.logs = [];
  state.summary = null;
  state.selectedFindingIdx = null;
  state.fingerprintFilter = null;
  state.fingerprintLabel = null;
  state.uniqueMap.clear();
  state.pendingFindings = [];
  state.pendingLogs = [];
  state.pendingSummary = null;
  state.pendingProgress = null;
  state.renderLimit = 200;
  state.counts = { hard: 0, block: 0, warn: 0, ai: 0, ignored: 0, skipped: 0 };
  state.byCategory.clear();
  state.byFileCat.clear();

  el("inspector").classList.add("hidden");
  el("quick-start").classList.add("hidden");
  el("verdict-banner").className = "verdict-banner scanning";
  el("scan-blocks").classList.remove("hidden");
  el("scan-progress-bar").classList.remove("hidden");
  el("verdict-title").textContent = "Scanning in progress";
  el("verdict-sub").textContent = "Streaming findings locally with zero network access.";
  el("commit-date-pill").classList.add("hidden");
  el("progress-detail").textContent = "Starting veripii...";
  el("status-text").textContent = "Scanning";
  el("status-dot").className = "status-dot running";
  el("btn-start").classList.add("hidden");
  el("btn-stop").classList.remove("hidden");
  state.running = true;
  renderAll();

  try {
    await invoke("start_scan", { req });
  } catch (err) {
    state.running = false;
    el("scan-blocks").classList.add("hidden");
    el("scan-progress-bar").classList.add("hidden");
    el("status-text").textContent = "Error";
    el("status-dot").className = "status-dot alert";
    el("progress-detail").textContent = String(err);
    el("verdict-banner").className = "verdict-banner alert";
    el("verdict-title").textContent = "Scan failed to start";
    el("verdict-sub").textContent = String(err);
    el("btn-start").classList.remove("hidden");
    el("btn-stop").classList.add("hidden");
  }
}

async function stopScan() {
  await invoke("stop_scan");
}

async function loadConfig() {
  const target = el("target-input").value.trim();
  try {
    el("cfg-editor").value = await invoke("load_config", { target });
    el("cfg-status").textContent = "Loaded";
    el("cfg-status").className = "cfg-status ok";
  } catch (err) {
    el("cfg-status").textContent = String(err);
    el("cfg-status").className = "cfg-status err";
  }
}

async function saveConfig() {
  const target = el("target-input").value.trim();
  const content = el("cfg-editor").value;
  try {
    const msg = await invoke("save_config", { target, content });
    el("cfg-status").textContent = msg;
    el("cfg-status").className = "cfg-status ok";
    showToast(msg);
  } catch (err) {
    el("cfg-status").textContent = String(err);
    el("cfg-status").className = "cfg-status err";
  }
}

async function validateConfig() {
  const binary = el("binary-input").value.trim();
  const content = el("cfg-editor").value;
  try {
    const res = await invoke("validate_config", { binary, content });
    el("cfg-status").textContent = res.output;
    el("cfg-status").className = res.ok ? "cfg-status ok" : "cfg-status err";
  } catch (err) {
    el("cfg-status").textContent = String(err);
    el("cfg-status").className = "cfg-status err";
  }
}

async function handleDroppedPath(path) {
  el("drop-overlay").classList.add("hidden");
  if (!path) return;
  try {
    const meta = await invoke("inspect_target", { path });
    el("target-input").value = meta.path;
    if (meta.recommended_mode === "git_history") {
      setMode("git_history");
      setGitKind("git_history");
    } else {
      setMode(meta.recommended_mode);
    }
    await loadConfig();
    showToast(`Loaded ${meta.name} (${meta.recommended_mode})`);
    if (!state.running) startScan();
  } catch (err) {
    showToast(String(err));
  }
}

function setVerdict(banner, dot, title, sub) {
  el("verdict-banner").className = `verdict-banner ${banner}`.trim();
  el("status-dot").className = `status-dot ${dot}`.trim();
  el("verdict-title").textContent = title;
  el("verdict-sub").textContent = sub;
}

// `outcome` is decided by the backend (outcome.rs).
function showFinished({ exit_code, outcome }) {
  flushPending();
  state.running = false;
  el("scan-blocks").classList.add("hidden");
  el("scan-progress-bar").classList.add("hidden");
  el("btn-start").classList.remove("hidden");
  el("btn-stop").classList.add("hidden");
  el("status-text").textContent =
    outcome === "stopped" ? "Stopped" : `Done (exit=${exit_code ?? "?"})`;

  const blocking = state.counts.hard + state.counts.block;
  const lastErr = [...state.logs].reverse().find((l) => l.trim().length > 0);
  let verdictKind = null;
  if (outcome === "stopped") {
    setVerdict("", "", "Scan stopped by user", `${state.findings.length} findings collected before stopping.`);
  } else if (outcome === "clean") {
    verdictKind = "clean";
    const skipped = state.counts.skipped;
    setVerdict(
      "clean",
      "done",
      "Clean — No blocking or warning PII/PCI detected",
      skipped > 0
        ? `${skipped} item(s) were skipped and not checked — see Logs & Skipped.`
        : "All scanned targets passed local verification."
    );
  } else if (outcome === "review_needed") {
    verdictKind = "warn";
    setVerdict("warn", "warn", `Review Needed — ${state.counts.warn} warning finding(s)`, "No blocking leaks found, but warnings remain.");
  } else if (outcome === "action_required") {
    verdictKind = "alert";
    setVerdict(
      "alert",
      "alert",
      blocking > 0
        ? `Action Required — ${blocking} blocking finding(s) detected`
        : "Action Required — the scan policy failed (inline veripii:allow in use)",
      "Review Findings to inspect locations or add exclusions."
    );
  } else if (outcome === "incomplete") {
    verdictKind = "incomplete";
    setVerdict("alert", "alert", "Scan incomplete — errors or skipped items (exit=2)", lastErr || "Check Logs & Skipped for details.");
  } else {
    verdictKind = "failed";
    setVerdict("alert", "alert", "Scan failed — results cannot be trusted", lastErr || "veripii ended without a report.");
  }

  if (verdictKind && state.scan) {
    saveRecentScan({
      target: state.scan.target,
      name: splitFilePath(state.scan.target).name || state.scan.target,
      mode: state.scan.mode,
      verdict: verdictKind,
      blocking,
      warn: state.counts.warn,
    });
  }
  if (state.summary) {
    const mb = (state.summary.bytes_scanned / (1024 * 1024)).toFixed(2);
    el("progress-detail").textContent = `units=${state.summary.units_scanned} (${mb} MB) · ${state.summary.duration_ms} ms`;
  }
}

async function init() {
  loadTheme();
  loadSidebarStates();
  loadRecentScans();

  const defaults = await invoke("default_paths");
  el("binary-input").value = defaults.binary;
  el("target-input").value = defaults.target;
  await Promise.all([loadConfig(), refreshEngineAndRules()]);

  document.querySelectorAll(".nav-btn").forEach((b) => {
    b.addEventListener("click", () => setTab(b.dataset.tab));
  });
  document.querySelectorAll(".seg-btn").forEach((b) => {
    b.addEventListener("click", () => setMode(b.dataset.mode));
  });
  document.querySelectorAll(".sub-seg-btn").forEach((b) => {
    b.addEventListener("click", () => setGitKind(b.dataset.gitKind));
  });
  document.querySelectorAll(".cat-chip").forEach((b) => {
    b.addEventListener("click", () => {
      const cat = b.dataset.cat;
      if (state.selectedCategories.has(cat)) {
        if (state.selectedCategories.size === 1) return;
        state.selectedCategories.delete(cat);
        b.classList.remove("active");
      } else {
        state.selectedCategories.add(cat);
        b.classList.add("active");
      }
    });
  });
  document.querySelectorAll(".filter-pill[data-verdict]").forEach((b) => {
    b.addEventListener("click", () => {
      setVerdictFilter(b.dataset.verdict);
      renderFindings();
    });
  });
  document.querySelectorAll("#rules-cat-pills .filter-pill").forEach((b) => {
    b.addEventListener("click", () => {
      state.rulesCategory = b.dataset.ruleCat;
      document.querySelectorAll("#rules-cat-pills .filter-pill").forEach((p) => p.classList.remove("active"));
      b.classList.add("active");
      renderRules();
    });
  });

  document.querySelectorAll(".kpi-btn").forEach((btn) => {
    btn.addEventListener("click", () => {
      if (btn.dataset.kpiTab) {
        setTab(btn.dataset.kpiTab);
      } else if (btn.dataset.kpiVerdict) {
        state.categoryFilter = null;
        state.fileFilter = null;
        setVerdictFilter(btn.dataset.kpiVerdict);
        setTab("findings");
      }
    });
  });

  const syncAiUi = () => {
    const enabled = el("opt-ai").checked;
    el("ai-threshold-row").classList.toggle("hidden", !enabled);
    const pill = el("btn-ai-top");
    pill.textContent = enabled ? "AI: ON" : "AI: OFF";
    pill.classList.toggle("active", enabled);
  };
  el("opt-ai").addEventListener("change", syncAiUi);
  el("btn-ai-top").addEventListener("click", () => {
    el("opt-ai").checked = !el("opt-ai").checked;
    syncAiUi();
  });
  syncAiUi();
  el("ai-threshold").addEventListener("input", (e) => {
    el("ai-threshold-val").textContent = Number(e.target.value).toFixed(2);
  });

  el("binary-input").addEventListener("change", refreshEngineAndRules);
  el("target-input").addEventListener("change", loadConfig);
  const syncGitDiffFields = () => {
    const row = el("git-diff-fields").querySelector(".row-2");
    if (row) row.classList.toggle("hidden", el("git-diff-mode").value === "staged");
  };
  el("git-diff-mode").addEventListener("change", syncGitDiffFields);
  syncGitDiffFields();
  el("btn-pick-binary").addEventListener("click", async () => {
    const picked = await invoke("pick_binary");
    if (picked) {
      el("binary-input").value = picked;
      await refreshEngineAndRules();
      showToast(`Using binary: ${splitFilePath(picked).name}`);
    }
  });

  el("btn-theme").addEventListener("click", () => {
    const isLight = document.documentElement.getAttribute("data-theme") === "light";
    applyTheme(isLight ? "dark" : "light");
  });

  el("btn-toggle-left").addEventListener("click", () => {
    applySidebarState("left", !el("left-sidebar").classList.contains("hidden"));
  });
  el("btn-toggle-right").addEventListener("click", () => {
    applySidebarState("right", !el("right-sidebar").classList.contains("hidden"));
  });
  el("btn-close-right").addEventListener("click", () => {
    applySidebarState("right", true);
  });

  el("btn-clear-recent").addEventListener("click", (e) => {
    e.preventDefault();
    e.stopPropagation();
    state.recentScans = [];
    try {
      localStorage.removeItem(RECENT_STORAGE_KEY);
    } catch (_) {}
    renderRecentScans();
  });

  const openModal = () => el("ai-modal").classList.remove("hidden");
  const closeModal = () => el("ai-modal").classList.add("hidden");
  el("btn-ai-help").addEventListener("click", openModal);
  el("btn-offline-pill").addEventListener("click", openModal);
  el("btn-modal-close").addEventListener("click", closeModal);
  el("ai-modal").addEventListener("click", (e) => {
    if (e.target === el("ai-modal")) closeModal();
  });

  const pickFolderIntoTarget = async (modeAfter) => {
    const picked = await invoke("pick_folder");
    if (picked) {
      el("target-input").value = picked;
      if (modeAfter) setMode(modeAfter);
      await loadConfig();
      showToast(`Selected folder: ${splitFilePath(picked).name}`);
    }
  };
  const pickFileIntoTarget = async (modeAfter) => {
    const picked = await invoke("pick_file");
    if (picked) {
      el("target-input").value = picked;
      if (modeAfter) setMode(modeAfter);
      await loadConfig();
      showToast(`Selected file: ${splitFilePath(picked).name}`);
    }
  };

  el("btn-pick-folder").addEventListener("click", () => pickFolderIntoTarget(null));
  el("btn-pick-file").addEventListener("click", () => pickFileIntoTarget(null));
  el("qs-folder").addEventListener("click", () => pickFolderIntoTarget("fs"));
  el("qs-file").addEventListener("click", () => pickFileIntoTarget("fs"));
  el("qs-git").addEventListener("click", () => pickFolderIntoTarget("git_history"));
  el("qs-image").addEventListener("click", () => pickFileIntoTarget("image"));

  el("btn-repo-footer").addEventListener("click", () => invoke("open_repo_url"));

  el("btn-copy-cli").addEventListener("click", async () => {
    try {
      const cmd = await invoke("preview_cli_command", { req: buildScanRequest() });
      await navigator.clipboard?.writeText(cmd);
      showToast("Copied CLI command to clipboard");
    } catch (err) {
      showToast(String(err));
    }
  });

  el("btn-export-menu").addEventListener("click", (e) => {
    e.stopPropagation();
    el("export-menu").classList.toggle("hidden");
  });
  document.querySelectorAll(".dropdown-item[data-export]").forEach((btn) => {
    btn.addEventListener("click", () => runExport(btn.dataset.export));
  });
  document.addEventListener("click", (e) => {
    if (!e.target.closest(".export-wrap")) {
      el("export-menu").classList.add("hidden");
    }
  });

  el("btn-start").addEventListener("click", startScan);
  el("btn-stop").addEventListener("click", stopScan);
  el("btn-clear-filter").addEventListener("click", () => {
    state.categoryFilter = null;
    state.fileFilter = null;
    state.fingerprintFilter = null;
    state.fingerprintLabel = null;
    renderFindings();
  });
  document.querySelectorAll("#unique-type-pills .filter-pill").forEach((b) => {
    b.addEventListener("click", () => {
      state.uniqueTypeFilter = b.dataset.utype;
      document.querySelectorAll("#unique-type-pills .filter-pill").forEach((p) => p.classList.remove("active"));
      b.classList.add("active");
      renderUnique();
    });
  });
  el("opt-unique-include-ignored").addEventListener("change", (e) => {
    state.uniqueIncludeIgnored = e.target.checked;
    renderUnique();
  });
  el("unique-search").addEventListener("input", (e) => {
    state.uniqueSearch = e.target.value;
    renderUnique();
  });
  el("btn-unique-copy").addEventListener("click", async () => {
    const items = getFilteredUnique().map((e) => e.preview || e.fingerprint);
    if (items.length === 0) {
      showToast("No unique values to copy.");
      return;
    }
    await navigator.clipboard?.writeText(items.join("\n"));
    showToast(`Copied ${items.length} unique value(s)`);
  });
  el("btn-unique-csv").addEventListener("click", async () => {
    const items = getFilteredUnique();
    if (items.length === 0) {
      showToast("No unique values to export.");
      return;
    }
    const header = [
      "value",
      "fingerprint",
      "length",
      "rule_id",
      "category",
      "top_verdict",
      "occurrences",
      "files_count",
      "sample_files",
    ].join(",");
    const rows = items.map((e) =>
      [
        e.preview || "",
        e.fingerprint,
        e.length,
        e.rule_id,
        e.category,
        e.topVerdict,
        e.count,
        e.files.size,
        Array.from(e.files).slice(0, 5).join("; "),
      ]
        .map(csvCell)
        .join(",")
    );
    try {
      const savedPath = await invoke("export_report", {
        defaultName: "veripii-unique-values.csv",
        content: [header, ...rows].join("\n"),
      });
      if (savedPath) showToast(`Saved ${splitFilePath(savedPath).name}`);
    } catch (err) {
      showToast(String(err));
    }
  });
  el("search-input").addEventListener("input", (e) => {
    state.searchQuery = e.target.value;
    state.renderLimit = 200;
    renderFindings();
  });
  el("rules-search").addEventListener("input", (e) => {
    state.rulesSearch = e.target.value;
    renderRules();
  });
  el("btn-show-more").addEventListener("click", () => {
    state.renderLimit += 200;
    renderFindings();
  });

  el("btn-insp-close").addEventListener("click", () => {
    state.selectedFindingIdx = null;
    el("inspector").classList.add("hidden");
    renderFindings();
  });
  el("btn-insp-reveal").addEventListener("click", async () => {
    const f = state.findings[state.selectedFindingIdx];
    if (!f) return;
    try {
      const note = await invoke("reveal_finding_file", {
        target: state.scan.target,
        findingPath: f.location.path,
      });
      if (note) showToast(note);
    } catch (err) {
      showToast(String(err));
    }
  });
  el("btn-insp-copy").addEventListener("click", () => {
    const f = state.findings[state.selectedFindingIdx];
    if (!f) return;
    const line = f.location.line ? `:${f.location.line}` : "";
    navigator.clipboard?.writeText(`${f.location.path}${line}`);
    showToast("Copied path to clipboard");
  });
  el("btn-insp-ignore").addEventListener("click", async () => {
    const f = state.findings[state.selectedFindingIdx];
    if (!f) return;
    try {
      // Written to the currently selected target on purpose, so the same
      // exclusion can be applied to similar projects.
      const msg = await invoke("append_exclude_path", {
        target: el("target-input").value.trim() || state.scan.target,
        scannedTarget: state.scan.target,
        findingPath: f.location.path,
      });
      await loadConfig();
      showToast(msg);
    } catch (err) {
      showToast(String(err));
    }
  });

  el("throttle-select").addEventListener("change", (e) => {
    state.throttleMs = Number(e.target.value) || 150;
    resetThrottleTimer();
  });
  el("btn-cfg-reload").addEventListener("click", loadConfig);
  el("btn-cfg-save").addEventListener("click", saveConfig);
  el("btn-cfg-validate").addEventListener("click", validateConfig);

  document.addEventListener("keydown", (e) => {
    const tag = (e.target && e.target.tagName) || "";
    const typing = tag === "INPUT" || tag === "TEXTAREA" || tag === "SELECT";
    if ((e.metaKey || e.ctrlKey) && e.key === "Enter") {
      e.preventDefault();
      if (state.running) stopScan();
      else startScan();
      return;
    }
    if ((e.metaKey || e.ctrlKey) && e.key >= "1" && e.key <= "6") {
      e.preventDefault();
      setTab(TABS[Number(e.key) - 1]);
      return;
    }
    if ((e.metaKey || e.ctrlKey) && e.key === "[") {
      e.preventDefault();
      applySidebarState("left", !el("left-sidebar").classList.contains("hidden"));
      return;
    }
    if ((e.metaKey || e.ctrlKey) && e.key === "]") {
      e.preventDefault();
      applySidebarState("right", !el("right-sidebar").classList.contains("hidden"));
      return;
    }
    if (e.key === "/" && !typing) {
      e.preventDefault();
      setTab("findings");
      el("search-input").focus();
      return;
    }
    if (e.key === "Escape") {
      e.preventDefault();
      e.stopPropagation();
      if (!el("export-menu").classList.contains("hidden")) {
        el("export-menu").classList.add("hidden");
      } else if (!el("ai-modal").classList.contains("hidden")) {
        closeModal();
      } else if (state.selectedFindingIdx !== null) {
        state.selectedFindingIdx = null;
        el("inspector").classList.add("hidden");
        renderFindings();
      } else if (state.tabHistory.length > 0) {
        const prev = state.tabHistory.pop();
        setTab(prev, false);
      } else if (state.activeTab !== "overview") {
        setTab("overview", false);
      }
    }
  });

  try {
    await listen("tauri://drag-enter", () => el("drop-overlay").classList.remove("hidden"));
    await listen("tauri://drag-leave", () => el("drop-overlay").classList.add("hidden"));
    await listen("tauri://drag-drop", (ev) => {
      const paths = ev.payload && ev.payload.paths;
      if (Array.isArray(paths) && paths.length > 0) handleDroppedPath(paths[0]);
      else el("drop-overlay").classList.add("hidden");
    });
  } catch (_) {}

  // Events of an earlier scan are dropped.
  const onScanEvent = (name, handler) =>
    listen(name, (ev) => {
      if (ev.payload && ev.payload.scan_id === state.scan?.id) handler(ev.payload);
    });
  await onScanEvent("veripii:findings", ({ data }) => state.pendingFindings.push(...data));
  await onScanEvent("veripii:logs", ({ data }) => state.pendingLogs.push(...data));
  await onScanEvent("veripii:progress", ({ data }) => {
    state.pendingProgress = data;
  });
  await onScanEvent("veripii:summary", ({ data }) => {
    state.pendingSummary = data;
  });
  await onScanEvent("veripii:finished", showFinished);

  resetThrottleTimer();
}

window.addEventListener("DOMContentLoaded", init);
