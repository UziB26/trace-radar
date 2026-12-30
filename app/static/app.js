(() => {
  "use strict";

  const SAMPLE_CRASH = `Traceback (most recent call last):
  File "/usr/local/lib/python3.12/site-packages/uvicorn/protocols/http/h11_impl.py", line 408, in run_asgi
    result = await app(self.scope, self.receive, self.send)
  File "app/triager.py", line 88, in triage_error_log
    parsed = parse_error_log(redacted_log, max_lines=config.MAX_LOG_LINES)
  File "app/log_parser.py", line 245, in parse_error_log
    return ParsedCrash(detected_runtime=runtime, frames=frames)
ZeroDivisionError: division by zero while computing batch average for client alice@example.com (Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.secret_demo_token)`;

  const els = {
    llmBadgeText: document.getElementById("llm-badge-text"),
    llmStatusDot: document.getElementById("llm-status-dot"),
    streamTag: document.getElementById("stream-tag"),
    dropZone: document.getElementById("drop-zone"),
    dropOverlay: document.getElementById("drop-overlay"),
    rawLogInput: document.getElementById("raw-log-input"),
    repoPathInput: document.getElementById("repo-path-input"),
    analyzeBtn: document.getElementById("analyze-btn"),
    analyzeSpinner: document.getElementById("analyze-spinner"),
    analyzeBtnLabel: document.getElementById("analyze-btn-label"),
    sampleBtn: document.getElementById("sample-btn"),
    clearBtn: document.getElementById("clear-btn"),
    errorBanner: document.getElementById("error-banner"),
    historyList: document.getElementById("history-list"),
    historyCount: document.getElementById("history-count"),
    incidentIdTag: document.getElementById("incident-id-tag"),
    triageEmpty: document.getElementById("triage-empty"),
    triageCard: document.getElementById("triage-card"),
    cardRuntime: document.getElementById("card-runtime"),
    cardException: document.getElementById("card-exception"),
    cardRedactions: document.getElementById("card-redactions"),
    cardMetrics: document.getElementById("card-metrics"),
    confidenceArc: document.getElementById("confidence-arc"),
    confidencePct: document.getElementById("confidence-pct"),
    cardHeadline: document.getElementById("card-headline"),
    suspectBar: document.getElementById("suspect-bar"),
    suspectLocationChip: document.getElementById("suspect-location-chip"),
    suspectLocation: document.getElementById("suspect-location"),
    suspectCommitChip: document.getElementById("suspect-commit-chip"),
    suspectCommit: document.getElementById("suspect-commit"),
    cardRootCause: document.getElementById("card-root-cause"),
    cardSteps: document.getElementById("card-steps"),
    patchSection: document.getElementById("patch-section"),
    cardPatch: document.getElementById("card-patch"),
    copyPatchBtn: document.getElementById("copy-patch-btn"),
    evidenceDrawer: document.getElementById("evidence-drawer"),
    evidenceMeta: document.getElementById("evidence-meta"),
    evidenceTrace: document.getElementById("evidence-trace"),
    evidenceSnippets: document.getElementById("evidence-snippets"),
    tabBtns: document.querySelectorAll(".tab-btn"),
  };

  let state = {
    activeIncidentId: null,
    currentPatch: "",
    incidents: [],
  };

  const RING_CIRCUMFERENCE = 2 * Math.PI * 22;

  function showError(msg) {
    if (!msg) {
      els.errorBanner.classList.add("hidden");
      els.errorBanner.textContent = "";
      return;
    }
    els.errorBanner.textContent = msg;
    els.errorBanner.classList.remove("hidden");
  }

  function setLoading(loading) {
    els.analyzeBtn.disabled = loading;
    els.analyzeSpinner.classList.toggle("hidden", !loading);
    els.analyzeBtnLabel.textContent = loading ? "SCANNING..." : "ANALYZE CRASH";
  }

  function formatRelativeTime(isoString) {
    try {
      const date = new Date(isoString);
      const diffSec = Math.max(0, Math.floor((Date.now() - date.getTime()) / 1000));
      if (diffSec < 60) return `${diffSec}s ago`;
      if (diffSec < 3600) return `${Math.floor(diffSec / 60)}m ago`;
      if (diffSec < 86400) return `${Math.floor(diffSec / 3600)}h ago`;
      return date.toLocaleDateString();
    } catch {
      return "";
    }
  }

  function renderConfidence(confidence) {
    const clamped = Math.max(0, Math.min(1, Number(confidence) || 0));
    const pct = Math.round(clamped * 100);
    const offset = RING_CIRCUMFERENCE * (1 - clamped);
    els.confidencePct.textContent = `${pct}%`;
    els.confidenceArc.style.strokeDasharray = `${RING_CIRCUMFERENCE}`;
    els.confidenceArc.style.strokeDashoffset = `${offset}`;

    if (clamped >= 0.8) {
      els.confidenceArc.style.stroke = "#34d399";
    } else if (clamped >= 0.55) {
      els.confidenceArc.style.stroke = "#00d4ff";
    } else {
      els.confidenceArc.style.stroke = "#fbbf24";
    }
  }

  function renderDiffBlock(patchText) {
    els.cardPatch.innerHTML = "";
    const lines = patchText.split("\n");
    for (const line of lines) {
      const span = document.createElement("span");
      span.className = "diff-line";
      if (line.startsWith("+") && !line.startsWith("+++")) {
        span.classList.add("diff-add");
      } else if (line.startsWith("-") && !line.startsWith("---")) {
        span.classList.add("diff-del");
      } else if (line.startsWith("@@") || line.startsWith("---") || line.startsWith("+++")) {
        span.classList.add("diff-hunk");
      }
      span.textContent = line;
      els.cardPatch.appendChild(span);
    }
  }

  function renderEvidence(detail) {
    if (!detail) {
      els.evidenceMeta.textContent = "";
      els.evidenceTrace.textContent = "No redacted traceback available.";
      els.evidenceSnippets.innerHTML = "";
      return;
    }

    const snippetCount = (detail.snippets || []).length;
    els.evidenceMeta.textContent = `${snippetCount} snippet${snippetCount === 1 ? "" : "s"}`;
    els.evidenceTrace.textContent = detail.redacted_log || "(empty)";

    els.evidenceSnippets.innerHTML = "";
    if (!detail.snippets || detail.snippets.length === 0) {
      const empty = document.createElement("div");
      empty.className = "history-empty";
      empty.textContent = "No matching local source files were correlated for this trace.";
      els.evidenceSnippets.appendChild(empty);
      return;
    }

    for (const item of detail.snippets) {
      const card = document.createElement("div");
      card.className = "snippet-card";

      const header = document.createElement("div");
      header.className = "snippet-header";
      const fileEl = document.createElement("span");
      fileEl.textContent = `${item.file_path}:${item.focus_line}`;
      const rangeEl = document.createElement("span");
      rangeEl.textContent = `lines ${item.start_line}–${item.end_line}`;
      header.append(fileEl, rangeEl);
      card.appendChild(header);

      if (item.recent_commits && item.recent_commits.length > 0) {
        const ul = document.createElement("ul");
        ul.className = "snippet-commits";
        for (const commit of item.recent_commits) {
          const li = document.createElement("li");
          li.textContent = commit;
          ul.appendChild(li);
        }
        card.appendChild(ul);
      }

      const pre = document.createElement("pre");
      pre.className = "code-viewer";
      pre.textContent = item.snippet;
      card.appendChild(pre);

      els.evidenceSnippets.appendChild(card);
    }
  }

  function renderTriageCard(card, detail = null) {
    state.activeIncidentId = card.incident_id;
    state.currentPatch = card.suggested_patch || "";

    els.triageEmpty.classList.add("hidden");
    els.triageCard.classList.remove("hidden");
    els.incidentIdTag.textContent = card.incident_id.toUpperCase();

    els.cardRuntime.textContent = (card.detected_runtime || "unknown").toUpperCase();
    els.cardException.textContent = card.exception_type || "Error";
    const red = Number(card.redactions_applied) || 0;
    els.cardRedactions.textContent = `${red} secret${red === 1 ? "" : "s"} masked`;
    els.cardMetrics.textContent = `${card.total_tokens || 0} tok · ${(card.elapsed_seconds || 0).toFixed(2)}s`;

    renderConfidence(card.confidence);
    els.cardHeadline.textContent = card.summary_headline;

    const hasFile = Boolean(card.suspect_file);
    const hasCommit = Boolean(card.suspect_commit);
    els.suspectBar.classList.toggle("hidden", !hasFile && !hasCommit);

    if (hasFile) {
      els.suspectLocation.textContent = card.suspect_line
        ? `${card.suspect_file}:${card.suspect_line}`
        : card.suspect_file;
      els.suspectLocationChip.classList.remove("hidden");
    } else {
      els.suspectLocationChip.classList.add("hidden");
    }

    if (hasCommit) {
      els.suspectCommit.textContent = card.suspect_commit;
      els.suspectCommitChip.classList.remove("hidden");
    } else {
      els.suspectCommitChip.classList.add("hidden");
    }

    els.cardRootCause.textContent = card.root_cause_explanation;

    els.cardSteps.innerHTML = "";
    const steps = card.suggested_fix_steps && card.suggested_fix_steps.length > 0
      ? card.suggested_fix_steps
      : ["Inspect the highlighted stack frame and verify inputs."];
    for (const step of steps) {
      const li = document.createElement("li");
      li.textContent = step;
      els.cardSteps.appendChild(li);
    }

    if (card.suggested_patch && card.suggested_patch.trim()) {
      renderDiffBlock(card.suggested_patch.trim());
      els.patchSection.classList.remove("hidden");
    } else {
      els.patchSection.classList.add("hidden");
    }

    renderEvidence(detail);
    highlightActiveHistoryItem();
  }

  function highlightActiveHistoryItem() {
    const items = els.historyList.querySelectorAll(".history-item");
    items.forEach((node) => {
      node.classList.toggle("active", node.dataset.id === state.activeIncidentId);
    });
  }

  function renderHistory(incidents) {
    state.incidents = incidents || [];
    els.historyCount.textContent = String(state.incidents.length);
    els.historyList.innerHTML = "";

    if (state.incidents.length === 0) {
      const li = document.createElement("li");
      li.className = "history-empty";
      li.textContent = "No incidents recorded yet.";
      els.historyList.appendChild(li);
      return;
    }

    for (const card of state.incidents) {
      const li = document.createElement("li");
      li.className = "history-item";
      li.dataset.id = card.incident_id;
      if (card.incident_id === state.activeIncidentId) {
        li.classList.add("active");
      }

      const top = document.createElement("div");
      top.className = "history-item-top";

      const exc = document.createElement("span");
      exc.className = "history-item-exc";
      exc.textContent = card.exception_type;

      const rt = document.createElement("span");
      rt.className = "micro-tag";
      rt.textContent = (card.detected_runtime || "unknown").toUpperCase();
      top.append(exc, rt);

      const headline = document.createElement("p");
      headline.className = "history-item-headline";
      headline.textContent = card.summary_headline;

      const meta = document.createElement("div");
      meta.className = "history-item-meta";
      meta.textContent = `${Math.round((card.confidence || 0) * 100)}% conf · ${card.redactions_applied || 0} masked · ${formatRelativeTime(card.created_at)}`;

      li.append(top, headline, meta);
      li.addEventListener("click", () => loadIncidentDetail(card.incident_id));
      els.historyList.appendChild(li);
    }
  }

  async function loadState() {
    try {
      const resp = await fetch("/api/state");
      if (!resp.ok) throw new Error(`HTTP ${resp.status}`);
      const data = await resp.json();

      els.llmBadgeText.textContent = data.provider_badge || "Spark · ornith-1.5-35b";
      els.streamTag.textContent = data.stream_enabled ? "SSE" : "SYNC";
      els.llmStatusDot.classList.toggle("warn", !data.api_key_configured);
      els.llmStatusDot.title = data.api_key_configured
        ? "API key configured"
        : "API key not configured in environment/.env";

      if (!els.repoPathInput.value && data.default_repo_path) {
        els.repoPathInput.value = data.default_repo_path;
      }

      renderHistory(data.recent_incidents || []);
    } catch (err) {
      showError(`Failed to load HUD state: ${err.message}`);
    }
  }

  async function loadIncidentDetail(incidentId) {
    showError("");
    try {
      const resp = await fetch(`/api/incidents/${encodeURIComponent(incidentId)}`);
      if (!resp.ok) throw new Error(`HTTP ${resp.status}`);
      const detail = await resp.json();
      renderTriageCard(detail.card, detail);
    } catch (err) {
      showError(`Could not load incident ${incidentId}: ${err.message}`);
    }
  }

  async function submitTriage() {
    const rawLog = els.rawLogInput.value.trim();
    const repoPath = els.repoPathInput.value.trim();
    showError("");

    if (!rawLog) {
      showError("Paste a stack trace or error log before analyzing.");
      els.rawLogInput.focus();
      return;
    }

    setLoading(true);
    try {
      const resp = await fetch("/api/triage", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          raw_log: rawLog,
          repo_path: repoPath || null,
        }),
      });

      const payload = await resp.json().catch(() => ({}));
      if (!resp.ok) {
        throw new Error(payload.detail || `Request failed with HTTP ${resp.status}`);
      }

      renderTriageCard(payload, null);
      await Promise.all([loadState(), loadIncidentDetail(payload.incident_id)]);
    } catch (err) {
      showError(err.message);
    } finally {
      setLoading(false);
    }
  }

  // Event listeners
  els.analyzeBtn.addEventListener("click", submitTriage);

  els.rawLogInput.addEventListener("keydown", (event) => {
    if ((event.ctrlKey || event.metaKey) && event.key === "Enter") {
      event.preventDefault();
      submitTriage();
    }
  });

  els.sampleBtn.addEventListener("click", () => {
    els.rawLogInput.value = SAMPLE_CRASH;
    showError("");
    els.rawLogInput.focus();
  });

  els.clearBtn.addEventListener("click", () => {
    els.rawLogInput.value = "";
    showError("");
    els.rawLogInput.focus();
  });

  els.copyPatchBtn.addEventListener("click", async () => {
    if (!state.currentPatch) return;
    try {
      await navigator.clipboard.writeText(state.currentPatch);
      const original = els.copyPatchBtn.textContent;
      els.copyPatchBtn.textContent = "COPIED";
      setTimeout(() => {
        els.copyPatchBtn.textContent = original;
      }, 1400);
    } catch {
      showError("Clipboard access denied by browser.");
    }
  });

  // Evidence Tabs
  els.tabBtns.forEach((btn) => {
    btn.addEventListener("click", () => {
      const target = btn.dataset.tab;
      els.tabBtns.forEach((b) => b.classList.toggle("active", b === btn));
      els.evidenceTrace.classList.toggle("hidden", target !== "trace");
      els.evidenceSnippets.classList.toggle("hidden", target !== "snippets");
    });
  });

  // Drag & Drop Log Files
  ["dragenter", "dragover"].forEach((ev) => {
    els.dropZone.addEventListener(ev, (event) => {
      event.preventDefault();
      els.dropZone.classList.add("drag-active");
      els.dropOverlay.classList.remove("hidden");
    });
  });

  ["dragleave", "drop"].forEach((ev) => {
    els.dropZone.addEventListener(ev, (event) => {
      event.preventDefault();
      els.dropZone.classList.remove("drag-active");
      els.dropOverlay.classList.add("hidden");
    });
  });

  els.dropZone.addEventListener("drop", async (event) => {
    const file = event.dataTransfer?.files?.[0];
    if (!file) return;
    const text = await file.text();
    els.rawLogInput.value = text;
    showError("");
  });

  loadState();
})();
