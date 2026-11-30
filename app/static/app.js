(() => {
  const files = [
    {
      path: "app.py",
      content:
        "from fastapi import FastAPI\n" +
        "from helpers import run_user_lookup\n\n" +
        "app = FastAPI()\n\n" +
        "@app.get('/users')\n" +
        "def get_user(username: str):\n" +
        "    return run_user_lookup(username)\n",
    },
  ];
  let activeIndex = 0;
  let activeStream = null;

  const tabsEl = document.getElementById("file-tabs");
  const editorEl = document.getElementById("code-editor");
  const progressEl = document.getElementById("progress-fill");
  const statusEl = document.getElementById("status-text");
  const riskEl = document.getElementById("risk-badge");
  const findingsCountEl = document.getElementById("count-findings");
  const panelFindings = document.getElementById("panel-findings");
  const panelArch = document.getElementById("panel-architecture");
  const panelDeps = document.getElementById("panel-dependencies");
  const datasetBadge = document.getElementById("dataset-badge");
  const dialog = document.getElementById("dataset-dialog");

  function el(tag, className, text) {
    const node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined && text !== null) node.textContent = String(text);
    return node;
  }

  function renderTabs() {
    tabsEl.replaceChildren();
    files.forEach((f, idx) => {
      const btn = el("button", `tab${idx === activeIndex ? " active" : ""}`, f.path);
      btn.type = "button";
      btn.addEventListener("click", () => {
        files[activeIndex].content = editorEl.value;
        activeIndex = idx;
        editorEl.value = files[activeIndex].content;
        renderTabs();
      });
      tabsEl.appendChild(btn);
    });
    editorEl.value = files[activeIndex]?.content || "";
  }

  editorEl.addEventListener("input", () => {
    if (files[activeIndex]) files[activeIndex].content = editorEl.value;
  });

  document.getElementById("btn-add-file").addEventListener("click", () => {
    const name = window.prompt("Enter file path (e.g. helpers.py, routes.js, requirements.txt):");
    if (!name) return;
    files[activeIndex].content = editorEl.value;
    files.push({ path: name.trim(), content: "" });
    activeIndex = files.length - 1;
    renderTabs();
  });

  document.getElementById("btn-remove-file").addEventListener("click", () => {
    if (files.length <= 1) return;
    files.splice(activeIndex, 1);
    activeIndex = Math.max(0, activeIndex - 1);
    renderTabs();
  });

  document.getElementById("btn-load-sample").addEventListener("click", () => {
    files.length = 0;
    files.push(
      {
        path: "app.py",
        content:
          "from fastapi import FastAPI\n" +
          "import yaml\n" +
          "from helpers import query_user_record\n\n" +
          "app = FastAPI()\n\n" +
          "@app.get('/users')\n" +
          "def get_user(username: str):\n" +
          "    return query_user_record(username)\n\n" +
          "@app.post('/import-config')\n" +
          "def import_config(raw_yaml: str):\n" +
          "    return yaml.load(raw_yaml, Loader=yaml.Loader)\n",
      },
      {
        path: "helpers.py",
        content:
          "import sqlite3\n\n" +
          "def query_user_record(name: str):\n" +
          "    conn = sqlite3.connect('app.db')\n" +
          "    cursor = conn.cursor()\n" +
          "    cursor.execute(f\"SELECT * FROM users WHERE name = '{name}'\")\n" +
          "    return cursor.fetchall()\n",
      },
      {
        path: "requirements.txt",
        content: "fastapi==0.115.0\npyyaml==5.3.1\njinja2==2.11.2\n",
      }
    );
    activeIndex = 0;
    renderTabs();
  });

  document.querySelectorAll(".rtab").forEach((btn) => {
    btn.addEventListener("click", () => {
      document.querySelectorAll(".rtab").forEach((b) => b.classList.remove("active"));
      document.querySelectorAll(".panel").forEach((p) => p.classList.remove("active"));
      btn.classList.add("active");
      document.getElementById(`panel-${btn.dataset.tab}`).classList.add("active");
    });
  });

  function appendFinding(f) {
    const card = el("div", "card");
    const top = el("div", "card-top");
    top.appendChild(el("h3", "card-title", f.title));

    const badges = el("div", "badges");
    badges.appendChild(el("span", `badge sev-${f.severity}`, f.severity));
    badges.appendChild(el("span", "badge reach-pill", f.reachability_status));
    if (f.cwe_id) badges.appendChild(el("span", "badge reach-pill", f.cwe_id));
    if (f.cve_id) badges.appendChild(el("span", "badge reach-pill", f.cve_id));
    top.appendChild(badges);
    card.appendChild(top);

    card.appendChild(
      el("div", "meta-line", `${f.file_path}:${f.line_start}-${f.line_end} • Engine: ${f.source_engine} • Confidence: ${Math.round(f.confidence * 100)}%`)
    );
    if (f.execution_path && f.execution_path.length) {
      card.appendChild(el("div", "meta-line", `Flow: ${f.execution_path.join(" -> ")}`));
    }
    card.appendChild(el("pre", "code-box", f.affected_code));
    card.appendChild(el("div", "meta-line", f.explanation));
    if (f.suggested_diff || f.suggested_fix_code) {
      card.appendChild(el("pre", "code-box", f.suggested_diff || f.suggested_fix_code));
    }
    panelFindings.appendChild(card);
    findingsCountEl.textContent = String(panelFindings.children.length);
  }

  function renderFullModel(model) {
    panelArch.replaceChildren();
    const epCard = el("div", "card");
    epCard.appendChild(el("h3", "card-title", `Entry Points (${model.entry_points.length})`));
    model.entry_points.forEach((ep) => {
      const auth = ep.auth_decorators.length ? `Auth: ${ep.auth_decorators.join(", ")}` : "No auth guard";
      epCard.appendChild(el("div", "meta-line", `${ep.method || ep.kind} ${ep.route || ep.name} (${ep.file_path}:${ep.line}) — ${auth}`));
    });
    panelArch.appendChild(epCard);

    const flowCard = el("div", "card");
    flowCard.appendChild(el("h3", "card-title", `Data Flows (${model.data_flows.length}) & Call Edges (${model.call_edges.length})`));
    model.data_flows.forEach((df) => {
      flowCard.appendChild(el("div", "meta-line", `[${df.sink_kind}] ${df.source_expr} -> ${df.call_chain.join(" -> ")}`));
    });
    panelArch.appendChild(flowCard);

    panelDeps.replaceChildren();
    if (!model.dependencies.length) {
      panelDeps.appendChild(el("div", "card", "No third-party dependencies detected."));
      return;
    }
    model.dependencies.forEach((dep) => {
      const card = el("div", "card");
      card.appendChild(el("h3", "card-title", `${dep.ecosystem}: ${dep.raw_name} ${dep.version_spec || ""}`));
      const reach = dep.reachable_from_entrypoints.length
        ? `Reachable from: ${dep.reachable_from_entrypoints.join(", ")}`
        : dep.imported_in_files.length
          ? `Imported in: ${dep.imported_in_files.join(", ")}`
          : "Declared in manifest only";
      card.appendChild(el("div", "meta-line", reach));
      panelDeps.appendChild(card);
    });
  }

  async function refreshDatasetStats() {
    try {
      const res = await fetch("/v1/datasets/stats");
      if (!res.ok) return;
      const data = await res.json();
      datasetBadge.textContent = `Dataset: ${data.total_advisories} advisories`;
    } catch {
      datasetBadge.textContent = "Dataset: unavailable";
    }
  }

  document.getElementById("btn-scan").addEventListener("click", async () => {
    files[activeIndex].content = editorEl.value;
    if (activeStream) {
      activeStream.close();
      activeStream = null;
    }
    panelFindings.replaceChildren();
    panelArch.replaceChildren();
    panelDeps.replaceChildren();
    findingsCountEl.textContent = "0";
    riskEl.textContent = "Risk: --";
    progressEl.style.width = "10%";
    statusEl.textContent = "Submitting scan...";

    const provider = document.getElementById("llm-provider").value;
    const res = await fetch("/v1/scans", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ files, options: { llm_provider: provider } }),
    });
    if (!res.ok) {
      const err = await res.json().catch(() => ({}));
      statusEl.textContent = err?.error?.message || `Scan failed (${res.status})`;
      progressEl.style.width = "0%";
      return;
    }
    const { scan_id, stream_url, result_url } = await res.json();
    activeStream = new EventSource(stream_url);

    activeStream.addEventListener("stage_progress", (ev) => {
      const payload = JSON.parse(ev.data);
      progressEl.style.width = `${payload.percent}%`;
      statusEl.textContent = payload.message;
    });

    activeStream.addEventListener("architecture_ready", (ev) => {
      const payload = JSON.parse(ev.data);
      statusEl.textContent = `Mapped ${payload.entry_points.length} entry point(s), ${payload.sinks_count} sink(s)`;
    });

    activeStream.addEventListener("finding_detected", (ev) => {
      appendFinding(JSON.parse(ev.data));
    });

    activeStream.addEventListener("scan_completed", async (ev) => {
      const payload = JSON.parse(ev.data);
      progressEl.style.width = "100%";
      statusEl.textContent = `Completed in ${payload.duration_ms}ms (${payload.total_findings} finding(s)).`;
      riskEl.textContent = `Risk: ${payload.risk_score}/10`;
      activeStream.close();
      activeStream = null;
      const fullRes = await fetch(result_url);
      if (fullRes.ok) {
        const fullData = await fullRes.json();
        if (fullData.program_model) renderFullModel(fullData.program_model);
      }
    });

    activeStream.addEventListener("scan_failed", (ev) => {
      const payload = JSON.parse(ev.data);
      statusEl.textContent = `Failed: ${payload.error}`;
      activeStream.close();
      activeStream = null;
    });
  });

  document.getElementById("btn-open-dataset").addEventListener("click", () => dialog.showModal());
  document.getElementById("btn-close-dataset").addEventListener("click", () => dialog.close());
  document.getElementById("dataset-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const statusBox = document.getElementById("ds-status");
    const fileInput = document.getElementById("ds-file");
    if (!fileInput.files.length) return;
    const fd = new FormData();
    fd.append("file", fileInput.files[0]);
    fd.append("name", document.getElementById("ds-name").value);
    fd.append("format", document.getElementById("ds-format").value);
    const mapping = document.getElementById("ds-mapping").value.trim();
    if (mapping) fd.append("mapping_json", mapping);
    statusBox.textContent = "Importing...";
    const res = await fetch("/v1/datasets/import", { method: "POST", body: fd });
    const data = await res.json();
    if (!res.ok) {
      statusBox.textContent = data?.error?.message || "Import failed.";
      return;
    }
    statusBox.textContent = `Imported ${data.record_count} advisories.`;
    await refreshDatasetStats();
    setTimeout(() => dialog.close(), 700);
  });

  renderTabs();
  refreshDatasetStats();
})();
