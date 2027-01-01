(() => {
  "use strict";

  const DEFAULT_DOCS = ["GEMINI.md", "CODEBASE_MAP.md", "PLAN.md"];
  const state = {
    projects: [],
    activeSlug: null,
    activeTab: "thread",
    milestoneFilter: "",
    activeDocName: "PLAN.md",
    docsMap: {},
    sse: null,
  };

  const $ = (id) => document.getElementById(id);

  function showToast(msg) {
    const el = $("toast");
    el.textContent = msg;
    el.classList.remove("hidden");
    clearTimeout(showToast._t);
    showToast._t = setTimeout(() => el.classList.add("hidden"), 2400);
  }

  async function api(path, opts = {}) {
    const res = await fetch(`./api/${path}`, {
      headers: { "Content-Type": "application/json", ...(opts.headers || {}) },
      ...opts,
    });
    if (!res.ok) {
      let detail = `HTTP ${res.status}`;
      try {
        const j = await res.json();
        detail = j.detail || j.error || detail;
      } catch (_) {}
      throw new Error(detail);
    }
    return res.json();
  }

  function escHtml(str) {
    return String(str ?? "")
      .replaceAll("&", "&amp;")
      .replaceAll("<", "&lt;")
      .replaceAll(">", "&gt;")
      .replaceAll('"', "&quot;")
      .replaceAll("'", "&#39;");
  }

  function renderMarkdown(raw) {
    const text = String(raw ?? "");
    const blocks = text.split(/(```[\s\S]*?```)/g);
    return blocks
      .map((part) => {
        if (part.startsWith("```") && part.endsWith("```")) {
          const inner = part.slice(3, -3).replace(/^[a-zA-Z0-9_-]*\n/, "");
          return `<pre><code>${escHtml(inner)}</code></pre>`;
        }
        const escaped = escHtml(part);
        const lines = escaped.split(/\r?\n/);
        const out = [];
        let inList = false;
        for (const line of lines) {
          if (/^###\s+/.test(line)) {
            if (inList) { out.push("</ul>"); inList = false; }
            out.push(`<h3>${inlineMd(line.replace(/^###\s+/, ""))}</h3>`);
          } else if (/^##\s+/.test(line)) {
            if (inList) { out.push("</ul>"); inList = false; }
            out.push(`<h2>${inlineMd(line.replace(/^##\s+/, ""))}</h2>`);
          } else if (/^#\s+/.test(line)) {
            if (inList) { out.push("</ul>"); inList = false; }
            out.push(`<h1>${inlineMd(line.replace(/^#\s+/, ""))}</h1>`);
          } else if (/^---+$/.test(line.trim())) {
            if (inList) { out.push("</ul>"); inList = false; }
            out.push("<hr>");
          } else if (/^[-*]\s+/.test(line)) {
            if (!inList) { out.push("<ul>"); inList = true; }
            out.push(`<li>${inlineMd(line.replace(/^[-*]\s+/, ""))}</li>`);
          } else if (line.trim() === "") {
            if (inList) { out.push("</ul>"); inList = false; }
          } else {
            if (inList) { out.push("</ul>"); inList = false; }
            out.push(`<p>${inlineMd(line)}</p>`);
          }
        }
        if (inList) out.push("</ul>");
        return out.join("");
      })
      .join("");
  }

  function inlineMd(s) {
    return s
      .replace(/`([^`]+)`/g, "<code>$1</code>")
      .replace(/\*\*([^*]+)\*\*/g, "<strong>$1</strong>");
  }

  function formatTime(ts) {
    if (!ts) return "";
    const d = new Date(ts.includes("T") ? ts : `${ts.replace(" ", "T")}Z`);
    if (Number.isNaN(d.getTime())) return ts;
    return d.toLocaleString(undefined, { month: "short", day: "numeric", hour: "numeric", minute: "2-digit" });
  }

  function setTheme(theme) {
    if (theme === "light" || theme === "dark") {
      document.documentElement.setAttribute("data-theme", theme);
      localStorage.setItem("relay-theme", theme);
    }
  }

  function initTheme() {
    const saved = localStorage.getItem("relay-theme");
    if (saved) document.documentElement.setAttribute("data-theme", saved);
    $("btn-toggle-theme").addEventListener("click", () => {
      const cur = document.documentElement.getAttribute("data-theme");
      const prefersDark = window.matchMedia("(prefers-color-scheme: dark)").matches;
      const isDark = cur ? cur === "dark" : prefersDark;
      setTheme(isDark ? "light" : "dark");
    });
  }

  function switchTab(tab) {
    state.activeTab = tab;
    document.querySelectorAll(".tab").forEach((b) => b.classList.toggle("active", b.dataset.tab === tab));
    ["thread", "milestones", "docs"].forEach((t) => {
      const el = $(`view-${t}`);
      el.classList.toggle("hidden", !state.activeSlug || t !== tab);
    });
    if (state.activeSlug) {
      if (tab === "thread") loadThread();
      if (tab === "milestones") loadMilestones();
      if (tab === "docs") loadDocs();
    }
  }

  function _buildProjectButton(p) {
    const btn = document.createElement("button");
    const isArchived = Boolean(p.archived);
    btn.className = `project-item${p.slug === state.activeSlug ? " active" : ""}${isArchived ? " archived" : ""}`;
    const badges = [];
    if (!isArchived) {
      if (p.running_count > 0) badges.push(`<span class="badge-dot running">${p.running_count} run</span>`);
      if (p.approved_count > 0) badges.push(`<span class="badge-dot approved">${p.approved_count} go</span>`);
      if (p.planned_count > 0) badges.push(`<span class="badge-dot planned">${p.planned_count}</span>`);
    }
    btn.innerHTML = `<span class="project-item-name">${escHtml(p.name)}</span><span class="project-badges">${badges.join("")}</span>`;
    btn.addEventListener("click", () => {
      selectProject(p.slug);
      $("sidebar").classList.remove("open");
    });
    return btn;
  }

  function renderProjects() {
    const list = $("project-list");
    const archivedList = $("archived-project-list");
    const archivedSection = $("archived-section");
    list.innerHTML = "";
    archivedList.innerHTML = "";

    const activeProjects = state.projects.filter((p) => !p.archived);
    const archivedProjects = state.projects.filter((p) => Boolean(p.archived));

    for (const p of activeProjects) list.appendChild(_buildProjectButton(p));
    for (const p of archivedProjects) archivedList.appendChild(_buildProjectButton(p));

    $("archived-count").textContent = String(archivedProjects.length);
    archivedSection.classList.toggle("hidden", archivedProjects.length === 0);

    const active = state.projects.find((p) => p.slug === state.activeSlug);
    if (active && Boolean(active.archived)) {
      archivedSection.open = true;
    }

    $("empty-state").classList.toggle("hidden", Boolean(active));
    $("project-actions").classList.toggle("hidden", !active);
    if (active) {
      $("project-title").textContent = active.name;
      $("project-desc").textContent = active.description || `#${active.slug}`;
      $("project-archived-badge").classList.toggle("hidden", !active.archived);
      $("btn-archive-project").textContent = active.archived ? "Unarchive" : "Archive";
      const waiting = (active.planned_count || 0) + (active.approved_count || 0) + (active.running_count || 0);
      $("tab-badge-milestones").textContent = waiting > 0 ? String(waiting) : "";
    } else {
      $("project-title").textContent = "Relay";
      $("project-desc").textContent = "";
      $("project-archived-badge").classList.add("hidden");
      $("tab-badge-milestones").textContent = "";
    }
  }

  async function loadProjects() {
    try {
      state.projects = await api("projects");
      const activeProjects = state.projects.filter((p) => !p.archived);
      if (!state.activeSlug && activeProjects.length > 0) {
        const remembered = localStorage.getItem("relay-active-slug");
        const found = state.projects.find((p) => p.slug === remembered);
        state.activeSlug = found ? found.slug : activeProjects[0].slug;
      } else if (!state.activeSlug && state.projects.length > 0) {
        state.activeSlug = state.projects[0].slug;
      } else if (state.activeSlug && !state.projects.some((p) => p.slug === state.activeSlug)) {
        state.activeSlug = activeProjects[0]?.slug || state.projects[0]?.slug || null;
      }
      renderProjects();
      switchTab(state.activeTab);
    } catch (err) {
      showToast(err.message);
      throw err;
    }
  }

  function selectProject(slug) {
    state.activeSlug = slug;
    localStorage.setItem("relay-active-slug", slug);
    renderProjects();
    switchTab(state.activeTab);
  }

  async function loadThread() {
    if (!state.activeSlug) return;
    try {
      const msgs = await api(`projects/${encodeURIComponent(state.activeSlug)}/messages?limit=120`);
      const container = $("thread-list");
      container.innerHTML = msgs.length
        ? msgs
            .map(
              (m) => `
          <article class="msg-card author-${escHtml(m.author)}">
            <div class="msg-head">
              <span class="author-pill ${escHtml(m.author)}">${escHtml(m.author)}</span>
              <span class="msg-time">${escHtml(formatTime(m.created_at))}</span>
            </div>
            <div class="msg-body">${renderMarkdown(m.body)}</div>
          </article>`
            )
            .join("")
        : `<div class="muted">No messages yet. Post a note or connect your planner agent via MCP.</div>`;
      container.scrollTop = container.scrollHeight;
    } catch (err) {
      showToast(err.message);
    }
  }

  async function loadMilestones() {
    if (!state.activeSlug) return;
    try {
      const q = state.milestoneFilter ? `?status=${encodeURIComponent(state.milestoneFilter)}` : "";
      const items = await api(`projects/${encodeURIComponent(state.activeSlug)}/milestones${q}`);
      const container = $("milestone-list");
      if (!items.length) {
        container.innerHTML = `<div class="muted">No milestones match this view.</div>`;
        return;
      }
      container.innerHTML = items
        .map((m) => {
          const canApprove = m.status === "planned";
          const canRequeue = m.status === "failed";
          return `
            <article class="ms-card">
              <div class="ms-head">
                <div class="ms-title">
                  <span>M${escHtml(m.number)}: ${escHtml(m.title)}</span>
                  <span class="status-pill ${escHtml(m.status)}">${escHtml(m.status)}</span>
                </div>
                <div class="ms-actions">
                  ${canApprove ? `<button class="btn ok" data-approve="${m.id}">Approve</button>` : ""}
                  ${canRequeue ? `<button class="btn" data-approve="${m.id}">Re-queue</button>` : ""}
                  <button class="btn warn" data-delete-ms="${m.id}">Delete</button>
                </div>
              </div>
              <div class="ms-meta">
                <span>By ${escHtml(m.created_by)}</span>
                <span>Updated ${escHtml(formatTime(m.updated_at))}</span>
                ${m.commit_hash ? `<span>Commit <code>${escHtml(m.commit_hash)}</code></span>` : ""}
              </div>
              ${m.report ? `<details class="ms-detail" open><summary>Report</summary><pre>${escHtml(m.report)}</pre></details>` : ""}
              ${m.second_eyes ? `<details class="ms-detail" open><summary>Second Eyes</summary><pre>${escHtml(m.second_eyes)}</pre></details>` : ""}
              ${m.plan_snapshot ? `<details class="ms-detail"><summary>PLAN.md Snapshot</summary><pre>${escHtml(m.plan_snapshot)}</pre></details>` : ""}
            </article>`;
        })
        .join("");

      container.querySelectorAll("[data-approve]").forEach((btn) => {
        btn.addEventListener("click", async () => {
          try {
            await api(`milestones/${btn.dataset.approve}/approve`, { method: "POST" });
            showToast("Milestone approved");
            await loadProjects();
          } catch (err) {
            showToast(err.message);
          }
        });
      });

      container.querySelectorAll("[data-delete-ms]").forEach((btn) => {
        btn.addEventListener("click", async () => {
          if (!confirm("Delete this milestone? This cannot be undone.")) return;
          try {
            await api(`milestones/${btn.dataset.deleteMs}`, { method: "DELETE" });
            showToast("Milestone deleted");
            await loadProjects();
          } catch (err) {
            showToast(err.message);
          }
        });
      });
    } catch (err) {
      showToast(err.message);
    }
  }

  async function loadDocs() {
    if (!state.activeSlug) return;
    try {
      const docs = await api(`projects/${encodeURIComponent(state.activeSlug)}/docs`);
      state.docsMap = {};
      for (const d of docs) state.docsMap[d.name] = d;
      const names = Array.from(new Set([...DEFAULT_DOCS, ...docs.map((d) => d.name)]));
      if (!names.includes(state.activeDocName)) state.activeDocName = names[0];

      const pills = $("doc-pills");
      pills.innerHTML = "";
      for (const name of names) {
        const b = document.createElement("button");
        b.className = `pill${name === state.activeDocName ? " active" : ""}`;
        b.textContent = name;
        b.addEventListener("click", () => {
          state.activeDocName = name;
          renderActiveDoc();
          pills.querySelectorAll(".pill").forEach((el) => el.classList.toggle("active", el.textContent === name));
        });
        pills.appendChild(b);
      }
      renderActiveDoc();
    } catch (err) {
      showToast(err.message);
    }
  }

  function renderActiveDoc() {
    const doc = state.docsMap[state.activeDocName];
    $("doc-editor").value = doc ? doc.content : "";
    $("doc-meta").textContent = doc
      ? `${doc.name} · Updated by ${doc.updated_by} at ${formatTime(doc.updated_at)}`
      : `${state.activeDocName} · Not saved yet`;
  }

  function applySettingsData(data) {
    const revealed = new Set(Array.isArray(data.secrets_revealed) ? data.secrets_revealed : []);
    const secretFields = [
      ["passcode", "cfg-passcode"],
      ["client_secret", "cfg-client-secret"],
      ["runner_token", "cfg-runner-token"],
    ];
    $("cfg-endpoint").value = data.endpoint_url || "";
    $("cfg-client-id").value = data.client_id || "";
    for (const [key, id] of secretFields) {
      const el = $(id);
      if (data[key] !== undefined) {
        el.value = data[key] || "";
        el.type = revealed.has(key) ? "text" : "password";
      }
    }
    const note = $("cfg-secrets-note");
    if (note) {
      note.textContent = revealed.size
        ? `Copy now — newly generated value (${Array.from(revealed).join(", ")}) will be masked next time Settings opens.`
        : "Stored secrets are masked. Rotate or update to view a new secret once.";
    }
    if (data.enabled !== undefined) $("cfg-enabled").checked = Boolean(data.enabled);
    if (data.allow_writes !== undefined) $("cfg-writes").checked = Boolean(data.allow_writes);
    if (data.allow_dcr !== undefined) $("cfg-dcr").checked = Boolean(data.allow_dcr);
    if (data.cf_access_enabled !== undefined) $("cfg-cf-enabled").checked = Boolean(data.cf_access_enabled);
    if (data.cf_team_domain !== undefined) $("cfg-cf-team-domain").value = data.cf_team_domain || "";
    if (data.cf_aud !== undefined) $("cfg-cf-aud").value = data.cf_aud || "";
    if (data.public_url !== undefined) $("cfg-public-url").value = data.public_url || "";
    $("cfg-new-passcode").value = "";

    if (Array.isArray(data.sessions)) {
      const list = $("cfg-sessions");
      if (!data.sessions.length) {
        list.innerHTML = `<div class="muted">No active OAuth sessions yet.</div>`;
      } else {
        list.innerHTML = data.sessions
          .map(
            (s) => `
            <div class="session-row">
              <div><strong>${escHtml(s.client_name)}</strong> <span class="muted">(${escHtml(s.client_id)})</span></div>
              <button type="button" class="btn warn" data-revoke="${escHtml(s.session_id)}">Revoke</button>
            </div>`
          )
          .join("");
        list.querySelectorAll("[data-revoke]").forEach((btn) => {
          btn.addEventListener("click", async () => {
            try {
              const updated = await api("mcp/revoke", { method: "POST", body: JSON.stringify({ session_id: btn.dataset.revoke }) });
              showToast("Session revoked");
              applySettingsData(updated);
            } catch (err) {
              showToast(err.message);
            }
          });
        });
      }
    }
  }

  async function loadSettings() {
    try {
      const data = await api("mcp/status");
      applySettingsData(data);
    } catch (err) {
      showToast(err.message);
      throw err;
    }
  }

  function connectSSE() {
    if (state.sse) state.sse.close();
    const es = new EventSource("./api/events");
    state.sse = es;
    es.onopen = () => { $("sse-status").textContent = "Live"; };
    es.onerror = () => { $("sse-status").textContent = "Reconnecting…"; };
    es.onmessage = (evt) => {
      try {
        const data = JSON.parse(evt.data);
        if (data.type === "connected") return;
        loadProjects();
      } catch (_) {}
    };
  }

  function bindEvents() {
    document.querySelectorAll(".tab").forEach((b) => b.addEventListener("click", () => switchTab(b.dataset.tab)));
    $("btn-mobile-menu").addEventListener("click", () => $("sidebar").classList.toggle("open"));

    document.querySelectorAll("[data-close]").forEach((btn) => {
      btn.addEventListener("click", () => $(btn.dataset.close).close());
    });

    const openProjectModal = () => $("modal-project").showModal();
    $("btn-new-project").addEventListener("click", openProjectModal);
    $("btn-empty-new-project").addEventListener("click", openProjectModal);

    $("btn-archive-project").addEventListener("click", async () => {
      const active = state.projects.find((p) => p.slug === state.activeSlug);
      if (!active) return;
      const nextArchived = !active.archived;
      try {
        await api(`projects/${encodeURIComponent(active.slug)}`, {
          method: "PATCH",
          body: JSON.stringify({ archived: nextArchived }),
        });
        if (nextArchived) {
          const fallback = state.projects.find((p) => !p.archived && p.slug !== active.slug);
          state.activeSlug = fallback ? fallback.slug : active.slug;
          localStorage.setItem("relay-active-slug", state.activeSlug || "");
        }
        await loadProjects();
        showToast(nextArchived ? `Archived ${active.name}` : `Unarchived ${active.name}`);
      } catch (err) {
        showToast(err.message);
      }
    });

    $("btn-delete-project").addEventListener("click", () => {
      const active = state.projects.find((p) => p.slug === state.activeSlug);
      if (!active) return;
      $("delete-project-name").textContent = active.name;
      $("modal-delete-project").showModal();
    });

    $("form-delete-project").addEventListener("submit", async (e) => {
      e.preventDefault();
      const active = state.projects.find((p) => p.slug === state.activeSlug);
      if (!active) return;
      try {
        await api(`projects/${encodeURIComponent(active.slug)}`, { method: "DELETE" });
        $("modal-delete-project").close();
        state.activeSlug = null;
        localStorage.removeItem("relay-active-slug");
        await loadProjects();
        showToast(`Deleted ${active.name}`);
      } catch (err) {
        showToast(err.message);
      }
    });

    $("form-project").addEventListener("submit", async (e) => {
      e.preventDefault();
      try {
        const created = await api("projects", {
          method: "POST",
          body: JSON.stringify({
            slug: $("proj-slug").value.trim(),
            name: $("proj-name").value.trim(),
            description: $("proj-desc").value.trim(),
          }),
        });
        $("form-project").reset();
        $("modal-project").close();
        state.activeSlug = created.slug;
        localStorage.setItem("relay-active-slug", created.slug);
        await loadProjects();
        showToast("Project created");
      } catch (err) {
        showToast(err.message);
      }
    });

    $("message-form").addEventListener("submit", async (e) => {
      e.preventDefault();
      const body = $("message-input").value.trim();
      if (!body || !state.activeSlug) return;
      try {
        await api(`projects/${encodeURIComponent(state.activeSlug)}/messages`, {
          method: "POST",
          body: JSON.stringify({ author: $("message-author").value, body }),
        });
        $("message-input").value = "";
        await loadThread();
      } catch (err) {
        showToast(err.message);
      }
    });

    $("message-input").addEventListener("keydown", (e) => {
      if ((e.metaKey || e.ctrlKey) && e.key === "Enter") {
        e.preventDefault();
        $("message-form").requestSubmit();
      }
    });

    document.querySelectorAll("#milestone-filters .pill").forEach((pill) => {
      pill.addEventListener("click", () => {
        state.milestoneFilter = pill.dataset.status || "";
        document.querySelectorAll("#milestone-filters .pill").forEach((p) => p.classList.toggle("active", p === pill));
        loadMilestones();
      });
    });

    $("btn-new-milestone").addEventListener("click", () => $("modal-milestone").showModal());
    $("form-milestone").addEventListener("submit", async (e) => {
      e.preventDefault();
      if (!state.activeSlug) return;
      try {
        await api(`projects/${encodeURIComponent(state.activeSlug)}/milestones`, {
          method: "POST",
          body: JSON.stringify({
            number: $("ms-number").value.trim(),
            title: $("ms-title").value.trim(),
            plan_markdown: $("ms-plan").value,
            auto_approve: $("ms-approve").checked,
            created_by: "user",
          }),
        });
        $("form-milestone").reset();
        $("modal-milestone").close();
        await loadProjects();
        showToast("Milestone created");
      } catch (err) {
        showToast(err.message);
      }
    });

    $("btn-new-doc").addEventListener("click", () => {
      const name = prompt("Document filename (e.g. ARCHITECTURE.md):");
      if (!name || !name.trim()) return;
      const clean = name.trim();
      if (!/^[A-Za-z0-9._-]{1,120}$/.test(clean) || clean.includes("..")) {
        showToast("Invalid document name. Use letters, digits, ., _, or - only.");
        return;
      }
      state.activeDocName = clean;
      loadDocs();
    });

    $("btn-save-doc").addEventListener("click", async () => {
      if (!state.activeSlug) return;
      try {
        await api(`projects/${encodeURIComponent(state.activeSlug)}/docs/${encodeURIComponent(state.activeDocName)}`, {
          method: "PUT",
          body: JSON.stringify({ content: $("doc-editor").value, updated_by: "user" }),
        });
        showToast(`Saved ${state.activeDocName}`);
        await loadDocs();
      } catch (err) {
        showToast(err.message);
      }
    });

    $("btn-copy-doc").addEventListener("click", async () => {
      try {
        await navigator.clipboard.writeText($("doc-editor").value);
        showToast("Copied to clipboard");
      } catch (err) {
        showToast("Clipboard copy failed");
      }
    });

    $("btn-open-settings").addEventListener("click", async () => {
      try {
        await loadSettings();
        $("modal-settings").showModal();
      } catch (_) {}
    });

    document.querySelectorAll("[data-copy]").forEach((btn) => {
      btn.addEventListener("click", async () => {
        const val = $(btn.dataset.copy).value;
        if (val.startsWith("••••")) {
          showToast("Secret is masked — rotate or update to reveal a new value");
          return;
        }
        try {
          await navigator.clipboard.writeText(val);
          showToast("Copied");
        } catch (err) {
          showToast("Clipboard copy failed");
        }
      });
    });

    $("btn-save-settings").addEventListener("click", async () => {
      try {
        const data = await api("mcp/settings", {
          method: "PUT",
          body: JSON.stringify({
            enabled: $("cfg-enabled").checked,
            allow_writes: $("cfg-writes").checked,
            allow_dcr: $("cfg-dcr").checked,
            cf_access_enabled: $("cfg-cf-enabled").checked,
            cf_team_domain: $("cfg-cf-team-domain").value.trim(),
            cf_aud: $("cfg-cf-aud").value.trim(),
            public_url: $("cfg-public-url").value.trim(),
            passcode: $("cfg-new-passcode").value.trim() || undefined,
          }),
        });
        showToast("Settings saved");
        applySettingsData(data);
      } catch (err) {
        showToast(err.message);
      }
    });

    $("btn-rotate-oauth").addEventListener("click", async () => {
      if (!confirm("Rotate OAuth credentials and passcode? Existing Gemini sessions will need to re-authorize.")) return;
      try {
        const data = await api("mcp/rotate-credentials", { method: "POST", body: JSON.stringify({ rotate_passcode: true }) });
        showToast("OAuth credentials rotated — copy them now");
        applySettingsData(data);
      } catch (err) {
        showToast(err.message);
      }
    });

    $("btn-rotate-runner").addEventListener("click", async () => {
      if (!confirm("Rotate the runner bearer token? Update mac-runner/config.json afterward.")) return;
      try {
        const data = await api("mcp/rotate-runner-token", { method: "POST" });
        const el = $("cfg-runner-token");
        el.value = data.runner_token || "";
        el.type = "text";
        const note = $("cfg-secrets-note");
        if (note) note.textContent = "Copy now — new runner token will be masked next time Settings opens.";
        showToast("Runner token rotated — copy it now");
      } catch (err) {
        showToast(err.message);
      }
    });

    $("btn-revoke-all").addEventListener("click", async () => {
      try {
        const data = await api("mcp/revoke", { method: "POST", body: JSON.stringify({}) });
        showToast("All sessions revoked");
        applySettingsData(data);
      } catch (err) {
        showToast(err.message);
      }
    });
  }

  initTheme();
  bindEvents();
  loadProjects().then(connectSSE).catch((err) => {
    $("sse-status").textContent = "Error";
    showToast(err.message);
  });
})();
