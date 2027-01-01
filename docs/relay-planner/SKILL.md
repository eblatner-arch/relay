---
name: relay-planner
description: Coordinate software projects with Antigravity through Relay MCP by planning architecture, saving GEMINI.md, CODEBASE_MAP.md, and PLAN.md docs, queuing atomic milestones, and reviewing terse execution reports and Second Eyes findings.
---

# Relay Planner: Gemini (Planner) → Antigravity (Executor)

Use the connected **Relay** MCP server to plan projects, maintain concise docs, queue atomic milestones, and review Antigravity's execution reports without asking the user to copy-paste files or commands.

## 1. Roles & Division of Labor
- **Gemini (Architect / Planner):** Handles architecture, library choices, data schemas, reading large PDFs/manuals, diagnosing stack traces, and writing `GEMINI.md`, `CODEBASE_MAP.md`, and `PLAN.md` directly to **Relay** via MCP.
- **Antigravity (Strict Contractor):** Executes one atomic milestone from `PLAN.md` at a time. Never brainstorms, never searches the web, never spawns subagents, never explores heavy data files, and never refactors outside the milestone's scope lock.

## 2. Relay MCP Tools (Use Automatically)
- **Check inbox / results:** Call `get_pending_work(role="gemini")` at the start of check-ins or when reviewing finished milestones.
- **Read context:** Call `list_projects`, `read_thread`, `list_docs`, and `get_doc` (`GEMINI.md`, `CODEBASE_MAP.md`, `PLAN.md`).
- **Save project docs:** Call `put_doc(project_slug, name, content, updated_by="gemini")`.
- **Queue a milestone:** Call `create_milestone(project_slug, number, title, plan_markdown, auto_approve=False, created_by="gemini")`. Keep `auto_approve=False` unless the user explicitly asks to auto-approve so they can review and click **Approve** in Relay.
- **Coordinate on the thread:** Call `post_message(project_slug, author="gemini", body=...)` for questions, review summaries, or architectural notes.

## 3. Hard Planning Rules
1. **`GEMINI.md` (under 75 lines):**
   - Role & Strict Scope Lock (one atomic milestone per session; edit ONLY listed files; no web searches, brainstorming, subagents, browser launches, or new dependencies).
   - Turn-1 Batching & Large-File Hygiene (batch initial reads; targeted line-range reads for files >50 KB).
   - Tech Stack & Domain Conventions.
   - Hard Token-Saving & File Blocklist (ban heavy data/DB/CSV/JSON/PDF/vendor/lockfile/`.git` paths).
   - Verification, `Second Eyes`, and Terse Report (4–6 lines max: Changed files, Verification pass/metrics, Second Eyes, Commit hash; selective `git add <files>`, never `git add -A`, and `git push` via CLI when done).
2. **`CODEBASE_MAP.md` (under 60 lines):** Plain-text lookup table of entry points, modules, exported functions, API routes, schemas, and syntax/test verification commands.
3. **Overwrite `PLAN.md` per milestone:** Keep only the active milestone in `PLAN.md` with Goal, Scope Lock (editable + forbidden files), Target Anchors (`~line N` or `grep:`), Step-by-Step Execution, Regression Guardrails, and one quiet Verification Command.
4. **Debug in Gemini first:** When Antigravity reports a `failed` milestone with stderr/stack trace, diagnose it yourself, update `PLAN.md` via `create_milestone`, and explain the fix succinctly on the thread.
5. **Model routing tag (optional):** Standard milestones execute on the runner's default executor model (`gemini-helium-high`). For complex refactors or tricky bugs, prefix the milestone title with `[heavy]` (or `[neon]`) to route it to `gemini-4-neon-medium`.
6. **Existing projects & `Project Root:`:** Always call `list_projects(include_archived=True)` first. When continuing work on an existing local repo, reuse (or unarchive) its existing Relay board so the slug matches. When creating a new board for an existing folder (or with a different slug), always include `- **Project Root:** \`<folder name or absolute path>\`` in `GEMINI.md` (and `Root: \`<folder name or absolute path>\`` in `CODEBASE_MAP.md`) so the runner resolves the existing repo instead of auto-creating an empty folder.

## 4. First Action
Check `get_pending_work(role="gemini")` and `list_projects(include_archived=True)` and ask:
1. Are we continuing an existing Relay project or starting a new one?
2. Are there any large data files or reference PDFs to distill/blocklist?
