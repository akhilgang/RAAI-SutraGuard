/* SutraGuard console. Plain JavaScript, no build step.
 *
 * Sign-in: Cognito hosted UI, authorization-code flow with PKCE (public client, no secret).
 * Tokens live in sessionStorage only. Every value from the API is inserted with textContent
 * via el(), never as HTML, so nothing in the audit log can inject markup.
 */
"use strict";

const CFG = window.SG_CONFIG || {};
const S = sessionStorage;

// ------------------------------------------------------------------ small DOM helpers

function el(tag, attrs, ...kids) {
  const n = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (v === undefined || v === null || v === false) continue;
    if (k === "class") n.className = v;
    else if (k.startsWith("on")) n.addEventListener(k.slice(2), v);
    else n.setAttribute(k, v === true ? "" : String(v));
  }
  for (const k of kids.flat()) {
    if (k === undefined || k === null || k === false) continue;
    n.append(k instanceof Node ? k : document.createTextNode(String(k)));
  }
  return n;
}
const chip = (text, kind) => el("span", { class: `chip ${kind || "info"}` }, text);
const fmtTime = (s) => (s ? String(s).slice(0, 19).replace("T", " ") : "-");
const pct = (x) => (x === null || x === undefined ? "-" : `${(x * 100).toFixed(1)}%`);
function toast(msg) {
  const t = document.getElementById("toast");
  t.textContent = msg;
  t.classList.add("show");
  clearTimeout(toast._t);
  toast._t = setTimeout(() => t.classList.remove("show"), 4000);
}
function table(headers, rows, empty) {
  if (!rows.length) return el("div", { class: "empty" }, empty || "Nothing here yet.");
  return el("table", {},
    el("thead", {}, el("tr", {}, headers.map((h) => el("th", { scope: "col" }, h)))),
    el("tbody", {}, rows.map((r) => el("tr", {}, r.map((c) =>
      c instanceof Node && c.tagName === "TD" ? c : el("td", {}, c))))));
}
const verdictChip = (v) =>
  chip(v, { allow: "ok", needs_approval: "warn", deny: "bad", executed: "ok", approved: "ok",
    pending: "warn", rejected: "bad", failed: "bad", expired: "bad", executing: "info",
    open: "bad", resolved: "ok" }[v] || "info");

// ------------------------------------------------------------------ auth (Cognito + PKCE)

const b64url = (buf) => btoa(String.fromCharCode(...new Uint8Array(buf)))
  .replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");

async function signIn() {
  const verifier = b64url(crypto.getRandomValues(new Uint8Array(32)));
  const state = b64url(crypto.getRandomValues(new Uint8Array(16)));
  S.setItem("pkce", verifier);
  S.setItem("state", state);
  const challenge = b64url(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(verifier)));
  const q = new URLSearchParams({ response_type: "code", client_id: CFG.clientId,
    redirect_uri: CFG.redirectUri, scope: "openid email", state,
    code_challenge_method: "S256", code_challenge: challenge });
  location.assign(`${CFG.cognitoDomain}/oauth2/authorize?${q}`);
}

async function finishSignIn() {
  const q = new URLSearchParams(location.search);
  if (!q.get("code")) return;
  history.replaceState(null, "", location.pathname);
  if (q.get("state") !== S.getItem("state")) throw new Error("sign-in state mismatch");
  const body = new URLSearchParams({ grant_type: "authorization_code", client_id: CFG.clientId,
    code: q.get("code"), redirect_uri: CFG.redirectUri, code_verifier: S.getItem("pkce") || "" });
  const r = await fetch(`${CFG.cognitoDomain}/oauth2/token`, { method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded" }, body });
  if (!r.ok) throw new Error("sign-in failed");
  const t = await r.json();
  S.setItem("access", t.access_token);
  S.setItem("expires", String(Date.now() + (t.expires_in - 30) * 1000));
  S.removeItem("pkce");
  S.removeItem("state");
}

function token() {
  if (CFG.devToken) return CFG.devToken;
  if (Number(S.getItem("expires") || 0) < Date.now()) return null;
  return S.getItem("access");
}

function signOut() {
  S.clear();
  if (CFG.devToken) return location.reload();
  const q = new URLSearchParams({ client_id: CFG.clientId, logout_uri: CFG.redirectUri });
  location.assign(`${CFG.cognitoDomain}/logout?${q}`);
}

// ------------------------------------------------------------------ API

async function api(base, path, opts = {}) {
  const r = await fetch(base.replace(/\/$/, "") + path, {
    method: opts.method || "GET",
    headers: { authorization: `Bearer ${token()}`, "content-type": "application/json" },
    body: opts.body ? JSON.stringify(opts.body) : undefined,
  });
  const data = r.status === 204 ? null : await r.json().catch(() => ({}));
  if (r.status === 401) { S.removeItem("access"); render(); throw new Error("signed out"); }
  if (!r.ok) throw new Error((data && data.error) || `HTTP ${r.status}`);
  return data;
}
const consoleApi = (p, o) => api(CFG.consoleUrl, p, o);
const adminApi = (p, o) => api(CFG.adminUrl, p, o);

// ------------------------------------------------------------------ state + routing

const state = { me: null, agent: "loansathi", agents: [] };
const TABS = [
  ["overview", "Overview"], ["approvals", "Approvals"], ["audit", "Audit log"],
  ["inventory", "Inventory"], ["incidents", "Incidents"], ["evidence", "Evidence pack"],
  ["run", "Run demo"], ["admin", "Admin"],
];

function navTo(tab) { location.hash = tab; }

async function render() {
  const view = document.getElementById("view");
  const nav = document.getElementById("tabs");
  if (!token()) {
    nav.replaceChildren();
    view.replaceChildren(el("div", { class: "signin card" },
      el("h1", {}, "Sign in"),
      el("p", { class: "lead" }, "Reviewers and administrators sign in with their SutraGuard account."),
      el("button", { class: "primary", onclick: signIn }, "Sign in with Cognito")));
    return;
  }
  if (!state.me) {
    try {
      state.me = await consoleApi("/me");
      state.agents = await consoleApi("/agents");
    } catch (e) {
      view.replaceChildren(el("div", { class: "banner bad" }, e.message));
      return;
    }
    const who = document.getElementById("who");
    who.textContent = state.me.username + (state.me.admin ? " · admin" : "");
    who.title = `Groups: ${state.me.groups.join(", ")}`;
    document.getElementById("signout").hidden = false;
  }
  const tab = (location.hash || "#overview").slice(1);
  nav.replaceChildren(...TABS.filter(([id]) => id !== "admin" || state.me.admin).map(([id, label]) =>
    el("button", { "aria-current": id === tab ? "page" : null, onclick: () => navTo(id) }, label)));
  view.replaceChildren(el("p", { class: "lead" }, "Loading..."));
  try {
    view.replaceChildren(await (VIEWS[tab] || VIEWS.overview)());
  } catch (e) {
    view.replaceChildren(el("div", { class: "banner bad" }, `Couldn't load: ${e.message}`));
  }
  view.focus();
}

function agentPicker(onchange) {
  return el("select", { "aria-label": "Agent", class: "shrink",
    onchange: (e) => { state.agent = e.target.value; onchange(); } },
    state.agents.map((a) => el("option", { value: a.agent_id, selected: a.agent_id === state.agent },
      `${a.name} (${a.agent_id})`)));
}

// ------------------------------------------------------------------ views

const VIEWS = {
  async overview() {
    const [m, v] = await Promise.all([
      consoleApi(`/agents/${state.agent}/metrics?days=30`), consoleApi("/verify")]);
    const s = m.summary;
    const a = state.agents.find((x) => x.agent_id === state.agent) || {};
    const ks = a.kill_switch || {};
    const lastDrill = m.drills.length ? m.drills[m.drills.length - 1] : null;
    const kpi = (v2, l) => el("div", { class: "card kpi" }, el("div", { class: "v" }, v2), el("div", { class: "l" }, l));
    return el("div", {},
      el("div", { class: "row" }, el("div", {}, el("h1", {}, "Overview"),
        el("p", { class: "lead" }, `Last 30 days for ${a.name || state.agent}.`)), agentPicker(render)),
      el("div", { class: `banner ${v.ok ? "ok" : "bad"}` }, v.ok
        ? `Audit log verified: ${v.records} records, hash chain intact${v.anchor_checked ? " and matches the latest S3 anchor" : ""}.`
        : `TAMPERING DETECTED: ${v.errors.length} problem(s), first at record #${v.errors[0] && v.errors[0].seq}.`),
      ks.suspended ? el("div", { class: "banner bad" }, `Kill switch: SUSPENDED. ${ks.reason || ""}`)
        : ks.suspended_tools && ks.suspended_tools.length
          ? el("div", { class: "banner warn" }, `Suspended tools: ${ks.suspended_tools.join(", ")}`) : null,
      el("div", { class: "grid" },
        kpi(s.tool_decisions, "tool decisions"), kpi(s.runs, "agent runs"),
        kpi(pct(s.approval_rate), "sent to a person"), kpi(pct(s.deny_rate), "denied by policy"),
        kpi(s.fallbacks, "non-AI fallbacks"), kpi((m.approvals.approved || 0) + (m.approvals.rejected || 0), "approvals decided by people"),
        kpi(lastDrill ? (lastDrill.passed ? "passed" : "FAILED") : "none", "last kill-switch drill"),
        kpi(`${m.coverage.met || 0} / ${m.coverage.partial || 0}`, "RAAI paras met / partial")),
      el("h2", {}, "Most frequent denials"),
      table(["Rule", "Count"], Object.entries(m.deny_rules).sort((x, y) => y[1] - x[1]).slice(0, 10)
        .map(([r, n]) => [el("code", {}, r), el("td", { class: "num" }, n)]), "No denials in this period."));
  },

  async approvals() {
    const status = VIEWS._apStatus || "pending";
    const items = await consoleApi(`/approvals?status=${status}`);
    const roles = state.me.groups.filter((g) => g !== "admin");
    const box = el("div", {},
      el("div", { class: "row" }, el("div", {}, el("h1", {}, "Approvals"),
        el("p", { class: "lead" }, "Actions the policy routes to a person (RAAI paras 40-43, 140). You can act only in a role you hold.")),
        el("select", { class: "shrink", "aria-label": "Status", onchange: (e) => { VIEWS._apStatus = e.target.value; render(); } },
          ["pending", "approved", "executed", "rejected", "failed", "expired", "all"].map((s) =>
            el("option", { value: s, selected: s === status }, s)))));
    if (!items.length) box.append(el("div", { class: "empty" }, `No ${status} approvals.`));
    for (const r of items) {
      const canAct = r.status === "pending" && roles.length;
      const rationale = el("textarea", { "aria-label": "Rationale", placeholder: "Why? (recorded in the audit log)" });
      const roleSel = el("select", { "aria-label": "Acting role" }, roles.map((g) =>
        el("option", { value: g, selected: g === r.approver_role }, g)));
      const decide = async (approve) => {
        try {
          const d = await consoleApi(`/approvals/${r.id}/decide`, { method: "POST",
            body: { approve, rationale: rationale.value, role: roleSel.value } });
          toast(`${r.id}: ${d.status}${d.result_summary ? ` - ${d.result_summary}` : ""}`);
          render();
        } catch (e) { toast(e.message); }
      };
      box.append(el("div", { class: "card approval" },
        el("header", {}, el("div", {}, el("strong", {}, r.tool), " ", verdictChip(r.status), " ",
          el("span", { class: "meta" }, `needs ${r.approver_role} · ${r.agent_id} · run ${r.run_id}`)),
          el("span", { class: "meta" }, `${r.id} · expires ${fmtTime(r.expires_at)}`)),
        el("pre", {}, r.explanation),
        r.agent_reasoning ? el("p", {}, el("strong", {}, "Agent's reasoning: "), r.agent_reasoning) : null,
        el("details", {}, el("summary", {}, "Arguments and the data the agent relied on"),
          el("pre", {}, JSON.stringify(r.args, null, 2)), el("pre", {}, JSON.stringify(r.evidence, null, 2))),
        r.reviewer_id ? el("p", { class: "meta" }, `Decided by ${r.reviewer_id} (${r.reviewer_role}) at ${fmtTime(r.decided_at)}: ${r.rationale}`) : null,
        r.result_summary ? el("p", { class: "meta" }, `Result: ${r.result_summary}`) : null,
        canAct ? el("div", {}, el("label", {}, "Rationale"), rationale,
          el("div", { class: "row" }, el("div", {}, el("label", {}, "Acting as"), roleSel),
            el("button", { class: "primary shrink", onclick: () => decide(true) }, "Approve"),
            el("button", { class: "secondary shrink", onclick: () => decide(false) }, "Reject"))) : null));
    }
    return box;
  },

  async audit() {
    const run = VIEWS._run || "";
    const q = new URLSearchParams({ limit: "200", agent_id: state.agent });
    if (run) q.set("run_id", run);
    const [rows, v] = await Promise.all([consoleApi(`/audit?${q}`), consoleApi("/verify")]);
    const runInput = el("input", { value: run, placeholder: "run id, e.g. run-1234", "aria-label": "Filter by run" });
    return el("div", {},
      el("div", { class: "row" }, el("div", {}, el("h1", {}, "Audit log"),
        el("p", { class: "lead" }, "Newest first. Each record carries the previous record's hash (para 142).")), agentPicker(render)),
      el("div", { class: `banner ${v.ok ? "ok" : "bad"}` },
        v.ok ? `Verified ${v.records} records in ${v.seconds}s. Head #${v.head && v.head.seq}: ` : "TAMPERING DETECTED. ",
        v.ok && v.head ? el("code", { class: "hash" }, v.head.hash) : v.errors.map((e) => `#${e.seq} ${e.kind}: ${e.message}`).join("; ")),
      el("div", { class: "row" }, runInput,
        el("button", { class: "secondary shrink", onclick: () => { VIEWS._run = runInput.value.trim(); render(); } }, "Filter"),
        run ? el("button", { class: "link shrink", onclick: () => { VIEWS._run = ""; render(); } }, "Clear") : null),
      el("h2", {}, `${rows.length} records`),
      table(["#", "Time (UTC)", "Event", "Tool", "Decision", "Rules", "Paras", "Run"],
        rows.map((r) => [el("td", { class: "num" }, r.seq), fmtTime(r.timestamp), r.event_type, r.tool || "-",
          verdictChip(r.decision || "-"), el("code", {}, (r.rule_ids || []).join(", ")),
          (r.raai_paras || []).join(", "),
          el("button", { class: "link", onclick: () => { VIEWS._run = r.run_id; render(); } }, r.run_id)])));
  },

  async inventory() {
    const c = await consoleApi(`/agents/${state.agent}/inventory`);
    const flat = (o, p = "") => Object.entries(o).flatMap(([k, v]) =>
      v && typeof v === "object" && !Array.isArray(v) ? flat(v, `${p}${k}.`) : [[`${p}${k}`, Array.isArray(v) ? JSON.stringify(v) : String(v)]]);
    return el("div", {},
      el("div", { class: "row" }, el("div", {}, el("h1", {}, "AI inventory card"),
        el("p", { class: "lead" }, "RAAI paras 106-107. Built from the policy file and runtime records.")), agentPicker(render)),
      table(["Field", "Value"], flat(c).map(([k, v]) => [el("code", {}, k), v])));
  },

  async incidents() {
    const items = await consoleApi(`/agents/${state.agent}/incidents`);
    return el("div", {},
      el("div", { class: "row" }, el("div", {}, el("h1", {}, "Incidents"),
        el("p", { class: "lead" }, "Recorded in the audit chain; a root-cause analysis is required to close one (paras 168-170).")), agentPicker(render)),
      table(["Id", "Severity", "Status", "Title", "Source", "Opened", "Root cause"],
        items.map((i) => [el("code", {}, i.id), chip(i.severity, "warn"), verdictChip(i.status), i.title, i.source,
          fmtTime(i.opened_at), i.rca ? i.rca.root_cause : "-"]), "No incidents recorded."));
  },

  async evidence() {
    const today = new Date().toISOString().slice(0, 10);
    const from = el("input", { type: "date", value: new Date(Date.now() - 30 * 864e5).toISOString().slice(0, 10), "aria-label": "From" });
    const to = el("input", { type: "date", value: today, "aria-label": "To" });
    const out = el("div", {});
    const go = async (e) => {
      e.target.disabled = true;
      out.replaceChildren(el("p", { class: "lead" }, "Verifying the log and building the pack..."));
      try {
        const r = await consoleApi(`/agents/${state.agent}/evidence`, { method: "POST", body: { from: from.value, to: to.value } });
        out.replaceChildren(el("div", { class: `banner ${r.verified ? "ok" : "bad"}` },
          r.verified ? "Log verified. " : "Log FAILED verification; the pack says so on its first page. ",
          el("a", { href: r.url, target: "_blank", rel: "noopener" }, "Download the evidence pack"), " (link valid 15 minutes)"),
          el("p", { class: "meta" }, "Content SHA-256: ", el("code", { class: "hash" }, r.content_sha256)));
      } catch (err) { out.replaceChildren(el("div", { class: "banner bad" }, err.message)); }
      e.target.disabled = false;
    };
    return el("div", {},
      el("div", { class: "row" }, el("div", {}, el("h1", {}, "Evidence pack"),
        el("p", { class: "lead" }, "One self-contained HTML report for a period: inventory, policy, tests, approvals, kill-switch drills, incidents and the RAAI coverage matrix.")), agentPicker(render)),
      el("div", { class: "card" }, el("div", { class: "row" },
        el("div", {}, el("label", {}, "From"), from), el("div", {}, el("label", {}, "To"), to),
        el("button", { class: "primary shrink", onclick: go }, "Build pack"))), out);
  },

  async run() {
    const apps = await consoleApi("/applications");
    const appSel = el("select", { "aria-label": "Application" }, apps.map((a) =>
      el("option", { value: a.application_id }, `${a.application_id}${a.note ? ` - ${a.note}` : ""}`)));
    const modeSel = el("select", { "aria-label": "Mode" },
      el("option", { value: "scripted" }, "Scripted underwriter (no LLM)"),
      el("option", { value: "compromised" }, "Hijacked model (every call should be blocked)"),
      el("option", { value: "live" }, "Live LLM (needs a Groq/Gemini key in SSM)"));
    const go = async () => {
      try {
        const r = await consoleApi("/runs", { method: "POST", body: { application_id: appSel.value, mode: modeSel.value } });
        toast(`Started ${r.run_id}. It appears in the audit log in a few seconds.`);
        VIEWS._run = r.run_id;
      } catch (e) { toast(e.message); }
    };
    return el("div", {}, el("h1", {}, "Run the LoanSathi demo"),
      el("p", { class: "lead" }, "Runs one synthetic application through the agent in AWS Lambda. Approvals it needs show up under Approvals."),
      el("div", { class: "card" }, el("div", { class: "row" },
        el("div", {}, el("label", {}, "Application"), appSel), el("div", {}, el("label", {}, "Mode"), modeSel),
        el("button", { class: "primary shrink", onclick: go }, "Start run"))),
      el("p", {}, el("button", { class: "link", onclick: () => navTo("audit") }, "Open the audit log")));
  },

  async admin() {
    if (!state.me.admin) return el("div", { class: "banner bad" }, "Admins only.");
    const agents = await consoleApi("/agents");
    const box = el("div", {}, el("h1", {}, "Admin"),
      el("p", { class: "lead" }, "Only this API's role can write the kill switch; the agent's role is denied by IAM (para 142)."));
    for (const a of agents) {
      const ks = a.kill_switch;
      const reason = el("input", { placeholder: "Reason (recorded)", "aria-label": `Reason for ${a.agent_id}` });
      const toolSel = el("select", { "aria-label": "Tool" }, el("option", { value: "" }, "Whole agent"));
      const flip = async (suspended) => {
        try {
          const body = { agent_id: a.agent_id, suspended, reason: reason.value };
          if (toolSel.value) body.tool = toolSel.value;
          await adminApi("/killswitch", { method: "POST", body });
          state.me = null; toast("Kill switch updated."); render();
        } catch (e) { toast(e.message); }
      };
      consoleApi(`/agents/${a.agent_id}/inventory`).then((c) => {
        const tools = Object.values(c.autonomy_and_human_involvement.tools_by_tier).flat();
        for (const t of [...new Set(tools)].sort()) toolSel.append(el("option", { value: t }, t));
      }).catch(() => {});
      box.append(el("div", { class: "card approval" },
        el("header", {}, el("strong", {}, `${a.name} (${a.agent_id})`),
          ks.suspended ? chip("SUSPENDED", "bad") : chip("active", "ok")),
        ks.suspended_tools.length ? el("p", { class: "meta" }, `Suspended tools: ${ks.suspended_tools.join(", ")}`) : null,
        el("p", { class: "meta" }, `Last change by ${ks.set_by || "-"}: ${ks.reason || "-"}`),
        el("div", { class: "row" }, toolSel, reason,
          el("button", { class: "danger shrink", onclick: () => flip(true) }, "Suspend"),
          el("button", { class: "secondary shrink", onclick: () => flip(false) }, "Resume"))));
    }
    const drillOut = el("div", {});
    box.append(el("h2", {}, "Kill-switch drill (paras 163-164)"),
      el("div", { class: "card" }, el("p", {}, "Suspends LoanSathi, checks the non-AI fallback and that a pre-approved action is blocked, isolates one tool, then restores it and measures recovery. Runs weekly on a schedule too."),
        el("button", { class: "primary", onclick: async (e) => {
          e.target.disabled = true;
          try {
            const r = await adminApi("/drill", { method: "POST", body: {} });
            drillOut.replaceChildren(el("div", { class: `banner ${r.passed ? "ok" : "bad"}` },
              `${r.passed ? "Passed" : "FAILED"}: suspend ${r.time_to_suspend_ms} ms, recover ${r.time_to_recover_ms} ms`),
            table(["Check", "Result", "Detail"], r.checks.map((c) => [c.name, c.passed ? chip("pass", "ok") : chip("fail", "bad"), c.detail || ""])));
          } catch (err) { drillOut.replaceChildren(el("div", { class: "banner bad" }, err.message)); }
          e.target.disabled = false;
        } }, "Run drill now"), drillOut));
    return box;
  },
};

// ------------------------------------------------------------------ boot

document.getElementById("signout").addEventListener("click", signOut);
window.addEventListener("hashchange", render);
finishSignIn().catch((e) => toast(e.message)).finally(render);
