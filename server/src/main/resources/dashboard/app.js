// SecureTasks server dashboard. Read-only. Everything from the server is put on the page with
// textContent (never innerHTML), so names, emails or targets can't inject script.
"use strict";

const $ = (id) => document.getElementById(id);
let tab = "overview";
let timer = null;
let auditFilter = "";

function el(tag, attrs, ...children) {
  const e = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (k === "class") e.className = v; else if (k === "text") e.textContent = v; else e.setAttribute(k, v);
  }
  for (const c of children) if (c != null) e.append(c instanceof Node ? c : document.createTextNode(String(c)));
  return e;
}
const time = (ms) => (ms ? new Date(ms).toLocaleString() : "—");
const ago = (ms) => {
  if (!ms) return "—";
  const s = Math.round((Date.now() - ms) / 1000);
  if (s < 60) return s + " s ago"; if (s < 3600) return Math.round(s / 60) + " min ago";
  if (s < 86400) return Math.round(s / 3600) + " h ago"; return Math.round(s / 86400) + " d ago";
};
const short = (h, n = 12) => (h && h.length > n ? h.slice(0, n) + "…" : h || "—");
const pill = (text, kind) => el("span", { class: "pill " + (kind || ""), text });

async function api(path) {
  const r = await fetch("/dashboard/api/" + path, { credentials: "same-origin", cache: "no-store" });
  if (r.status === 401) { showLogin(); throw new Error("signed out"); }
  if (!r.ok) throw new Error("HTTP " + r.status);
  return r.json();
}

function showLogin() {
  stopTimer();
  $("app").hidden = true; $("logout").hidden = true; $("login").hidden = false;
  $("password").focus();
}
function showApp() {
  $("login").hidden = true; $("app").hidden = false; $("logout").hidden = false;
  render(); startTimer();
}
function startTimer() { stopTimer(); if ($("auto").checked) timer = setInterval(render, 5000); }
function stopTimer() { if (timer) clearInterval(timer); timer = null; }

function table(headers, rows) {
  const t = el("table");
  t.append(el("thead", {}, el("tr", {}, ...headers.map((h) => el("th", { text: h })))));
  const body = el("tbody");
  rows.forEach((r) => body.append(r));
  if (!rows.length) body.append(el("tr", {}, el("td", { class: "muted", colspan: headers.length, text: "Nothing yet." })));
  t.append(body);
  return t;
}
const td = (content, cls) => { const c = el("td", cls ? { class: cls } : {}); c.append(content instanceof Node ? content : document.createTextNode(content ?? "—")); return c; };
function tile(label, value, sub, kind) {
  return el("div", { class: "tile " + (kind || "") }, el("div", { class: "label", text: label }),
    el("div", { class: "value", text: String(value) }), sub ? el("div", { class: "sub", text: sub }) : null);
}

// ------------------------------------------------------------------ views

const views = {
  async overview() {
    const o = await api("overview");
    const a = o.audit, p = o.policy;
    const frag = document.createDocumentFragment();
    frag.append(el("div", { class: "grid" },
      tile("Audit chain", a.chainOk && a.headsOk ? "intact" : "BROKEN",
        a.chainOk && a.headsOk ? `${a.entries} entries, ${a.signedHeads} signed heads verified` : (a.chainProblem || "a signed head doesn't match"),
        a.chainOk && a.headsOk ? "ok" : "bad"),
      tile("People", o.people, `${o.certified} approved · ${o.pending} waiting`),
      tile("Active phones", o.activeDevices, `${o.activeSessions} signed-in sessions`),
      tile("Tasks", o.tasksOpen + o.tasksInProgress + o.tasksDone, `${o.tasksOpen} open · ${o.tasksInProgress} in progress · ${o.tasksDone} done`),
      tile("Groups", o.groups),
      tile("Warnings in log", a.blockedOrReported, "would-have-blocked, refusals, failures", a.blockedOrReported ? "" : "ok"),
    ));

    const pol = el("div", { class: "kv" });
    const row = (k, v) => pol.append(el("div", { text: k }), v instanceof Node ? el("div", {}, v) : el("div", { text: v }));
    row("Version", p.published ? "v" + p.version + " · published " + time(p.updatedAtMillis) : "none published: safe defaults");
    if (p.published) row("Admin signature", p.signatureOk ? pill("✓ valid (re-checked now)", "ok") : pill("✗ INVALID", "bad"));
    const mode = (m) => pill(m, m === "enforce" ? "ok" : "warn");
    row("Screen capture", mode(p.screenCapture));
    row("USB debugging", mode(p.usbDebugging));
    row("Device check", mode(p.attestation));
    row("Minimum security patch", p.minPatch);
    row("Invites expire after", p.inviteDays + " days");
    row("Wipe phones unused for", p.inactivityDays + " days");
    row("App signing key", p.appDigest === "-" ? "not pinned" : short(p.appDigest, 24));
    frag.append(el("div", { class: "card" }, el("h2", { text: "Company policy (changed only from the admin's phone)" }), pol));

    frag.append(el("div", { class: "card" }, el("h2", { text: "Server" }),
      el("div", { class: "kv" }, el("div", { text: "Address phones use" }), el("div", { text: o.serverUrl }),
        el("div", { text: "Database" }), el("div", {}, pill(o.database, o.database === "up" ? "ok" : "bad")),
        el("div", { text: "Task contents" }), el("div", { text: "end-to-end encrypted: this server (and this page) can't read titles or descriptions" }))));
    return frag;
  },

  async audit() {
    const d = await api("audit");
    const s = d.summary;
    const frag = document.createDocumentFragment();
    frag.append(el("div", { class: "grid" },
      tile("Chain", s.chainOk ? "intact" : "BROKEN", s.chainOk ? "every hash and link re-checked" : s.chainProblem, s.chainOk ? "ok" : "bad"),
      tile("Signed heads", s.signedHeads, s.headsOk ? "server signatures valid" : "a signature or hash doesn't match", s.headsOk ? "ok" : "bad"),
      tile("Entries", s.entries),
      tile("Warnings", s.blockedOrReported, "would-have-blocked, refusals, failures"),
    ));
    const input = el("input", { type: "search", placeholder: "Filter: action, person, target…" });
    input.value = auditFilter;
    input.addEventListener("input", () => { auditFilter = input.value; filterRows(); });
    frag.append(el("div", { class: "toolbar" }, input, el("span", { class: "muted", text: "newest first · 🔏 = head signed by the server" })));

    const rows = d.entries.map((e) => {
      const warn = e.action.startsWith("would_have_blocked") || e.action.includes("refused") || e.action.endsWith("_failed");
      const tr = el("tr", { class: !e.ok || e.signedHead === false ? "bad" : warn ? "warn" : "" },
        td(String(e.seq), "mono"), td(time(e.atMillis)), td(e.actor), td(e.action, "mono"), td(e.target, "mono"),
        td(e.statementHash === "-" ? "—" : short(e.statementHash), "mono"), td(short(e.entryHash), "mono"),
        td(e.ok ? (e.signedHead === true ? "✓ 🔏" : e.signedHead === false ? "✗ bad signature" : "✓") : "✗ " + "tampered"));
      tr.dataset.search = (e.actor + " " + e.action + " " + e.target).toLowerCase();
      return tr;
    });
    const t = table(["#", "Time", "Who", "Action", "About", "Signed statement", "Entry hash", "Check"], rows);
    frag.append(t);
    function filterRows() {
      const q = auditFilter.toLowerCase();
      rows.forEach((r) => { r.hidden = q && !r.dataset.search.includes(q); });
    }
    filterRows();
    return frag;
  },

  async people() {
    const list = await api("people");
    return table(["Email", "Role", "Membership", "Signing key (safety code)", "Phones", "Last sign-in", "Device check", "Since"],
      list.map((p) => el("tr", { class: p.lockedUntilMillis ? "warn" : "" },
        td(p.email + (p.lockedUntilMillis ? "  (locked: wrong passwords)" : "")),
        td(pill(p.role, p.role === "admin" ? "ok" : "")),
        td(pill(p.membership === "certified" ? "approved (signed)" : "waiting for approval", p.membership === "certified" ? "ok" : "warn")),
        td(p.keyCode || "—", "mono"), td(String(p.activeDevices)), td(ago(p.lastLoginMillis)),
        td(p.deviceCheck === true ? pill("✓ passed", "ok") : p.deviceCheck === false ? pill("✗ " + p.deviceCheckDetail, "bad") : pill("not run")),
        td(time(p.createdMillis)))));
  },

  async devices() {
    const list = await api("devices");
    return table(["Certificate (SHA-256)", "Owner", "Subject", "Valid until", "Status", "Device check", "Checked", "Registered"],
      list.map((d) => el("tr", { class: d.revoked ? "warn" : "" },
        td(short(d.fingerprint, 16), "mono"), td(d.owner), td(d.subject, "mono"), td(time(d.notAfterMillis)),
        td(d.revoked ? pill("revoked", "warn") : d.notAfterMillis < Date.now() ? pill("expired", "warn") : pill("active", "ok")),
        td(d.attestOk === true ? pill("✓ passed", "ok") : d.attestOk === false ? pill("✗ " + d.attestDetail, "bad") : pill("not run")),
        td(ago(d.attestAtMillis)), td(time(d.createdMillis)))));
  },

  async tasks() {
    const list = await api("tasks");
    const frag = document.createDocumentFragment();
    frag.append(el("p", { class: "muted", text: "What the server knows about tasks: who, status, how deep they were delegated. "
      + "Titles and descriptions are end-to-end encrypted; only the phones of the people involved can read them." }));
    frag.append(table(["Task", "Content", "Status", "Created by", "Recipients", "Delegation", "Subtasks", "Version", "Updated"],
      list.map((t) => {
        let sub = "—";
        if (t.subtasks > 0) {
          const bar = el("span", { class: "bar" }, el("i"));
          bar.firstChild.style.width = Math.round((100 * t.subtasksDone) / t.subtasks) + "%";
          sub = el("span", {}, bar, `${t.subtasksDone}/${t.subtasks}`);
        } else if (t.parentId) sub = "subtask of " + short(t.parentId, 8);
        const status = t.status === "done" ? (t.autoDone ? "done (all subtasks)" : "done") : t.status.replace("_", " ");
        return el("tr", {},
          td(short(t.id, 8), "mono"), td("🔒 encrypted, " + t.ciphertextBytes + " bytes", "lock"),
          td(pill(status, t.status === "done" ? "ok" : "")), td(t.creator), td(String(t.recipients)),
          td(t.maxDepth + " of 3 levels"), td(sub), td(String(t.version)), td(ago(t.updatedMillis)));
      })));
    return frag;
  },

  async groups() {
    const list = await api("groups");
    return table(["Group", "Leader", "Members (role)", "Created"],
      list.map((g) => el("tr", {}, td(g.name), td(g.leader), td(g.members.join(", ") || "—"), td(time(g.createdMillis)))));
  },
};

async function render() {
  try {
    const content = await views[tab]();
    // Keep the scroll position and the filter box focus across live refreshes.
    const focused = document.activeElement && document.activeElement.type === "search";
    $("view").replaceChildren(content);
    if (focused) { const s = $("view").querySelector("input[type=search]"); if (s) { s.focus(); s.setSelectionRange(s.value.length, s.value.length); } }
    $("error").textContent = "";
    $("updated").textContent = "updated " + new Date().toLocaleTimeString();
  } catch (e) {
    if (e.message !== "signed out") $("error").textContent = "Couldn't load: " + e.message;
  }
}

// ------------------------------------------------------------------ wiring

document.addEventListener("DOMContentLoaded", () => {
  $("tabs").addEventListener("click", (ev) => {
    const b = ev.target.closest("button[data-tab]");
    if (!b) return;
    tab = b.dataset.tab;
    document.querySelectorAll("#tabs button").forEach((x) => x.classList.toggle("active", x === b));
    render();
  });
  $("auto").addEventListener("change", startTimer);
  $("loginForm").addEventListener("submit", async (ev) => {
    ev.preventDefault();
    $("loginError").textContent = "";
    const r = await fetch("/dashboard/login", {
      method: "POST", credentials: "same-origin",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ password: $("password").value }),
    });
    $("password").value = "";
    if (r.ok) showApp();
    else $("loginError").textContent = (await r.json().catch(() => ({}))).message || "HTTP " + r.status;
  });
  $("logout").addEventListener("click", async () => {
    await fetch("/dashboard/logout", { method: "POST", credentials: "same-origin" });
    showLogin();
  });
  // Already signed in (cookie)? Try loading; a 401 shows the sign-in form.
  api("overview").then(showApp).catch(() => {});
});
