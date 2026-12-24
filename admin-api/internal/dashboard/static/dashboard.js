"use strict";

(() => {
  const TOKEN_KEY = "vpssmtp.token";
  const state = {
    token: "",
    me: null,
    navSeq: 0,
    modalOnClose: null,
    modalLastFocus: null,
    modalKeyHandler: null,
    webhookEventTypes: [],
    deliveryFilter: { status: "", domain: "", account: "", limit: "100" },
    suppressionDomain: "",
    webhookFilter: { webhook_id: "", status: "" },
  };

  const routeTitles = {
    overview: "Overview",
    accounts: "Accounts",
    domains: "Domains & DKIM",
    delivery: "Delivery",
    bounces: "Bounces",
    suppressions: "Suppressions",
    queue: "Queue & Logs",
    webhooks: "Webhooks",
    "api-keys": "API keys",
  };

  class ApiError extends Error {
    constructor(status, message) {
      super(message);
      this.name = "ApiError";
      this.status = status;
    }
  }

  // --- storage and small utilities ------------------------------------------

  function storageGet(key) {
    try { return sessionStorage.getItem(key) || ""; } catch (_) { return ""; }
  }
  function storageSet(key, value) {
    try { sessionStorage.setItem(key, value); } catch (_) { /* private mode */ }
  }
  function storageRemove(key) {
    try { sessionStorage.removeItem(key); } catch (_) { /* private mode */ }
  }

  function appendChild(el, child) {
    if (child === null || child === undefined || child === false) return;
    if (Array.isArray(child)) {
      child.forEach((item) => appendChild(el, item));
      return;
    }
    if (child instanceof Node) {
      el.appendChild(child);
    } else {
      el.appendChild(document.createTextNode(String(child)));
    }
  }

  function h(tag, props, ...children) {
    const el = document.createElement(tag);
    const p = props || {};
    for (const [key, value] of Object.entries(p)) {
      if (value === null || value === undefined || value === false) continue;
      if (key === "class") {
        el.className = value;
      } else if (key === "text") {
        el.textContent = value;
      } else if (key === "value") {
        el.value = value;
      } else if (key === "checked") {
        el.checked = Boolean(value);
      } else if (key === "disabled") {
        el.disabled = Boolean(value);
      } else if (key === "selected") {
        el.selected = Boolean(value);
      } else if (key.startsWith("on") && typeof value === "function") {
        el.addEventListener(key.slice(2).toLowerCase(), value);
      } else if (value === true) {
        el.setAttribute(key, "");
      } else {
        el.setAttribute(key, String(value));
      }
    }
    children.forEach((child) => appendChild(el, child));
    return el;
  }

  function clear(el) {
    while (el.firstChild) el.removeChild(el.firstChild);
  }

  function fmtNumber(value) {
    const n = Number(value || 0);
    return Number.isFinite(n) ? n.toLocaleString() : "0";
  }

  function fmtBytes(value) {
    let n = Number(value || 0);
    if (!Number.isFinite(n) || n <= 0) return "0 B";
    const units = ["B", "KiB", "MiB", "GiB", "TiB"];
    let i = 0;
    while (n >= 1024 && i < units.length - 1) { n /= 1024; i++; }
    return `${n.toFixed(i === 0 ? 0 : 1)} ${units[i]}`;
  }

  function fmtTime(value) {
    if (!value) return "—";
    const d = new Date(value);
    if (Number.isNaN(d.getTime()) || d.getUTCFullYear() <= 1) return "—";
    return d.toLocaleString();
  }

  function fmtUnix(seconds) {
    const n = Number(seconds || 0);
    if (!n) return "—";
    return fmtTime(new Date(n * 1000).toISOString());
  }

  function slug(value) {
    return String(value || "muted").toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-+|-+$/g, "") || "muted";
  }

  function badge(text, kind) {
    return h("span", { class: `badge badge-${slug(kind || text)}`, text: String(text) });
  }

  function shortId(id) {
    if (!id) return "—";
    const s = String(id);
    return s.length > 26 ? `${s.slice(0, 12)}…${s.slice(-8)}` : s;
  }

  function scopeList() {
    return (state.me && Array.isArray(state.me.scopes)) ? state.me.scopes : [];
  }
  function hasScope(want) {
    const scopes = scopeList();
    if (scopes.includes("admin")) return true;
    if (want === "read") return scopes.includes("read") || scopes.includes("write");
    if (want === "write") return scopes.includes("write");
    return scopes.includes(want);
  }
  function canWrite() { return hasScope("write"); }
  function canAdmin() { return hasScope("admin"); }

  function guardWrite() {
    if (canWrite()) return true;
    toast("This token is read-only; sign in with a write or admin token to make changes.", "warn");
    return false;
  }

  function button(label, onclick, opts) {
    const o = opts || {};
    let cls = "btn";
    if (o.small) cls += " btn-sm";
    if (o.kind) cls += ` btn-${o.kind}`;
    return h("button", {
      type: "button",
      class: cls,
      onclick: onclick,
      disabled: Boolean(o.disabled),
      title: o.title || null,
    }, label);
  }

  function card(title, subtitle, actions, ...children) {
    return h("section", { class: "card" },
      h("div", { class: "card-header" },
        h("div", {}, h("h2", { text: title }), subtitle ? h("p", { text: subtitle }) : null),
        actions ? h("div", { class: "panel-actions" }, actions) : null
      ),
      ...children
    );
  }

  function table(headers, rows, emptyText) {
    if (!rows || rows.length === 0) {
      return h("p", { class: "empty", text: emptyText || "Nothing to show yet." });
    }
    return h("div", { class: "table-wrap" },
      h("table", {},
        h("thead", {}, h("tr", {}, headers.map((hd) => h("th", { text: hd })))),
        h("tbody", {}, rows.map((cells) => h("tr", {}, cells.map((cell) => h("td", {}, cell)))))
      )
    );
  }

  function errorText(err) {
    if (!err) return "Unknown error";
    return err.message || String(err);
  }

  // --- API, toasts, modals ---------------------------------------------------

  async function api(path, options) {
    const o = options || {};
    const headers = { Authorization: `Bearer ${state.token}` };
    let body;
    if (o.body !== undefined) {
      headers["Content-Type"] = "application/json";
      body = JSON.stringify(o.body);
    }
    let res;
    try {
      res = await fetch(path, { method: o.method || "GET", headers, body, cache: "no-store" });
    } catch (err) {
      throw new ApiError(0, `Cannot reach the admin API: ${errorText(err)}`);
    }
    const text = await res.text();
    let data = null;
    if (text) {
      try { data = JSON.parse(text); } catch (_) { data = null; }
    }
    if (res.status === 401) {
      handleUnauthorized("Your token is missing, invalid or expired.");
      throw new ApiError(401, "Unauthorized");
    }
    if (!res.ok) {
      const message = data && data.error ? data.error : `Request failed with HTTP ${res.status}`;
      throw new ApiError(res.status, message);
    }
    return data;
  }

  function toast(message, kind) {
    const root = document.getElementById("toast-root");
    const el = h("div", { class: `toast toast-${slug(kind || "info")}`, role: "status" },
      h("span", { text: message }),
      h("button", { type: "button", "aria-label": "Dismiss", onclick: () => el.remove() }, "×")
    );
    root.appendChild(el);
    setTimeout(() => el.remove(), 6000);
  }

  function closeModal() {
    const root = document.getElementById("modal-root");
    clear(root);
    if (state.modalKeyHandler) {
      document.removeEventListener("keydown", state.modalKeyHandler);
      state.modalKeyHandler = null;
    }
    const cb = state.modalOnClose;
    state.modalOnClose = null;
    if (state.modalLastFocus && state.modalLastFocus.isConnected) {
      try { state.modalLastFocus.focus(); } catch (_) { /* ignore */ }
    }
    state.modalLastFocus = null;
    if (cb) cb();
  }

  function openModal(opts) {
    const o = opts || {};
    closeModal();
    const root = document.getElementById("modal-root");
    const closeBtn = h("button", {
      type: "button", class: "modal-close", "aria-label": "Close dialog", onclick: closeModal,
    }, "×");
    const modal = h("div", {
      class: "modal" + (o.wide ? " modal-wide" : ""),
      role: "dialog", "aria-modal": "true", "aria-label": o.title || "Dialog",
    },
      h("div", { class: "modal-header" }, h("h2", { text: o.title || "" }), closeBtn),
      h("div", { class: "modal-body" }, o.body),
      o.footer ? h("div", { class: "modal-footer" }, o.footer) : null
    );
    const backdrop = h("div", {
      class: "modal-backdrop",
      onclick: (e) => { if (e.target === backdrop) closeModal(); },
    }, modal);
    state.modalLastFocus = document.activeElement;
    state.modalOnClose = o.onClose || null;
    const keyHandler = (e) => { if (e.key === "Escape") { e.preventDefault(); closeModal(); } };
    state.modalKeyHandler = keyHandler;
    document.addEventListener("keydown", keyHandler);
    root.replaceChildren(backdrop);
    const field = modal.querySelector(".modal-body input, .modal-body select, .modal-body textarea");
    const focusable = field || modal.querySelector("button");
    if (focusable) {
      try { focusable.focus(); } catch (_) { /* ignore */ }
    }
    return { close: closeModal, modal };
  }

  function confirmAction(title, message, label, danger) {
    return new Promise((resolve) => {
      let settled = false;
      const settle = (value) => {
        if (settled) return;
        settled = true;
        closeModal();
        resolve(value);
      };
      openModal({
        title,
        body: h("p", { text: message }),
        footer: [
          button("Cancel", () => settle(false)),
          button(label || "Confirm", () => settle(true), { kind: danger ? "danger" : "primary" }),
        ],
        onClose: () => { if (!settled) { settled = true; resolve(false); } },
      });
    });
  }

  function showSecret(title, secret, note) {
    const input = h("input", {
      type: "text", class: "input mono", readonly: true, value: secret, "aria-label": "Secret value",
      onclick: (e) => { if (e.target.select) e.target.select(); },
    });
    const copyBtn = h("button", {
      type: "button", class: "btn",
      onclick: async () => {
        try {
          await navigator.clipboard.writeText(secret);
          toast("Copied to clipboard", "success");
        } catch (_) {
          input.select();
          try {
            document.execCommand("copy");
            toast("Copied to clipboard", "success");
          } catch (__) {
            toast("Copy failed; select the value and copy it manually.", "error");
          }
        }
      },
    }, "Copy");
    openModal({
      title,
      body: h("div", { class: "stack" },
        note ? h("p", { class: "notice notice-warn", text: note }) : null,
        h("div", { class: "secret-box" }, input, copyBtn)
      ),
      footer: [button("Done", closeModal, { kind: "primary" })],
    });
    input.focus();
    input.select();
  }

  // --- authentication and navigation ----------------------------------------

  function handleUnauthorized(message) {
    state.token = "";
    state.me = null;
    storageRemove(TOKEN_KEY);
    closeModal();
    document.getElementById("app").hidden = true;
    document.getElementById("login").hidden = false;
    const err = document.getElementById("login-error");
    if (message) {
      err.textContent = message;
      err.hidden = false;
    } else {
      err.hidden = true;
      err.textContent = "";
    }
    const input = document.getElementById("login-token");
    input.value = "";
    try { input.focus(); } catch (_) { /* ignore */ }
  }

  function renderWhoAmI() {
    const who = document.getElementById("whoami");
    clear(who);
    if (!state.me) return;
    who.appendChild(h("strong", { text: state.me.name || "token" }));
    const kind = state.me.api_key ? "API key" : "admin token";
    who.appendChild(document.createTextNode(kind + " · " + scopeList().join(", ")));
    const conn = document.getElementById("connection");
    conn.textContent = `${state.me.name || "token"} (${scopeList().join(", ")})`;
  }

  function updateReadonlyBanner() {
    const banner = document.getElementById("readonly-banner");
    if (state.me && !canWrite()) {
      banner.textContent = "Read-only token: this dashboard can display data, but changes are disabled.";
      banner.hidden = false;
    } else {
      banner.hidden = true;
      banner.textContent = "";
    }
  }

  async function tryLogin(token) {
    state.token = token;
    try {
      const me = await api("/v1/me");
      state.me = me;
      storageSet(TOKEN_KEY, token);
      document.getElementById("login").hidden = true;
      document.getElementById("app").hidden = false;
      renderWhoAmI();
      updateReadonlyBanner();
      if (!location.hash || location.hash === "#") {
        location.hash = "#/overview";
      } else {
        navigate();
      }
    } catch (err) {
      state.token = "";
      state.me = null;
      storageRemove(TOKEN_KEY);
      if (err.status === 401) return;
      document.getElementById("app").hidden = true;
      document.getElementById("login").hidden = false;
      const box = document.getElementById("login-error");
      box.textContent = errorText(err);
      box.hidden = false;
    }
  }

  function showLoading() {
    document.getElementById("content").replaceChildren(
      h("div", { class: "card" }, h("p", { class: "muted", text: "Loading…" }))
    );
  }

  function showError(err, retry) {
    document.getElementById("content").replaceChildren(
      h("div", { class: "card" },
        h("h2", { text: "Something went wrong" }),
        h("p", { class: "form-error", text: errorText(err) }),
        retry ? h("div", {}, button("Retry", retry)) : null
      )
    );
  }

  function isCurrent(seq) {
    return seq === state.navSeq && Boolean(state.me);
  }

  function setContent(seq, nodes) {
    if (!isCurrent(seq)) return;
    document.getElementById("content").replaceChildren(...nodes.filter(Boolean));
  }

  const routes = {
    overview: renderOverview,
    accounts: renderAccounts,
    domains: renderDomains,
    delivery: renderDelivery,
    bounces: renderBounces,
    suppressions: renderSuppressions,
    queue: renderQueue,
    webhooks: renderWebhooks,
    "api-keys": renderApiKeys,
  };

  async function navigate() {
    if (!state.me) return;
    const raw = location.hash.replace(/^#\/?/, "").split("?")[0];
    const route = routes[raw] ? raw : "overview";
    if (!routes[raw] && location.hash !== "#/overview") {
      location.hash = "#/overview";
      return;
    }
    state.route = route;
    const seq = ++state.navSeq;
    document.querySelectorAll(".nav a").forEach((a) => {
      const active = a.dataset.route === route;
      a.classList.toggle("active", active);
      if (active) a.setAttribute("aria-current", "page");
      else a.removeAttribute("aria-current");
    });
    document.getElementById("page-title").textContent = routeTitles[route] || "Overview";
    document.getElementById("app").classList.remove("sidebar-open");
    closeModal();
    showLoading();
    try {
      await routes[route](seq);
    } catch (err) {
      if (seq !== state.navSeq || err.status === 401) return;
      showError(err, navigate);
    }
  }

  // --- overview -------------------------------------------------------------

  async function renderOverview(seq) {
    const [health, delivery, domainStats, messages] = await Promise.all([
      api("/healthz"),
      api("/v1/stats/delivery?days=7"),
      api("/v1/stats/domains?days=7"),
      api("/v1/messages?limit=10"),
    ]);
    let queue = null;
    let queueError = "";
    try { queue = await api("/v1/queue"); } catch (err) { queueError = errorText(err); }
    if (!isCurrent(seq)) return;

    const stat = (label, value, sub) => h("section", { class: "card stat-card" },
      h("span", { class: "stat-label", text: label }),
      h("span", { class: "stat-value", text: fmtNumber(value) }),
      sub ? h("span", { class: "stat-sub", text: sub }) : null
    );

    const statusCard = card("System health", "Live status from the mail agent and admin API.", [
      button("Refresh", navigate, { small: true }),
    ],
      h("div", { class: "split" },
        badge(health.status || "unknown", health.status === "ok" ? "ok" : "degraded"),
        h("span", { class: "muted small", text: health.sync && health.sync.at ? `Last sync ${fmtTime(health.sync.at)}` : "No sync yet" })
      ),
      health.agent_error ? h("p", { class: "warning-panel", text: `Agent unreachable: ${health.agent_error}` }) : null,
      health.sync && health.sync.error ? h("p", { class: "warning-panel", text: `Sync failed: ${health.sync.error}` }) : null,
      health.disk_error ? h("p", { class: "warning-panel", text: `Disk check failed: ${health.disk_error}` }) : null
    );

    const statCards = h("div", { class: "grid-cards" },
      stat("Delivered", delivery.delivered, "Last 7 days"),
      stat("Deferred", delivery.deferred, "Last 7 days"),
      stat("Bounced", delivery.bounced, "Last 7 days"),
      stat("Submitted / queued", (delivery.submitted || 0) + (delivery.queued || 0), "Last 7 days")
    );

    const checks = (health.agent && Array.isArray(health.agent.checks)) ? health.agent.checks : [];
    const checksCard = card("Agent checks", "Postfix, Dovecot, Rspamd, TLS and disk checks.",
      null,
      checks.length ? h("div", { class: "check-list" }, checks.map((c) => h("div", { class: "check-item" },
        h("div", {}, h("strong", { text: c.name }), c.detail ? h("div", { class: "muted small", text: c.detail }) : null),
        badge(c.ok ? "ok" : "failed", c.ok ? "ok" : "failed")
      ))) : h("p", { class: "empty", text: "No agent checks reported." })
    );

    const disks = [];
    if (health.disk) disks.push({ path: health.disk.path || "state", ...health.disk });
    if (health.agent && Array.isArray(health.agent.disks)) {
      for (const d of health.agent.disks) disks.push(d);
    }
    const diskCard = card("Disk usage", `Warning threshold is configured on the server.`, null,
      disks.length ? h("div", { class: "disk-list" }, disks.map((d) => h("div", { class: "disk-item" },
        h("div", { class: "disk-meta" },
          h("strong", { text: d.path || "filesystem" }),
          h("span", { text: `${Number(d.used_percent || 0).toFixed(1)}% used · ${fmtBytes(d.free_bytes)} free` })
        ),
        h("progress", { max: "100", value: String(Math.max(0, Math.min(100, Number(d.used_percent || 0)))) })
      ))) : h("p", { class: "empty", text: "No disk metrics available." })
    );

    const wh = health.webhooks || {};
    const webhooksCard = card("Webhooks", "Outbound event delivery from the durable outbox.", [
      h("a", { href: "#/webhooks", class: "btn btn-sm" }, "Manage"),
    ],
      h("div", { class: "check-list" },
        h("div", { class: "check-item" }, h("span", { text: "Endpoints" }), h("strong", { text: `${fmtNumber(wh.enabled_endpoints)} enabled / ${fmtNumber(wh.endpoints)} total` })),
        h("div", { class: "check-item" }, h("span", { text: "Pending deliveries" }), h("strong", { text: fmtNumber(wh.pending_deliveries) })),
        h("div", { class: "check-item" }, h("span", { text: "Dead deliveries" }), badge(fmtNumber(wh.dead_deliveries), wh.dead_deliveries ? "failed" : "ok")),
        h("div", { class: "check-item" }, h("span", { text: "Succeeded deliveries" }), h("strong", { text: fmtNumber(wh.succeeded_deliveries) }))
      )
    );

    const queueCard = card("Queue", "Current Postfix queue depth.", [
      h("a", { href: "#/queue", class: "btn btn-sm" }, "Open queue"),
    ],
      queueError ? h("p", { class: "warning-panel", text: queueError }) :
        h("p", { class: "stat-value", text: fmtNumber(Array.isArray(queue) ? queue.length : 0) })
    );

    const syncCard = card("Reconciliation and DKIM", "State pushed to the mail container.", null,
      h("div", { class: "check-list" },
        h("div", { class: "check-item" },
          h("span", { text: "Last reconciliation" }),
          badge(health.sync && health.sync.ok ? "ok" : "failed", health.sync && health.sync.ok ? "ok" : "failed")
        ),
        ...Object.entries((health.sync && health.sync.keys) || {}).map(([key, val]) => h("div", { class: "check-item" },
          h("span", { class: "mono", text: key }),
          badge(val, val === "ok" ? "ok" : "failed")
        ))
      )
    );

    const domainRows = (domainStats || []).map((row) => [
      h("strong", { text: row.domain }),
      fmtNumber(row.submitted),
      fmtNumber(row.delivered),
      fmtNumber(row.deferred),
      fmtNumber(row.bounced),
    ]);
    const domainsCard = card("Domains in the last 7 days", "", null,
      table(["Domain", "Submitted", "Delivered", "Deferred", "Bounced"], domainRows, "No delivery records for this period.")
    );

    const messageRows = (messages || []).map((m) => [
      h("span", { class: "nowrap", text: fmtTime(m.created_at) }),
      h("span", { class: "cell-break", text: m.recipient }),
      h("span", { text: m.domain }),
      badge(m.status, m.status),
      h("button", { type: "button", class: "btn btn-sm", onclick: () => showMessageDetail(m.id) }, "Events"),
    ]);
    const messagesCard = card("Recent delivery records", "Newest first.", [
      h("a", { href: "#/delivery", class: "btn btn-sm" }, "All messages"),
    ], table(["Created", "Recipient", "Domain", "Status", ""], messageRows, "No delivery records yet."));

    setContent(seq, [
      statusCard,
      statCards,
      h("div", { class: "grid-2" }, checksCard, diskCard),
      h("div", { class: "grid-2" }, webhooksCard, queueCard),
      h("div", { class: "grid-2" }, syncCard, domainsCard),
      messagesCard,
    ]);
  }

  // --- accounts -------------------------------------------------------------

  async function renderAccounts(seq) {
    const [users, domains] = await Promise.all([api("/v1/users"), api("/v1/domains")]);
    if (!isCurrent(seq)) return;

    const rows = users.map((u) => [
      h("strong", { text: u.username }),
      (u.domains && u.domains.length) ? h("div", { class: "chips" }, u.domains.map((d) => h("span", { class: "chip", text: d }))) : h("span", { class: "muted", text: "any registered domain" }),
      h("span", { class: "nowrap", text: `${fmtNumber(u.usage_today)} / ${u.daily_limit > 0 ? fmtNumber(u.daily_limit) : "∞"}` }),
      badge(u.enabled ? "enabled" : "disabled", u.enabled ? "ok" : "muted"),
      h("div", { class: "row" },
        button("Edit", () => openAccountModal(u, domains), { small: true, disabled: !canWrite() }),
        button("Rotate password", () => rotatePassword(u.username), { small: true, disabled: !canWrite() }),
        button(u.enabled ? "Disable" : "Enable", () => toggleUser(u), { small: true, disabled: !canWrite() }),
        button("Delete", () => deleteUser(u.username), { small: true, danger: true, disabled: !canWrite() })
      ),
    ]);

    setContent(seq, [
      card("SMTP accounts", "Accounts authenticate on ports 587 and 465. Passwords are shown only once.", [
        button("New account", () => openAccountModal(null, domains), { kind: "primary", disabled: !canWrite() }),
      ], table(["Username", "Allowed domains", "Today", "Status", "Actions"], rows, "No accounts yet.")),
    ]);
  }

  function openAccountModal(user, domains) {
    const editing = Boolean(user);
    const username = h("input", {
      type: "text", value: editing ? user.username : "", placeholder: "invoices@example.com",
      disabled: editing, spellcheck: "false", autocomplete: "off", required: true,
    });
    const password = editing ? null : h("input", { type: "password", placeholder: "leave blank to generate", autocomplete: "new-password" });
    const domainsInput = h("input", {
      type: "text", value: editing && user.domains ? user.domains.join(", ") : "",
      placeholder: "example.com, example.org (blank = any registered domain)", spellcheck: "false",
    });
    const limit = h("input", { type: "number", min: "0", value: String(editing ? user.daily_limit : 0) });
    const enabled = h("input", { type: "checkbox", checked: editing ? user.enabled : true });
    const error = h("p", { class: "form-error", hidden: true });

    const form = h("form", { class: "form-grid" },
      h("label", { class: "field" }, h("span", { text: "Username (email address)" }), username),
      password ? h("label", { class: "field" }, h("span", { text: "Password" }), password, h("span", { class: "field-hint", text: "At least 12 characters, or leave blank and one will be generated." })) : null,
      h("label", { class: "field" }, h("span", { text: "Allowed sending domains" }), domainsInput,
        h("span", { class: "field-hint", text: `Registered domains: ${(domains || []).map((d) => d.domain).join(", ") || "none yet"}` })),
      h("div", { class: "form-grid cols-2" },
        h("label", { class: "field" }, h("span", { text: "Daily limit (0 = unlimited)" }), limit),
        h("label", { class: "checkbox" }, enabled, h("span", { text: "Enabled" }))
      ),
      error
    );

    const save = h("button", { type: "submit", class: "btn btn-primary" }, editing ? "Save changes" : "Create account");
    form.addEventListener("submit", async (e) => {
      e.preventDefault();
      error.hidden = true;
      const list = domainsInput.value.split(",").map((s) => s.trim()).filter(Boolean);
      const payload = {
        domains: list,
        daily_limit: Math.max(0, Math.floor(Number(limit.value) || 0)),
        enabled: enabled.checked,
      };
      if (!editing) {
        payload.username = username.value.trim();
        if (password.value) payload.password = password.value;
      }
      save.disabled = true;
      try {
        if (editing) {
          await api(`/v1/users/${encodeURIComponent(user.username)}`, { method: "PUT", body: payload });
          closeModal();
          toast("Account updated", "success");
          navigate();
        } else {
          const created = await api("/v1/users", { method: "POST", body: payload });
          closeModal();
          navigate();
          toast("Account created", "success");
          if (created && created.password) {
            showSecret("Account password", created.password, `Store this password now for ${created.username}; it will not be shown again.`);
          }
        }
      } catch (err) {
        error.textContent = errorText(err);
        error.hidden = false;
        save.disabled = false;
      }
    });

    openModal({
      title: editing ? `Edit ${user.username}` : "New SMTP account",
      body: form,
      footer: [button("Cancel", closeModal), save],
    });
  }

  async function rotatePassword(name) {
    if (!guardWrite()) return;
    const ok = await confirmAction("Rotate password", `Generate a new password for ${name}? The old password stops working immediately.`, "Rotate");
    if (!ok) return;
    try {
      const res = await api(`/v1/users/${encodeURIComponent(name)}/password`, { method: "POST", body: {} });
      navigate();
      showSecret("New password", res.password, `Store this password now for ${name}; it will not be shown again.`);
    } catch (err) {
      toast(errorText(err), "error");
    }
  }

  async function toggleUser(u) {
    if (!guardWrite()) return;
    try {
      await api(`/v1/users/${encodeURIComponent(u.username)}`, { method: "PUT", body: { enabled: !u.enabled } });
      toast(u.enabled ? "Account disabled" : "Account enabled", "success");
      navigate();
    } catch (err) {
      toast(errorText(err), "error");
    }
  }

  async function deleteUser(name) {
    if (!guardWrite()) return;
    const ok = await confirmAction("Delete account", `Delete ${name}? This cannot be undone.`, "Delete", true);
    if (!ok) return;
    try {
      await api(`/v1/users/${encodeURIComponent(name)}`, { method: "DELETE" });
      toast("Account deleted", "success");
      navigate();
    } catch (err) {
      toast(errorText(err), "error");
    }
  }

  // --- domains and DKIM -----------------------------------------------------

  async function renderDomains(seq) {
    const domains = await api("/v1/domains");
    if (!isCurrent(seq)) return;

    const rows = domains.map((d) => {
      const active = (d.keys || []).find((k) => k.active);
      return [
        h("strong", { text: d.domain }),
        active ? h("div", {}, h("span", { class: "mono", text: active.selector }), " ", badge(active.status || "unknown", active.status === "ok" ? "ok" : "failed")) : h("span", { class: "muted", text: "no active key" }),
        h("span", { class: "nowrap", text: `${fmtNumber(d.usage_today)} / ${d.effective_daily_limit > 0 ? fmtNumber(d.effective_daily_limit) : "∞"}` }),
        h("span", { class: "small muted", text: `hard ${fmtNumber(d.quota.daily_limit)}, ramp ${fmtNumber(d.quota.ramp_start)} × ${d.quota.ramp_growth} → ${fmtNumber(d.quota.ramp_cap)}` }),
        h("div", { class: "row" },
          button("DNS", () => showDomainDNS(d), { small: true }),
          button("Verify", () => verifyDomain(d), { small: true }),
          button("Quota", () => openQuotaModal(d), { small: true, disabled: !canWrite() }),
          button("Prepare key", () => openPrepareDKIM(d), { small: true, disabled: !canWrite() }),
          button("Activate key", () => activateDKIM(d), { small: true, disabled: !canWrite() || !hasPendingKey(d) }),
          button("Delete", () => deleteDomain(d.domain), { small: true, danger: true, disabled: !canWrite() })
        ),
      ];
    });

    const cards = domains.map((d) => {
      const active = (d.keys || []).find((k) => k.active);
      return h("div", { class: "key-item" },
        h("div", {},
          h("strong", { text: d.domain }),
          h("div", { class: "muted small", text: `Created ${fmtTime(d.created_at)} · updated ${fmtTime(d.updated_at)}` })
        ),
        h("div", { class: "row" },
          active ? badge(`active ${active.selector}`, "ok") : badge("no active key", "failed"),
          hasPendingKey(d) ? badge(`pending ${pendingKey(d).selector}`, "pending") : null
        )
      );
    });

    setContent(seq, [
      card("Sending domains and DKIM", "Each domain has its own DKIM key, quota and warm-up ramp.", [
        button("Register domain", () => openCreateDomainModal(), { kind: "primary", disabled: !canWrite() }),
      ], table(["Domain", "Active key", "Today / limit", "Quota", "Actions"], rows, "No domains registered yet.")),
      domains.length ? card("Key overview", "", null, h("div", { class: "key-list" }, cards)) : null,
    ]);
  }

  function pendingKey(d) {
    const active = (d.keys || []).find((k) => k.active);
    const activeTime = active ? new Date(active.created_at).getTime() : 0;
    let best = null;
    for (const k of (d.keys || [])) {
      if (k.active) continue;
      const t = new Date(k.created_at).getTime();
      if (t > activeTime && (!best || t > new Date(best.created_at).getTime())) best = k;
    }
    return best;
  }
  function hasPendingKey(d) { return Boolean(pendingKey(d)); }

  function openCreateDomainModal() {
    const domain = h("input", { type: "text", placeholder: "example.com", spellcheck: "false", autocomplete: "off" });
    const selector = h("input", { type: "text", placeholder: "optional, e.g. s202612", spellcheck: "false" });
    const error = h("p", { class: "form-error", hidden: true });
    const form = h("form", { class: "form-grid" },
      h("label", { class: "field" }, h("span", { text: "Domain" }), domain),
      h("label", { class: "field" }, h("span", { text: "DKIM selector" }), selector,
        h("span", { class: "field-hint", text: "Leave blank to use the configured default." })),
      error
    );
    const save = h("button", { type: "submit", class: "btn btn-primary" }, "Register domain");
    form.addEventListener("submit", async (e) => {
      e.preventDefault();
      error.hidden = true;
      const body = { domain: domain.value.trim() };
      if (selector.value.trim()) body.selector = selector.value.trim();
      save.disabled = true;
      try {
        await api("/v1/domains", { method: "POST", body });
        closeModal();
        toast("Domain registered and DKIM key created", "success");
        navigate();
      } catch (err) {
        error.textContent = errorText(err);
        error.hidden = false;
        save.disabled = false;
      }
    });
    openModal({ title: "Register sending domain", body: form, footer: [button("Cancel", closeModal), save] });
  }

  async function showDomainDNS(d) {
    try {
      const data = await api(`/v1/domains/${encodeURIComponent(d.domain)}/dns`);
      const rows = (data.records || []).map((r) => [
        h("span", { class: "mono", text: r.type }),
        h("span", { class: "mono cell-break", text: r.name }),
        h("span", { class: "mono cell-break", text: r.value }),
        h("span", { class: "muted", text: String(r.ttl || "") }),
      ]);
      const text = (data.records || []).map((r) => `${r.type} ${r.name} ${r.value}`).join("\n");
      const copy = h("button", {
        type: "button", class: "btn",
        onclick: async () => {
          try { await navigator.clipboard.writeText(text); toast("DNS records copied", "success"); }
          catch (_) { toast("Copy failed; select and copy the values manually.", "error"); }
        },
      }, "Copy records");
      openModal({
        title: `DNS records for ${data.domain}`,
        wide: true,
        body: h("div", { class: "stack" },
          table(["Type", "Name", "Value", "TTL"], rows, "No DNS records."),
          (data.notes || []).length ? h("div", { class: "notice" }, h("strong", { text: "Notes" }),
            h("ul", {}, (data.notes || []).map((n) => h("li", { text: n })))) : null
        ),
        footer: [copy, button("Close", closeModal, { kind: "primary" })],
      });
    } catch (err) {
      toast(errorText(err), "error");
    }
  }

  async function verifyDomain(d) {
    toast("Checking DNS records…", "info");
    try {
      const data = await api(`/v1/domains/${encodeURIComponent(d.domain)}/verify`);
      const rows = (data.checks || []).map((c) => [
        h("strong", { text: c.name || c.type || "check" }),
        badge(c.ok ? "ok" : "failed", c.ok ? "ok" : "failed"),
        h("span", { class: "cell-break small", text: c.detail || c.message || "" }),
      ]);
      openModal({
        title: `DNS verification for ${data.domain}`,
        wide: true,
        body: h("div", { class: "stack" },
          h("div", { class: "row" }, h("span", { text: "Overall:" }), badge(data.ok ? "ok" : "failed", data.ok ? "ok" : "failed")),
          table(["Check", "Status", "Detail"], rows, "No checks returned.")
        ),
        footer: [button("Close", closeModal, { kind: "primary" })],
      });
    } catch (err) {
      toast(errorText(err), "error");
    }
  }

  function openQuotaModal(d) {
    if (!guardWrite()) return;
    const q = d.quota || {};
    const daily = h("input", { type: "number", min: "0", value: String(q.daily_limit || 0) });
    const start = h("input", { type: "number", min: "0", value: String(q.ramp_start || 0) });
    const growth = h("input", { type: "number", min: "0", step: "0.1", value: String(q.ramp_growth || 0) });
    const cap = h("input", { type: "number", min: "0", value: String(q.ramp_cap || 0) });
    const error = h("p", { class: "form-error", hidden: true });
    const form = h("form", { class: "form-grid" },
      h("div", { class: "form-grid cols-2" },
        h("label", { class: "field" }, h("span", { text: "Daily limit (0 = unlimited)" }), daily),
        h("label", { class: "field" }, h("span", { text: "Ramp start" }), start),
        h("label", { class: "field" }, h("span", { text: "Ramp growth" }), growth),
        h("label", { class: "field" }, h("span", { text: "Ramp cap" }), cap)
      ),
      h("p", { class: "field-hint", text: "Effective today: " + (d.effective_daily_limit > 0 ? fmtNumber(d.effective_daily_limit) : "unlimited") + ". Warm-up applies while ramp start is above 0 and growth is above 1." }),
      error
    );
    const save = h("button", { type: "submit", class: "btn btn-primary" }, "Save quota");
    form.addEventListener("submit", async (e) => {
      e.preventDefault();
      error.hidden = true;
      const body = {
        daily_limit: Math.max(0, Math.floor(Number(daily.value) || 0)),
        ramp_start: Math.max(0, Math.floor(Number(start.value) || 0)),
        ramp_growth: Number(growth.value) || 0,
        ramp_cap: Math.max(0, Math.floor(Number(cap.value) || 0)),
      };
      save.disabled = true;
      try {
        await api(`/v1/domains/${encodeURIComponent(d.domain)}/quota`, { method: "PUT", body });
        closeModal();
        toast("Quota updated", "success");
        navigate();
      } catch (err) {
        error.textContent = errorText(err);
        error.hidden = false;
        save.disabled = false;
      }
    });
    openModal({ title: `Quota for ${d.domain}`, body: form, footer: [button("Cancel", closeModal), save] });
  }

  function openPrepareDKIM(d) {
    if (!guardWrite()) return;
    const selector = h("input", { type: "text", placeholder: "leave blank for the next selector", spellcheck: "false" });
    const error = h("p", { class: "form-error", hidden: true });
    const form = h("form", { class: "form-grid" },
      h("p", { class: "notice", text: "Preparing a key creates it without changing signing. Publish the DNS record, verify it, then activate the key." }),
      h("label", { class: "field" }, h("span", { text: "Selector (optional)" }), selector),
      error
    );
    const save = h("button", { type: "submit", class: "btn btn-primary" }, "Prepare key");
    form.addEventListener("submit", async (e) => {
      e.preventDefault();
      error.hidden = true;
      const body = {};
      if (selector.value.trim()) body.selector = selector.value.trim();
      save.disabled = true;
      try {
        const res = await api(`/v1/domains/${encodeURIComponent(d.domain)}/dkim/prepare`, { method: "POST", body });
        closeModal();
        navigate();
        toast("Pending DKIM key created", "success");
        openModal({
          title: "Publish the new DKIM record",
          body: h("div", { class: "stack" },
            h("p", { text: res.next || "Publish the record, verify DNS, then activate the key." }),
            h("pre", { class: "code-block" }, `${res.record.type} ${res.record.name}\n${res.record.value}`)
          ),
          footer: [button("Close", closeModal, { kind: "primary" })],
        });
      } catch (err) {
        error.textContent = errorText(err);
        error.hidden = false;
        save.disabled = false;
      }
    });
    openModal({ title: `Prepare DKIM key for ${d.domain}`, body: form, footer: [button("Cancel", closeModal), save] });
  }

  async function activateDKIM(d) {
    if (!guardWrite()) return;
    const key = pendingKey(d);
    if (!key) return;
    const ok = await confirmAction(
      "Activate DKIM key",
      `Switch signing for ${d.domain} to ${key.selector}? Make sure its DNS record is published and verified first; new mail will be signed with it immediately.`,
      "Activate"
    );
    if (!ok) return;
    try {
      await api(`/v1/domains/${encodeURIComponent(d.domain)}/dkim/activate`, { method: "POST", body: {} });
      toast("DKIM key activated", "success");
      navigate();
    } catch (err) {
      toast(errorText(err), "error");
    }
  }

  async function deleteDomain(name) {
    if (!guardWrite()) return;
    const ok = await confirmAction("Delete domain", `Delete ${name} and its key records? Messages already sent are not affected.`, "Delete", true);
    if (!ok) return;
    try {
      await api(`/v1/domains/${encodeURIComponent(name)}`, { method: "DELETE" });
      toast("Domain deleted", "success");
      navigate();
    } catch (err) {
      toast(errorText(err), "error");
    }
  }

  // --- delivery -------------------------------------------------------------

  async function renderDelivery(seq) {
    const f = state.deliveryFilter;
    const params = new URLSearchParams();
    params.set("limit", f.limit || "100");
    if (f.status) params.set("status", f.status);
    if (f.domain) params.set("domain", f.domain);
    if (f.account) params.set("account", f.account);
    const messages = await api(`/v1/messages?${params.toString()}`);
    if (!isCurrent(seq)) return;

    const status = h("select", {},
      ["", "submitted", "queued", "delivered", "deferred", "bounced"].map((s) =>
        h("option", { value: s, selected: f.status === s }, s || "all statuses"))
    );
    const domain = h("input", { type: "text", value: f.domain, placeholder: "example.com", spellcheck: "false" });
    const account = h("input", { type: "text", value: f.account, placeholder: "sender@example.com", spellcheck: "false" });
    const limit = h("select", {}, ["50", "100", "200", "500"].map((n) =>
      h("option", { value: n, selected: String(f.limit) === n }, n + " rows")));
    const filterForm = h("form", { class: "filter-bar" },
      h("label", { class: "field" }, h("span", { text: "Status" }), status),
      h("label", { class: "field" }, h("span", { text: "Domain" }), domain),
      h("label", { class: "field" }, h("span", { text: "Account" }), account),
      h("label", { class: "field" }, h("span", { text: "Limit" }), limit),
      h("button", { type: "submit", class: "btn btn-primary" }, "Apply"),
      button("Reset", () => {
        state.deliveryFilter = { status: "", domain: "", account: "", limit: "100" };
        navigate();
      })
    );
    filterForm.addEventListener("submit", (e) => {
      e.preventDefault();
      state.deliveryFilter = {
        status: status.value,
        domain: domain.value.trim(),
        account: account.value.trim(),
        limit: limit.value,
      };
      navigate();
    });

    const rows = (messages || []).map((m) => [
      h("span", { class: "nowrap", text: fmtTime(m.created_at) }),
      h("div", {}, h("strong", { class: "cell-break", text: m.recipient }),
        h("div", { class: "muted small", text: `${m.sender} · ${m.account}` })),
      h("span", { text: m.domain }),
      badge(m.status, m.status),
      h("span", { class: "mono small", text: m.queue_id || "—" }),
      button("Details", () => showMessageDetail(m.id), { small: true }),
    ]);

    setContent(seq, [
      card("Delivery records", "Per-recipient lifecycle from submission to delivery or bounce.", null, filterForm),
      card(`${messages.length} record${messages.length === 1 ? "" : "s"}`, "", null,
        table(["Created", "Recipient", "Domain", "Status", "Queue", ""], rows, "No delivery records match these filters.")),
    ]);
  }

  async function showMessageDetail(id) {
    try {
      const [msg, events] = await Promise.all([
        api(`/v1/messages/${encodeURIComponent(id)}`),
        api(`/v1/messages/${encodeURIComponent(id)}/events`),
      ]);
      const meta = h("div", { class: "form-grid cols-2" },
        detailItem("Recipient", msg.recipient),
        detailItem("Status", badge(msg.status, msg.status)),
        detailItem("Domain", msg.domain),
        detailItem("Account", msg.account),
        detailItem("Sender", msg.sender),
        detailItem("Queue id", msg.queue_id || "—"),
        detailItem("Created", fmtTime(msg.created_at)),
        detailItem("Updated", fmtTime(msg.updated_at)),
        detailItem("Bounce token", msg.bounce_token || "—"),
        detailItem("Message id", msg.id)
      );
      const eventRows = (events || []).map((ev) => [
        h("span", { class: "nowrap", text: fmtTime(ev.at) }),
        badge(ev.type, ev.type === "suppressed" ? "info" : ev.type),
        h("span", { class: "cell-break", text: ev.detail || "" }),
        h("span", { class: "mono small", text: ev.queue_id || "" }),
      ]);
      openModal({
        title: "Delivery details",
        wide: true,
        body: h("div", { class: "stack" }, meta, h("h3", { text: "Lifecycle events" }),
          table(["When", "Event", "Detail", "Queue"], eventRows, "No lifecycle events recorded.")),
        footer: [button("Close", closeModal, { kind: "primary" })],
      });
    } catch (err) {
      toast(errorText(err), "error");
    }
  }

  function detailItem(label, value) {
    return h("div", { class: "stack" },
      h("span", { class: "stat-label", text: label }),
      typeof value === "string" ? h("span", { class: "cell-break", text: value }) : h("div", {}, value)
    );
  }

  // --- bounces --------------------------------------------------------------

  async function renderBounces(seq) {
    const bounces = await api("/v1/bounces?limit=100");
    if (!isCurrent(seq)) return;

    const cards = (bounces || []).map((b) => {
      const rows = (b.failures || []).map((f) => [
        h("span", { class: "cell-break", text: f.final_recipient || "—" }),
        badge(f.status || "unknown", f.hard ? "failed" : "deferred"),
        h("span", { text: f.category || "—" }),
        h("span", { text: f.action || "—" }),
        badge(f.verified ? "verified" : "unverified", f.verified ? "ok" : "muted"),
        badge(f.suppress ? "suppressed" : "no suppression", f.suppress ? "failed" : "muted"),
        f.message_id ? button("Message", () => showMessageDetail(f.message_id), { small: true }) : h("span", { class: "muted", text: "—" }),
      ]);
      return h("div", { class: "bounce-card" },
        h("div", { class: "split" },
          h("div", {}, h("strong", { text: b.intake_recipient || "bounce intake" }),
            h("div", { class: "bounce-meta" },
              h("span", { text: fmtTime(b.received_at) }),
              h("span", { text: `from ${b.envelope_sender || "unknown"}` }),
              h("span", { text: `${fmtBytes(b.size)}` }),
              h("span", { class: "mono", text: b.id })
            )),
          h("div", {}, (b.failures || []).length ? badge(`${b.failures.length} failure${b.failures.length === 1 ? "" : "s"}`, "info") : null)
        ),
        table(["Final recipient", "Status", "Category", "Action", "Verified", "Suppression", "Message"], rows, "No failures parsed.")
      );
    });

    setContent(seq, [
      card("Bounce notifications", "Unverified notifications are retained but never suppress an address.", [
        button("Refresh", navigate, { small: true }),
      ],
        cards.length ? h("div", { class: "stack" }, cards) : h("p", { class: "empty", text: "No bounce notifications stored yet." })
      ),
    ]);
  }

  // --- suppressions ---------------------------------------------------------

  async function renderSuppressions(seq) {
    const domains = await api("/v1/domains");
    const params = new URLSearchParams({ limit: "200" });
    if (state.suppressionDomain) params.set("domain", state.suppressionDomain);
    const suppressions = await api(`/v1/suppressions?${params.toString()}`);
    if (!isCurrent(seq)) return;

    const domainFilter = h("select", {},
      h("option", { value: "", selected: !state.suppressionDomain }, "all domains"),
      domains.map((d) => h("option", { value: d.domain, selected: state.suppressionDomain === d.domain }, d.domain))
    );
    domainFilter.addEventListener("change", () => {
      state.suppressionDomain = domainFilter.value;
      navigate();
    });

    const rows = (suppressions || []).map((s) => [
      h("span", { text: s.domain || "all domains" }),
      h("strong", { class: "cell-break", text: s.email }),
      h("span", { class: "cell-break", text: s.reason || "—" }),
      h("span", { text: s.source || "—" }),
      h("span", { text: s.status || "—" }),
      h("span", { class: "nowrap", text: fmtTime(s.at) }),
      button("Remove", () => deleteSuppression(s), { small: true, danger: true, disabled: !canWrite() }),
    ]);

    const filterRow = h("div", { class: "filter-bar" },
      h("label", { class: "field" }, h("span", { text: "Filter by domain" }), domainFilter),
      button("Add suppression", () => openSuppressionModal(domains), { kind: "primary", disabled: !canWrite() || domains.length === 0 })
    );

    setContent(seq, [
      card("Suppression list", "Addresses refused at submission time. Suppression is scoped to a sending domain.", null,
        filterRow,
        table(["Domain", "Email", "Reason", "Source", "Status", "Added", ""], rows, "No suppressed addresses.")
      ),
    ]);
  }

  function openSuppressionModal(domains) {
    if (!guardWrite()) return;
    const domain = h("select", {}, domains.map((d) => h("option", { value: d.domain }, d.domain)));
    const email = h("input", { type: "text", placeholder: "user@example.net", spellcheck: "false" });
    const reason = h("input", { type: "text", placeholder: "added manually" });
    const error = h("p", { class: "form-error", hidden: true });
    const form = h("form", { class: "form-grid" },
      h("label", { class: "field" }, h("span", { text: "Sending domain" }), domain),
      h("label", { class: "field" }, h("span", { text: "Recipient email" }), email),
      h("label", { class: "field" }, h("span", { text: "Reason" }), reason),
      error
    );
    const save = h("button", { type: "submit", class: "btn btn-primary" }, "Add suppression");
    form.addEventListener("submit", async (e) => {
      e.preventDefault();
      error.hidden = true;
      save.disabled = true;
      try {
        await api("/v1/suppressions", { method: "POST", body: { domain: domain.value, email: email.value.trim(), reason: reason.value.trim() } });
        closeModal();
        toast("Address suppressed", "success");
        navigate();
      } catch (err) {
        error.textContent = errorText(err);
        error.hidden = false;
        save.disabled = false;
      }
    });
    openModal({ title: "Add suppression", body: form, footer: [button("Cancel", closeModal), save] });
  }

  async function deleteSuppression(s) {
    if (!guardWrite()) return;
    const scope = s.domain ? ` for ${s.domain}` : " for all domains";
    const ok = await confirmAction("Remove suppression", `Allow mail to ${s.email}${scope} again?`, "Remove", true);
    if (!ok) return;
    const q = s.domain ? `?domain=${encodeURIComponent(s.domain)}` : "";
    try {
      await api(`/v1/suppressions/${encodeURIComponent(s.email)}${q}`, { method: "DELETE" });
      toast("Suppression removed", "success");
      navigate();
    } catch (err) {
      toast(errorText(err), "error");
    }
  }

  // --- queue and logs -------------------------------------------------------

  async function renderQueue(seq) {
    let queue = [];
    let queueError = "";
    let logs = { lines: [] };
    let logsError = "";
    try { queue = await api("/v1/queue"); } catch (err) { if (err.status === 401) throw err; queueError = errorText(err); }
    try { logs = await api("/v1/logs?lines=200"); } catch (err) { if (err.status === 401) throw err; logsError = errorText(err); }
    if (!isCurrent(seq)) return;

    const flush = button("Flush queue", async () => {
      if (!guardWrite()) return;
      try {
        await api("/v1/queue/flush", { method: "POST", body: {} });
        toast("Queue retry requested", "success");
        navigate();
      } catch (err) { toast(errorText(err), "error"); }
    }, { small: true, disabled: !canWrite() });

    const rows = (queue || []).map((q) => [
      h("span", { class: "mono", text: q.queue_id }),
      h("span", { class: "nowrap", text: fmtUnix(q.arrival_time) }),
      h("span", { class: "cell-break", text: q.sender || "(empty)" }),
      h("span", { class: "nowrap", text: fmtBytes(q.message_size) }),
      h("div", { class: "stack" }, (q.recipients || []).map((r) =>
        h("div", {}, h("span", { text: r.address }),
          r.delay_reason ? h("div", { class: "muted small", text: r.delay_reason }) : null)
      )),
      button("Delete", async () => {
        if (!guardWrite()) return;
        const ok = await confirmAction("Delete queued message", `Remove ${q.queue_id} from the Postfix queue?`, "Delete", true);
        if (!ok) return;
        try {
          await api(`/v1/queue/${encodeURIComponent(q.queue_id)}`, { method: "DELETE" });
          toast("Message removed from queue", "success");
          navigate();
        } catch (err) { toast(errorText(err), "error"); }
      }, { small: true, danger: true, disabled: !canWrite() }),
    ]);

    const lines = (logs && logs.lines) || [];
    setContent(seq, [
      card("Postfix queue", "Deferred or active messages waiting for delivery.", [
        button("Refresh", navigate, { small: true }),
        flush,
      ], queueError ? h("p", { class: "warning-panel", text: queueError }) :
        table(["Queue id", "Arrival", "Sender", "Size", "Recipients", ""], rows, "The queue is empty.")),
      card("Mail log", "Last 200 lines of the mail log.", [
        button("Refresh", navigate, { small: true }),
      ], logsError ? h("p", { class: "warning-panel", text: logsError }) :
        (lines.length ? h("pre", { class: "log-view" }, lines.join("\n")) : h("p", { class: "empty", text: "The log is empty." }))),
    ]);
  }

  // --- webhooks -------------------------------------------------------------

  async function renderWebhooks(seq) {
    const events = await api("/v1/webhook-events");
    state.webhookEventTypes = Array.isArray(events) ? events : [];
    const endpoints = await api("/v1/webhooks");
    const params = new URLSearchParams({ limit: "100" });
    if (state.webhookFilter.webhook_id) params.set("webhook_id", state.webhookFilter.webhook_id);
    if (state.webhookFilter.status) params.set("status", state.webhookFilter.status);
    const deliveries = await api(`/v1/webhook-deliveries?${params.toString()}`);
    if (!isCurrent(seq)) return;

    const endpointCards = (endpoints || []).map((ep) => h("div", { class: "bounce-card" },
      h("div", { class: "split" },
        h("div", {},
          h("div", { class: "row" }, h("strong", { text: ep.name }), badge(ep.enabled ? "enabled" : "disabled", ep.enabled ? "ok" : "muted")),
          h("div", { class: "mono small cell-break", text: ep.url }),
          ep.description ? h("div", { class: "muted small", text: ep.description }) : null
        ),
        h("div", { class: "row" },
          button("Edit", () => openWebhookModal(ep), { small: true, disabled: !canWrite() }),
          button("Test", () => testWebhook(ep), { small: true, disabled: !canWrite() || !ep.enabled, title: ep.enabled ? null : "Enable the endpoint before testing" }),
          button("Rotate secret", () => rotateWebhookSecret(ep), { small: true, disabled: !canWrite() }),
          button("Delete", () => deleteWebhook(ep), { small: true, danger: true, disabled: !canWrite() })
        )
      ),
      h("div", { class: "webhook-events" }, (ep.events || []).map((e) => h("span", { class: "chip mono", text: e })))
    ));

    const endpointSelect = h("select", {},
      h("option", { value: "", selected: !state.webhookFilter.webhook_id }, "all endpoints"),
      (endpoints || []).map((ep) => h("option", { value: ep.id, selected: state.webhookFilter.webhook_id === ep.id }, ep.name))
    );
    const statusSelect = h("select", {}, [
      ["", "all statuses"], ["pending", "pending"], ["succeeded", "succeeded"], ["dead", "dead"],
    ].map(([value, label]) => h("option", { value, selected: state.webhookFilter.status === value }, label)));
    const filterForm = h("form", { class: "filter-bar" },
      h("label", { class: "field" }, h("span", { text: "Endpoint" }), endpointSelect),
      h("label", { class: "field" }, h("span", { text: "Status" }), statusSelect),
      h("button", { type: "submit", class: "btn btn-primary" }, "Filter"),
      button("Reset", () => {
        state.webhookFilter = { webhook_id: "", status: "" };
        navigate();
      })
    );
    filterForm.addEventListener("submit", (e) => {
      e.preventDefault();
      state.webhookFilter = { webhook_id: endpointSelect.value, status: statusSelect.value };
      navigate();
    });

    const deliveryRows = (deliveries || []).map((d) => [
      h("span", { class: "nowrap", text: fmtTime(d.created_at) }),
      h("div", {}, h("span", { class: "mono small", text: d.event_type }),
        h("div", { class: "muted small", text: d.event_id })),
      h("span", { class: "cell-break", text: d.webhook_name || d.webhook_id }),
      badge(d.status, d.status),
      h("span", { text: String(d.attempts || 0) }),
      h("div", { class: "cell-break small" },
        d.last_status ? `HTTP ${d.last_status}` : "",
        d.last_error ? h("div", { class: "muted", text: d.last_error }) : null,
        d.status === "pending" && d.next_attempt_at ? h("div", { class: "muted", text: `next ${fmtTime(d.next_attempt_at)}` }) : null
      ),
      h("div", { class: "row" },
        button("Details", () => showDeliveryDetail(d.id), { small: true }),
        button("Retry", () => retryDelivery(d.id), { small: true, disabled: !canWrite() })
      ),
    ]);

    setContent(seq, [
      card("Webhook endpoints", "Events are signed with HMAC-SHA256 and delivered from a durable retry queue. Only public HTTPS URLs are allowed.", [
        button("New webhook", () => openWebhookModal(null), { kind: "primary", disabled: !canWrite() }),
      ], endpointCards.length ? h("div", { class: "stack" }, endpointCards) : h("p", { class: "empty", text: "No webhook endpoints configured yet." })),
      card("Webhook deliveries", "Newest first. Failed deliveries retry with exponential backoff until marked dead.", [
        button("Refresh", navigate, { small: true }),
      ], filterForm, table(["Created", "Event", "Endpoint", "Status", "Attempts", "Last result", ""], deliveryRows, "No webhook deliveries match these filters.")),
    ]);
  }

  function buildEventSelector(selected) {
    const selectedSet = new Set((selected || []).map((e) => String(e).toLowerCase()));
    const all = h("input", { type: "checkbox", checked: selectedSet.has("*") });
    const boxes = [];
    const groups = new Map();
    for (const ev of state.webhookEventTypes) {
      if (!groups.has(ev.category)) groups.set(ev.category, []);
      groups.get(ev.category).push(ev);
    }
    const fieldsets = [];
    for (const [category, categoryEvents] of groups) {
      const categoryValue = `${category}.*`;
      const categoryBox = h("input", { type: "checkbox", value: categoryValue, checked: selectedSet.has(categoryValue) });
      boxes.push(categoryBox);
      const exact = categoryEvents.map((ev) => {
        const cb = h("input", { type: "checkbox", value: ev.type, checked: selectedSet.has(ev.type) });
        boxes.push(cb);
        return h("label", { class: "checkbox", title: ev.description },
          cb,
          h("span", {}, ev.type, h("span", { class: "check-hint", text: ev.description }))
        );
      });
      fieldsets.push(h("fieldset", {},
        h("legend", { text: category }),
        h("label", { class: "checkbox" }, categoryBox, h("span", { text: `All ${category} events (${categoryValue})` })),
        h("div", { class: "check-grid" }, exact)
      ));
    }
    const syncAll = () => {
      for (const cb of boxes) cb.disabled = all.checked;
    };
    all.addEventListener("change", syncAll);
    for (const cb of boxes) {
      cb.addEventListener("change", () => {
        if (cb.checked) all.checked = false;
        syncAll();
      });
    }
    syncAll();
    const node = h("div", { class: "stack" },
      h("label", { class: "checkbox" }, all, h("span", { text: "All events (*), including future event types" })),
      ...fieldsets
    );
    return {
      node,
      getEvents: () => {
        if (all.checked) return ["*"];
        const chosen = new Set(boxes.filter((cb) => cb.checked).map((cb) => cb.value));
        for (const value of Array.from(chosen)) {
          if (!value.endsWith(".*")) continue;
          const prefix = value.slice(0, -1);
          for (const other of Array.from(chosen)) {
            if (other !== value && other.startsWith(prefix)) chosen.delete(other);
          }
        }
        return Array.from(chosen);
      },
    };
  }

  function openWebhookModal(ep) {
    if (!guardWrite()) return;
    const editing = Boolean(ep);
    const name = h("input", { type: "text", value: editing ? ep.name : "", placeholder: "Billing events", required: true });
    const url = h("input", { type: "url", value: editing ? ep.url : "", placeholder: "https://hooks.example.com/vps-smtp", spellcheck: "false", required: true });
    const description = h("input", { type: "text", value: editing ? ep.description || "" : "", placeholder: "optional description" });
    const enabled = h("input", { type: "checkbox", checked: editing ? ep.enabled : true });
    const selector = buildEventSelector(editing ? ep.events : ["*"]);
    const error = h("p", { class: "form-error", hidden: true });
    const form = h("form", { class: "form-grid" },
      h("div", { class: "form-grid cols-2" },
        h("label", { class: "field" }, h("span", { text: "Name" }), name),
        h("label", { class: "field" }, h("span", { text: "HTTPS URL" }), url)
      ),
      h("label", { class: "field" }, h("span", { text: "Description" }), description),
      h("label", { class: "checkbox" }, enabled, h("span", { text: "Enabled" })),
      selector.node,
      error
    );
    const save = h("button", { type: "submit", class: "btn btn-primary" }, editing ? "Save webhook" : "Create webhook");
    form.addEventListener("submit", async (e) => {
      e.preventDefault();
      error.hidden = true;
      const events = selector.getEvents();
      if (events.length === 0) {
        error.textContent = "Select at least one event or category.";
        error.hidden = false;
        return;
      }
      const body = {
        name: name.value.trim(),
        url: url.value.trim(),
        description: description.value.trim(),
        events,
        enabled: enabled.checked,
      };
      save.disabled = true;
      try {
        if (editing) {
          await api(`/v1/webhooks/${encodeURIComponent(ep.id)}`, { method: "PUT", body });
          closeModal();
          toast("Webhook updated", "success");
          navigate();
        } else {
          const created = await api("/v1/webhooks", { method: "POST", body });
          closeModal();
          navigate();
          toast("Webhook created", "success");
          if (created && created.secret) {
            showSecret("Webhook signing secret", created.secret, "Store this secret now. It is used to verify the X-VPS-SMTP-Signature header and will not be shown again.");
          }
        }
      } catch (err) {
        error.textContent = errorText(err);
        error.hidden = false;
        save.disabled = false;
      }
    });
    openModal({
      title: editing ? `Edit ${ep.name}` : "New webhook",
      wide: true,
      body: form,
      footer: [button("Cancel", closeModal), save],
    });
  }

  async function testWebhook(ep) {
    if (!guardWrite()) return;
    try {
      const res = await api(`/v1/webhooks/${encodeURIComponent(ep.id)}/test`, { method: "POST", body: {} });
      toast(`Test event queued (${shortId(res.id)})`, "success");
      navigate();
    } catch (err) {
      toast(errorText(err), "error");
    }
  }

  async function rotateWebhookSecret(ep) {
    if (!guardWrite()) return;
    const ok = await confirmAction("Rotate signing secret", `Rotate the signing secret for ${ep.name}? Receivers must be updated immediately because the old secret stops working.`, "Rotate");
    if (!ok) return;
    try {
      const res = await api(`/v1/webhooks/${encodeURIComponent(ep.id)}/rotate-secret`, { method: "POST", body: {} });
      navigate();
      showSecret("New signing secret", res.secret, "Update your receiver now. This secret will not be shown again.");
    } catch (err) {
      toast(errorText(err), "error");
    }
  }

  async function deleteWebhook(ep) {
    if (!guardWrite()) return;
    const ok = await confirmAction("Delete webhook", `Delete ${ep.name} and its delivery history? This cannot be undone.`, "Delete", true);
    if (!ok) return;
    try {
      await api(`/v1/webhooks/${encodeURIComponent(ep.id)}`, { method: "DELETE" });
      toast("Webhook deleted", "success");
      navigate();
    } catch (err) {
      toast(errorText(err), "error");
    }
  }

  async function showDeliveryDetail(id) {
    try {
      const data = await api(`/v1/webhook-deliveries/${encodeURIComponent(id)}`);
      const d = data.delivery;
      const meta = h("div", { class: "form-grid cols-2" },
        detailItem("Event type", d.event_type),
        detailItem("Status", badge(d.status, d.status)),
        detailItem("Endpoint", d.webhook_name || d.webhook_id),
        detailItem("Endpoint URL", d.webhook_url || "—"),
        detailItem("Attempts", String(d.attempts || 0)),
        detailItem("Last HTTP status", d.last_status ? String(d.last_status) : "—"),
        detailItem("Created", fmtTime(d.created_at)),
        detailItem("Last updated", fmtTime(d.updated_at)),
        detailItem("Delivered", fmtTime(d.delivered_at)),
        detailItem("Event id", d.event_id),
        detailItem("Delivery id", d.id),
        detailItem("Last error", d.last_error || "—")
      );
      const attemptRows = (data.attempts || []).map((a) => [
        h("span", { class: "nowrap", text: fmtTime(a.at) }),
        h("span", { text: a.status_code ? String(a.status_code) : "—" }),
        h("span", { class: "nowrap", text: `${a.duration_ms || 0} ms` }),
        h("span", { class: "cell-break", text: a.error || "—" }),
      ]);
      openModal({
        title: "Webhook delivery details",
        wide: true,
        body: h("div", { class: "stack" },
          meta,
          h("h3", { text: "Payload" }),
          h("pre", { class: "code-block" }, JSON.stringify(d.payload, null, 2)),
          h("h3", { text: "Attempts" }),
          table(["When", "HTTP", "Duration", "Error"], attemptRows, "No delivery attempts yet.")
        ),
        footer: [button("Close", closeModal, { kind: "primary" })],
      });
    } catch (err) {
      toast(errorText(err), "error");
    }
  }

  async function retryDelivery(id) {
    if (!guardWrite()) return;
    try {
      await api(`/v1/webhook-deliveries/${encodeURIComponent(id)}/retry`, { method: "POST", body: {} });
      toast("Delivery queued for retry", "success");
      navigate();
    } catch (err) {
      toast(errorText(err), "error");
    }
  }

  // --- API keys -------------------------------------------------------------

  async function renderApiKeys(seq) {
    if (!canAdmin()) {
      setContent(seq, [
        card("API keys", "", null, h("p", { class: "notice", text: "Managing API keys requires the admin scope. Sign in with the admin token or an API key that has the admin scope." })),
      ]);
      return;
    }
    const keys = await api("/v1/api-keys");
    if (!isCurrent(seq)) return;

    const rows = (keys || []).map((k) => [
      h("strong", { text: k.name }),
      h("div", { class: "chips" }, (k.scopes || []).map((s) => h("span", { class: "chip", text: s }))),
      h("span", { class: "nowrap", text: fmtTime(k.created_at) }),
      h("span", { class: "nowrap", text: fmtTime(k.last_used_at) }),
      button("Revoke", () => deleteApiKey(k), { small: true, danger: true, disabled: !canAdmin() }),
    ]);

    setContent(seq, [
      card("Scoped API keys", "Tokens are stored as SHA-256 hashes and shown once at creation. Read keys can read, write keys can change state, admin keys can manage keys.", [
        button("New API key", openApiKeyModal, { kind: "primary", disabled: !canAdmin() }),
      ], table(["Name", "Scopes", "Created", "Last used", ""], rows, "No API keys issued yet.")),
    ]);
  }

  function openApiKeyModal() {
    if (!canAdmin()) return;
    const name = h("input", { type: "text", placeholder: "monitoring", required: true });
    const checks = ["read", "write", "admin"].map((scope) => {
      const cb = h("input", { type: "checkbox", value: scope, checked: scope === "read" });
      return { scope, cb, label: h("label", { class: "checkbox" }, cb, h("span", { text: scope })) };
    });
    const hint = h("p", { class: "field-hint", text: "write implies read; admin implies both and allows key management." });
    const error = h("p", { class: "form-error", hidden: true });
    const form = h("form", { class: "form-grid" },
      h("label", { class: "field" }, h("span", { text: "Name" }), name),
      h("div", { class: "stack" }, h("span", { class: "stat-label", text: "Scopes" }), h("div", { class: "row" }, checks.map((c) => c.label)), hint),
      error
    );
    const save = h("button", { type: "submit", class: "btn btn-primary" }, "Create key");
    form.addEventListener("submit", async (e) => {
      e.preventDefault();
      error.hidden = true;
      const scopes = checks.filter((c) => c.cb.checked).map((c) => c.scope);
      if (scopes.length === 0) {
        error.textContent = "Select at least one scope.";
        error.hidden = false;
        return;
      }
      save.disabled = true;
      try {
        const created = await api("/v1/api-keys", { method: "POST", body: { name: name.value.trim(), scopes } });
        closeModal();
        navigate();
        toast("API key created", "success");
        if (created && created.token) {
          showSecret("New API key", created.token, "Store this token now. It will not be shown again.");
        }
      } catch (err) {
        error.textContent = errorText(err);
        error.hidden = false;
        save.disabled = false;
      }
    });
    openModal({ title: "New API key", body: form, footer: [button("Cancel", closeModal), save] });
  }

  async function deleteApiKey(k) {
    if (!canAdmin()) return;
    const ok = await confirmAction("Revoke API key", `Revoke ${k.name}? Any client using it will receive 401 immediately.`, "Revoke", true);
    if (!ok) return;
    try {
      await api(`/v1/api-keys/${encodeURIComponent(k.id)}`, { method: "DELETE" });
      toast("API key revoked", "success");
      navigate();
    } catch (err) {
      toast(errorText(err), "error");
    }
  }

  // --- boot -----------------------------------------------------------------

  function init() {
    const loginForm = document.getElementById("login-form");
    loginForm.addEventListener("submit", (e) => {
      e.preventDefault();
      const token = document.getElementById("login-token").value.trim();
      if (!token) return;
      tryLogin(token);
    });
    document.getElementById("logout").addEventListener("click", () => handleUnauthorized(""));
    document.getElementById("menu-toggle").addEventListener("click", () => {
      document.getElementById("app").classList.toggle("sidebar-open");
    });
    document.querySelectorAll(".nav a").forEach((a) => {
      a.addEventListener("click", () => document.getElementById("app").classList.remove("sidebar-open"));
    });
    window.addEventListener("hashchange", navigate);

    state.token = storageGet(TOKEN_KEY);
    if (state.token) {
      tryLogin(state.token);
    } else {
      document.getElementById("login").hidden = false;
    }
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", init);
  } else {
    init();
  }
})();
