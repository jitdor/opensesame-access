"use strict";
let state,
  page = "overview",
  editing = null;
const $ = (id) => document.getElementById(id);
const names = {
  monitor: "Live status",
  users: "Users",
  devices: "Devices",
  chambers: "Chambers",
  gatekeepers: "OpenSesame Gatekeepers",
  policies: "Policies & temporary passes",
  overview: "Overview",
  access: "Effective access",
  audit: "Audit history",
};
const descriptions = {
  monitor:
    "A live view of who has access, why it is granted, and where it is applied.",
  users: "People who own Devices and receive access permissions.",
  devices: "Authenticated endpoints running OpenSesame Client.",
  chambers: "Access boundaries shared by their assigned Gatekeepers.",
  gatekeepers: "Each OpenSesame Gatekeeper instance enforces one Chamber.",
  policies:
    "Any active matching policy can grant access. Temporary passes are policies with an expiry.",
  access:
    "Computed chamber access as of now. Gatekeepers hold each address for at most 120 seconds per fetch, so a revocation takes effect within that time even if a Gatekeeper is offline.",
  audit:
    "Recent administrative changes. Device knocks are presence updates, not administrative changes.",
  overview:
    "OpenSesame Server · centralized policy, local nftables enforcement",
};
const el = (tag, text) => {
  const n = document.createElement(tag);
  if (text !== undefined) n.textContent = String(text);
  return n;
};
const stamp = (t) => (t ? new Date(t * 1000).toLocaleString() : "—");
function notice(text, error = false) {
  $("message").textContent = text;
  $("message").className = error ? "error" : "";
}
async function api(path, options = {}) {
  const headers = {
    "Content-Type": "application/json",
    ...(options.method && options.method !== "GET"
      ? { "If-Match": String(state?.revision) }
      : {}),
  };
  const res = await fetch("/admin/api/" + path, { ...options, headers });
  const body = await res.json();
  // Refusals carry a code in `error` and the words for a person in `message`.
  if (!res.ok)
    throw new Error(
      body.message || body.error || `Request failed (${res.status})`,
    );
  return body;
}
async function reload() {
  try {
    state = await api("state");
    render();
  } catch (e) {
    notice(e.message, true);
  }
}
function badge(enabled) {
  const n = el("span", enabled ? "Enabled" : "Disabled");
  n.className = "badge" + (enabled ? "" : " off");
  return n;
}
function button(text, action) {
  const b = el("button", text);
  b.type = "button";
  b.addEventListener("click", () =>
    Promise.resolve(action()).catch((e) => notice(e.message, true)),
  );
  return b;
}
function table(headers, rows) {
  if (!rows.length) {
    const n = el("p", "No records yet.");
    n.className = "empty";
    return n;
  }
  const t = el("table"),
    head = el("thead"),
    hr = el("tr");
  headers.forEach((h) => hr.append(el("th", h)));
  head.append(hr);
  t.append(head);
  const body = el("tbody");
  rows.forEach((row) => {
    const tr = el("tr");
    row.forEach((v) => {
      const td = el("td");
      td.append(v instanceof Node ? v : el("span", v));
      tr.append(td);
    });
    body.append(tr);
  });
  t.append(body);
  return t;
}
function render() {
  if (!state) return;
  document.body.classList.toggle("monitor-mode", page === "monitor");
  $("logout").hidden = state.administrator.identity === "local-development";
  $("title").textContent = names[page];
  $("crumb").textContent = names[page];
  $("description").textContent = descriptions[page];
  $("create").hidden = ![
    "users",
    "devices",
    "chambers",
    "gatekeepers",
    "policies",
  ].includes(page);
  $("enroll").hidden = !["overview", "devices", "gatekeepers"].includes(page);
  $("create").textContent =
    page === "policies"
      ? "Add policy"
      : "Add " +
        ({
          users: "User",
          devices: "Device",
          chambers: "Chamber",
          gatekeepers: "Gatekeeper",
        }[page] || "");
  document
    .querySelectorAll("nav button")
    .forEach((b) => b.classList.toggle("active", b.dataset.page === page));
  const content = $("content");
  content.replaceChildren();
  liveMonitor.stop();
  if (page === "monitor") {
    liveMonitor.mount(content, { api, el, table, stamp });
    return;
  }
  if (page === "overview") {
    const cards = el("div");
    cards.className = "cards";
    ["users", "devices", "chambers", "gatekeepers", "policies"].forEach((k) => {
      const c = el("div");
      c.className = "card";
      c.append(el("strong", state[k].length), el("span", names[k]));
      cards.append(c);
    });
    content.append(cards);
    const panel = el("div");
    panel.className = "panel";
    panel.append(
      el("h2", "How access flows"),
      el(
        "p",
        "User → Device running OpenSesame Client → OpenSesame Server → Chamber allowlist → OpenSesame Gatekeeper → nftables",
      ),
      el(
        "p",
        "Use Guided enrollment to add a Device or Gatekeeper together with everything it needs. Create a policy to grant access. Devices must knock before an IP appears.",
      ),
    );
    content.append(panel);
    content.append(gatekeeperTable());
    return;
  }
  if (page === "gatekeepers") {
    content.append(gatekeeperTable());
    return;
  }
  if (page === "audit") {
    content.append(
      table(
        ["Time", "Administrator", "Action", "Entity"],
        state.audit.map((a) => [stamp(a.at), a.actor, a.action, a.entity]),
      ),
    );
    return;
  }
  if (page === "access") {
    const controls = el("div");
    controls.className = "panel";
    const at = el("input");
    at.type = "datetime-local";
    at.value = localDate(new Date());
    const device = el("select");
    device.append(new Option("Actual presence", ""));
    state.devices.forEach((d) =>
      device.append(new Option("Assume fresh presence: " + d.name, d.id)),
    );
    const result = el("div");
    controls.append(
      el("label", "Preview time"),
      at,
      el("label", "Presence assumption"),
      device,
      button("Preview access", async () => {
        const preview = await api("preview", {
          method: "POST",
          body: JSON.stringify({
            at: new Date(at.value).toISOString(),
            ...(device.value ? { device_id: device.value } : {}),
          }),
        });
        result.replaceChildren(accessTable(preview.lists));
        notice(
          preview.hypothetical
            ? "Hypothetical preview only; no access was changed."
            : "Preview only; no access was changed.",
        );
      }),
    );
    content.append(controls, accessTable(state.lists), result);
    return;
  }
  const rows = state[page].map((record) => {
    const details =
      page === "devices"
        ? `Owner: ${record.user_id}; ${credentialKind(record)}; ${
            Object.values(record.presence)
              .map(
                (p) =>
                  `${leaseLabel(p)} · last knock ${stamp(p.last_seen)} · expires ${stamp(p.expires_at)}`,
              )
              .join("; ") || "No presence"
          }; ${knockSummary(record.knock)}`
        : page === "policies"
          ? policySummary(record)
          : "";
    return [
      record.name + " (" + record.id + ")",
      badge(record.enabled),
      details,
      actions(record),
    ];
  });
  content.append(table(["Name / ID", "Status", "Details", "Actions"], rows));
}
function knockSummary(k) {
  if (!k || k.status === "never-connected") return "Never knocked";
  const parts = [`Last knock ${stamp(k.last_knock)}`];
  if (k.interval) parts.push(`every ${k.interval}s`);
  if (k.status === "overdue")
    parts.push("OVERDUE: missed several knocks in a row");
  if (k.failures)
    parts.push(
      `${k.failures} failed cycle${k.failures === 1 ? "" : "s"} before the last one${k.reason ? " (" + k.reason + ")" : ""}`,
    );
  return parts.join(" · ");
}
function policySummary(p) {
  return `${p.subjects.map((s) => s.type + ":" + s.id).join(", ")} → ${p.chambers === "*" ? "All chambers (including future chambers)" : p.chambers.join(", ")}; ${p.ports ? "ports " + p.ports.join(", ") : "every port"}; ${p.schedule ? `${p.schedule.start}–${p.schedule.end} ${p.schedule.timezone}, days ${p.schedule.days.join(",")}` : "All day"}; ${p.starts_at ? "starts " + new Date(p.starts_at).toLocaleString() + "; " : ""}${p.expires_at ? "expires " + new Date(p.expires_at).toLocaleString() : "no fixed expiry"}`;
}
const credentialKind = (record) =>
  record.credential === "key" ? "key pair" : "shared secret";
function gatekeeperTable() {
  const panel = el("div");
  panel.className = "panel";
  panel.append(
    el("h2", "Server signing key"),
    el(
      "p",
      "Every lease list is signed with this key as well as the Gatekeeper's credential. Give it to each Gatekeeper as --server-key (or OPENSESAME_SERVER_KEY); a Gatekeeper enrolled with a key pair needs it.",
    ),
    el("pre", state.server_key),
  );
  const rows = state.gatekeepers.map((g) => [
    g.name + " (" + g.id + ")",
    g.chamber_id,
    badge(g.enabled),
    `${credentialKind(g)}; last fetch: ${stamp(g.last_seen)}; last applied: ${stamp(g.applied_at)}${
      g.applied_fingerprint
        ? "; holds list " + g.applied_fingerprint.slice(0, 8)
        : ""
    }`,
    actions(g, "gatekeepers"),
  ]);
  const wrap = el("div");
  wrap.append(
    panel,
    table(
      ["Gatekeeper", "Chamber", "Status", "Synchronization", "Actions"],
      rows,
    ),
  );
  return wrap;
}
const leaseLabel = (e) =>
  `${e.ip}${e.prefix && e.prefix !== 32 && e.prefix !== 128 ? "/" + e.prefix : ""}${
    e.ports ? " (" + e.ports.join(", ") + ")" : ""
  }`;
function accessTable(lists) {
  return table(
    ["Chamber", "Address", "Authorized until", "Devices", "Policies"],
    Object.entries(lists).flatMap(([chamber, entries]) =>
      entries.map((e) => [
        chamber,
        leaseLabel(e),
        stamp(e.expires_at),
        e.device_ids.join(", "),
        e.policy_ids.join(", "),
      ]),
    ),
  );
}
function clean(record, kind) {
  const base = { id: record.id, name: record.name, enabled: record.enabled };
  if (kind === "devices") base.user_id = record.user_id;
  if (kind === "gatekeepers") base.chamber_id = record.chamber_id;
  if (kind === "policies")
    return {
      ...base,
      subjects: record.subjects,
      chambers: record.chambers,
      ...(record.ports ? { ports: record.ports } : {}),
      ...(record.schedule ? { schedule: record.schedule } : {}),
      ...(record.starts_at ? { starts_at: record.starts_at } : {}),
      ...(record.expires_at ? { expires_at: record.expires_at } : {}),
    };
  return base;
}
function actions(record, kind = page) {
  const n = el("div");
  n.append(
    button("Edit", () => openEditor(kind, record)),
    button(record.enabled ? "Disable" : "Enable", async () => {
      await api(`${kind}/${record.id}`, {
        method: "PUT",
        body: JSON.stringify({
          ...clean(record, kind),
          enabled: !record.enabled,
        }),
      });
      await reload();
      notice("Updated. Gatekeepers pick up the change on their next fetch.");
    }),
  );
  if (["devices", "gatekeepers"].includes(kind))
    n.append(
      button("Rotate credential", async () => {
        if (!confirm("Invalidate the existing credential and issue a new one?"))
          return;
        const r = await api(`${kind}/${record.id}/credential`, {
          method: "POST",
          body: "{}",
        });
        await reload();
        showCredential(r.credential);
      }),
      button("Enrollment code", async () => {
        const r = await api(`${kind}/${record.id}/enrollment`, {
          method: "POST",
          body: "{}",
        });
        await reload();
        const flag = kind === "devices" ? "--device" : "--gatekeeper";
        const bin =
          kind === "devices" ? "opensesame-client" : "opensesame-gatekeeper";
        showCredential(
          `${r.code}\n\n# valid until ${stamp(r.expires_at)}; run on the machine, which generates its own key pair:\n${bin} --server ${location.origin} ${flag} ${record.id} \\\n  --enroll ${r.code} --credential-file /etc/opensesame/${kind === "devices" ? "client" : "gatekeeper"}.key${
            kind === "gatekeepers" ? " --chamber " + record.chamber_id : ""
          }\n# The current credential keeps working until the code is redeemed.`,
        );
      }),
    );
  n.append(
    button("Delete", async () => {
      if (
        !confirm(
          "Delete this record? Referenced records must be removed from policies first.",
        )
      )
        return;
      await api(`${kind}/${record.id}`, { method: "DELETE" });
      await reload();
    }),
  );
  return n;
}
function field(name, label, type = "text", value = "") {
  const l = el("label", label),
    i = el("input");
  i.name = name;
  i.id = "field-" + name;
  l.htmlFor = i.id;
  i.type = type;
  if (type === "checkbox") {
    i.checked = !!value;
    l.className = "check";
    l.prepend(i);
    $("fields").append(l);
  } else {
    i.value = value;
    i.required = ["id", "name"].includes(name);
    $("fields").append(l, i);
  }
  return i;
}
function select(name, label, options, value, multiple = false) {
  const l = el("label", label),
    s = el("select");
  s.name = name;
  s.id = "field-" + name;
  l.htmlFor = s.id;
  s.multiple = multiple;
  s.required = true;
  options.forEach(([v, text]) => {
    const o = new Option(text, v);
    o.selected = multiple ? (value || []).includes(v) : value === v;
    s.append(o);
  });
  $("fields").append(l, s);
  return s;
}
function localDate(d) {
  return new Date(d.getTime() - d.getTimezoneOffset() * 60000)
    .toISOString()
    .slice(0, 16);
}
function openEditor(kind, record) {
  editing = { kind, record };
  $("fields").replaceChildren();
  $("form-error").textContent = "";
  $("policy-preview").hidden = true;
  $("editor-title").textContent = (record ? "Edit " : "Add ") + names[kind];
  $("preview-policy").hidden = kind !== "policies";
  const id = field("id", "ID", "text", record?.id || "");
  id.pattern = "[A-Za-z0-9_-]{1,64}";
  id.readOnly = !!record;
  field("name", "Name", "text", record?.name || "");
  field("enabled", "Enabled", "checkbox", record?.enabled ?? true);
  if (kind === "devices")
    select(
      "user_id",
      "Owner",
      state.users.map((u) => [u.id, u.name]),
      record?.user_id,
    );
  if (kind === "gatekeepers")
    select(
      "chamber_id",
      "Chamber",
      state.chambers.map((c) => [c.id, c.name]),
      record?.chamber_id,
    );
  if (kind === "policies") {
    select(
      "subjects",
      "Users / Devices (select one or more)",
      [
        ...state.users.map((u) => ["user:" + u.id, "User: " + u.name]),
        ...state.devices.map((d) => ["device:" + d.id, "Device: " + d.name]),
      ],
      record?.subjects.map((s) => s.type + ":" + s.id),
      true,
    );
    field(
      "all_chambers",
      "All chambers, including future additions",
      "checkbox",
      record?.chambers === "*",
    );
    select(
      "chambers",
      "Target chambers (when “all chambers” is off)",
      state.chambers.map((c) => [c.id, c.name]),
      Array.isArray(record?.chambers) ? record.chambers : [],
      true,
    ).required = false;
    field(
      "ports",
      "Ports (optional, comma-separated like tcp/22, udp/51820; empty opens every port the rules cover)",
      "text",
      record?.ports ? record.ports.join(", ") : "",
    );
    field(
      "starts_at",
      "Starts at (optional)",
      "datetime-local",
      record?.starts_at ? localDate(new Date(record.starts_at)) : "",
    );
    field(
      "expires_at",
      "Expires at (optional; use for temporary passes)",
      "datetime-local",
      record?.expires_at ? localDate(new Date(record.expires_at)) : "",
    );
    $("fields").append(
      button("Set a 24-hour pass", () => {
        const f = $("entity-form");
        f.elements.starts_at.value = localDate(new Date());
        f.elements.expires_at.value = localDate(
          new Date(Date.now() + 86400000),
        );
      }),
    );
    field(
      "scheduled",
      "Restrict to recurring schedule",
      "checkbox",
      !!record?.schedule,
    );
    field("start", "Window start", "time", record?.schedule?.start || "08:00");
    field("end", "Window end", "time", record?.schedule?.end || "20:00");
    field(
      "timezone",
      "IANA timezone",
      "text",
      record?.schedule?.timezone ||
        Intl.DateTimeFormat().resolvedOptions().timeZone ||
        "UTC",
    );
    select(
      "days",
      "Days (overnight windows belong to the starting day)",
      [
        "Sunday",
        "Monday",
        "Tuesday",
        "Wednesday",
        "Thursday",
        "Friday",
        "Saturday",
      ].map((d, i) => [String(i), d]),
      (record?.schedule?.days || [0, 1, 2, 3, 4, 5, 6]).map(String),
      true,
    ).required = false;
  }
  $("editor").showModal();
}
function draft() {
  const f = $("entity-form").elements;
  const r = { id: f.id.value, name: f.name.value, enabled: f.enabled.checked };
  const kind = editing.kind;
  if (kind === "devices") r.user_id = f.user_id.value;
  if (kind === "gatekeepers") r.chamber_id = f.chamber_id.value;
  if (kind === "policies") {
    r.subjects = [...f.subjects.selectedOptions].map((o) => {
      const [type, id] = o.value.split(":");
      return { type, id };
    });
    r.chambers = f.all_chambers.checked
      ? "*"
      : [...f.chambers.selectedOptions].map((o) => o.value);
    const ports = f.ports.value
      .split(",")
      .map((p) => p.trim())
      .filter(Boolean);
    if (ports.length) r.ports = ports;
    if (f.starts_at.value)
      r.starts_at = new Date(f.starts_at.value).toISOString();
    if (f.expires_at.value)
      r.expires_at = new Date(f.expires_at.value).toISOString();
    if (f.scheduled.checked)
      r.schedule = {
        start: f.start.value,
        end: f.end.value,
        timezone: f.timezone.value,
        days: [...f.days.selectedOptions].map((o) => Number(o.value)),
      };
  }
  return r;
}
function showCredential(value) {
  $("credential-value").textContent = value;
  $("credential").showModal();
}
$("entity-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  try {
    const r = await api(
      editing.kind + (editing.record ? "/" + editing.record.id : ""),
      {
        method: editing.record ? "PUT" : "POST",
        body: JSON.stringify(draft()),
      },
    );
    $("editor").close();
    await reload();
    notice("Saved.");
    if (r.credential) showCredential(r.credential);
  } catch (e) {
    $("form-error").textContent = e.message;
  }
});
$("preview-policy").addEventListener("click", async () => {
  try {
    const r = await api("preview", {
      method: "POST",
      body: JSON.stringify({ at: new Date().toISOString(), policy: draft() }),
    });
    $("policy-preview").textContent = JSON.stringify(r.lists, null, 2);
    $("policy-preview").hidden = false;
    $("form-error").textContent =
      "Preview uses current device presence. Save to publish this policy.";
  } catch (e) {
    $("form-error").textContent = e.message;
  }
});
$("cancel").addEventListener("click", () => $("editor").close());
$("credential-close").addEventListener("click", () => $("credential").close());
$("credential").addEventListener("close", () => {
  $("credential-value").textContent = "";
});
$("credential").addEventListener("cancel", () => {
  $("credential-value").textContent = "";
});
$("refresh").addEventListener("click", () =>
  page === "monitor" ? liveMonitor.refresh() : reload(),
);
$("create").addEventListener("click", () => openEditor(page));
$("enroll").addEventListener("click", () =>
  enrollmentWizard.open(
    { api, el, stamp, reload, getState: () => state },
    { devices: "device", gatekeepers: "gatekeeper" }[page] || null,
  ),
);
$("wizard-close").addEventListener("click", () => $("wizard").close());
document.querySelectorAll("nav button").forEach((b) =>
  b.addEventListener("click", () => {
    page = b.dataset.page;
    render();
  }),
);
$("logout").addEventListener("click", () =>
  window.location.assign("/auth/logout"),
);
reload();
