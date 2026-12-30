"use strict";
// Isolate monitoring from the editor: polling never replaces configuration state
// or its optimistic revision, and no timer survives navigation away from the view.
const liveMonitor = (() => {
  let root,
    helpers,
    session = 0,
    timer,
    tick,
    data,
    receivedAt = 0,
    paused = false,
    busy = false,
    error = "";
  let chamberFilter = "",
    search = "",
    attentionOnly = false;
  function stop() {
    session++;
    clearTimeout(timer);
    clearInterval(tick);
    root = null;
    data = null;
    busy = false;
  }
  function mount(container, utilities) {
    root = container;
    helpers = utilities;
    paused = false;
    error = "";
    const controls = helpers.el("div");
    controls.className = "monitor-controls";
    const status = helpers.el("span", "Connecting…");
    status.id = "monitor-health";
    status.setAttribute("role", "status");
    status.setAttribute("aria-live", "polite");
    const pause = helpers.el("button", "Pause");
    pause.type = "button";
    pause.addEventListener("click", () => {
      paused = !paused;
      pause.textContent = paused ? "Resume" : "Pause";
      clearTimeout(timer);
      if (!paused) refresh();
      paintHealth();
    });
    const chamber = helpers.el("select");
    chamber.id = "monitor-chamber";
    chamber.setAttribute("aria-label", "Filter by Chamber");
    chamber.append(new Option("All Chambers", ""));
    chamber.addEventListener("change", () => {
      chamberFilter = chamber.value;
      paint();
    });
    const input = helpers.el("input");
    input.type = "search";
    input.placeholder = "Search Device, User or Policy";
    input.setAttribute("aria-label", "Search live status");
    input.value = search;
    input.addEventListener("input", () => {
      search = input.value;
      paint();
    });
    const attention = helpers.el("button", "Needs attention");
    attention.className = "monitor-attention";
    attention.type = "button";
    attention.setAttribute("aria-pressed", String(attentionOnly));
    attention.addEventListener("click", () => {
      attentionOnly = !attentionOnly;
      attention.setAttribute("aria-pressed", String(attentionOnly));
      paint();
    });
    controls.append(status, pause, chamber, input, attention);
    root.append(controls);
    const results = helpers.el("div");
    results.id = "monitor-results";
    root.append(results);
    tick = setInterval(() => {
      if (root && !document.hidden) {
        paintHealth();
        updateCountdowns();
      }
    }, 1000);
    refresh();
  }
  function clock() {
    return data
      ? data.generated_at + Math.floor((Date.now() - receivedAt) / 1000)
      : 0;
  }
  function health() {
    return error
      ? "Disconnected — showing last successful snapshot; retrying every five seconds."
      : data && Date.now() - receivedAt > 15000 && !paused
        ? "Stale — waiting for a fresh snapshot."
        : paused
          ? "Paused — snapshot will become stale."
          : document.hidden
            ? "Tab hidden — automatic refresh suspended."
            : !data
              ? "Connecting…"
              : `Live · updated ${Math.max(0, Math.floor((Date.now() - receivedAt) / 1000))}s ago`;
  }
  function paintHealth() {
    if (!root) return;
    const h = root.querySelector("#monitor-health");
    h.textContent = health();
    h.className =
      "monitor-health " +
      (error || (data && Date.now() - receivedAt > 15000)
        ? "warning"
        : paused
          ? "paused"
          : "");
  }
  function countdown(deadline) {
    const span = helpers.el("span");
    span.dataset.deadline = String(deadline);
    span.title = helpers.stamp(deadline);
    return span;
  }
  function updateCountdowns() {
    if (!root || !data) return;
    root.querySelectorAll("[data-deadline]").forEach((n) => {
      const seconds = Math.max(
        0,
        Math.floor(Number(n.dataset.deadline) - clock()),
      );
      const days = Math.floor(seconds / 86400),
        hours = Math.floor(seconds / 3600) % 24;
      n.textContent = !seconds
        ? "Expired"
        : days
          ? `${days}d ${hours}h remaining`
          : hours
            ? `${hours}h ${Math.floor(seconds / 60) % 60}m remaining`
            : `${Math.floor(seconds / 60)}m ${seconds % 60}s remaining`;
    });
    root.querySelectorAll("[data-presence-end]").forEach((n) => {
      const remaining = Math.max(0, Number(n.dataset.presenceEnd) - clock());
      const duration =
        Number(n.dataset.presenceEnd) - Number(n.dataset.presenceStart);
      n.style.width = `${Math.max(0, Math.min(100, (remaining / Math.max(1, duration)) * 100))}%`;
    });
  }
  function node(tag, text, className) {
    const n = helpers.el(tag, text);
    if (className) n.className = className;
    return n;
  }
  function icon(kind) {
    const paths = {
      device: "M6 3h12v14H6z M3 21h18 M10 17v4 M14 17v4",
      shield: "M12 3l8 3v6c0 5-8 9-8 9s-8-4-8-9V6z M8 12l3 3 5-6",
      policy: "M7 3h10v18H7z M10 7h4 M10 11h4 M10 15h4",
      server: "M3 3h18v7H3z M3 14h18v7H3z M7 6h.01 M7 17h.01 M12 6h5 M12 17h5",
    };
    const svg = document.createElementNS("http://www.w3.org/2000/svg", "svg");
    svg.setAttribute("viewBox", "0 0 24 24");
    svg.setAttribute("aria-hidden", "true");
    const path = document.createElementNS(svg.namespaceURI, "path");
    path.setAttribute("d", paths[kind]);
    svg.append(path);
    return svg;
  }
  function statusLabel(value) {
    return node(
      "span",
      value.replaceAll("-", " "),
      "monitor-badge state-" + value,
    );
  }
  function matches(...values) {
    return values.join(" ").toLowerCase().includes(search.toLowerCase());
  }
  function heading(title, subtitle, count) {
    const h = node("div", undefined, "monitor-section-heading"),
      copy = node("div");
    copy.append(node("h2", title), node("p", subtitle));
    h.append(copy, node("span", count, "monitor-count"));
    return h;
  }
  function empty(message) {
    return node("div", message, "monitor-empty");
  }
  function chip(text) {
    return node("span", text, "monitor-chip");
  }
  function knockWarning(k) {
    const every = k.interval || 120;
    const base =
      k.status === "overdue"
        ? `No knock for ${Math.max(0, Math.round((clock() - k.last_knock) / 60))} min; it should knock every ${Math.round(every / 60) || 1} min. Its access will lapse when its presence expires.`
        : `Knocking, but ${k.failures} cycle${k.failures === 1 ? "" : "s"} failed before the last one`;
    return k.reason && k.status !== "overdue" ? `${base} (${k.reason}).` : base;
  }
  function chamberName(id) {
    return data.chambers.find((c) => c.id === id)?.name || id;
  }
  function policyName(id) {
    return data.policies.find((p) => p.id === id)?.name || id;
  }
  function paint() {
    if (!root || !data) return;
    const results = root.querySelector("#monitor-results");
    const explanationOpen = results.querySelector(".monitor-explanation")?.open;
    results.replaceChildren();
    const total = data.devices.length,
      fleetTotal = data.gatekeepers.filter(
        (g) => g.status !== "disabled",
      ).length;
    const problems = data.gatekeepers.filter(
      (g) => !["in-sync", "disabled"].includes(g.status),
    ).length;
    const hero = node("section", undefined, "monitor-hero"),
      heroCopy = node("div");
    heroCopy.append(
      node("span", "Live environment", "monitor-eyebrow"),
      node("h2", "Access, at a glance."),
      node(
        "p",
        "Follow authenticated clients from policy decision to installed kernel lease.",
      ),
    );
    const fleet = node("div", undefined, "monitor-fleet-health");
    fleet.append(
      node("span", "Gatekeeper sync", "monitor-eyebrow"),
      node("strong", `${data.summary.in_sync_gatekeepers} / ${fleetTotal}`),
      node(
        "span",
        fleetTotal === 0
          ? "No enabled Gatekeepers"
          : problems
            ? `${problems} awaiting synchronization`
            : "All enabled Gatekeepers in sync",
      ),
    );
    hero.append(heroCopy, fleet);
    results.append(hero);
    const metrics = node("div", undefined, "monitor-metrics");
    const metricData = [
      [
        "device",
        "Clients online",
        data.summary.online_devices,
        data.summary.silent_devices
          ? `${data.summary.silent_devices} of ${total} enrolled devices silent`
          : `${total} enrolled devices`,
        data.summary.silent_devices ? "amber" : "blue",
      ],
      [
        "shield",
        "Access granted",
        data.summary.authorized_devices,
        "Devices with an effective grant",
        "green",
      ],
      [
        "policy",
        "Active policies",
        data.summary.active_policies,
        `${data.policies.length} configured policies`,
        "violet",
      ],
      [
        "server",
        "Awaiting sync",
        problems,
        "Enabled Gatekeepers requiring attention",
        problems ? "amber" : "green",
      ],
    ];
    metricData.forEach(([symbol, label, value, detail, tone]) => {
      const card = node("div", undefined, "monitor-metric " + tone),
        top = node("div", undefined, "monitor-metric-top");
      top.append(node("span", label), icon(symbol));
      card.append(top, node("strong", value), node("small", detail));
      metrics.append(card);
    });
    results.append(
      metrics,
      node(
        "p",
        "Environment totals · Search and Chamber filters apply to the panels below.",
        "monitor-scope-note",
      ),
    );
    const gatekeepers = data.gatekeepers.filter(
      (g) =>
        (!chamberFilter || g.chamber_id === chamberFilter) &&
        matches(g.id, g.name, g.chamber_id) &&
        (!attentionOnly || !["in-sync", "disabled"].includes(g.status)),
    );
    const fleetSection = node("section", undefined, "monitor-fleet-section");
    fleetSection.append(
      heading(
        "Enforcement fleet",
        "When each Gatekeeper last fetched its leases and last installed them",
        gatekeepers.length,
      ),
    );
    const fleetGrid = node("div", undefined, "monitor-fleet-grid");
    gatekeepers.forEach((g) => {
      const card = node("article", undefined, "monitor-gatekeeper"),
        top = node("div", undefined, "monitor-card-top"),
        identity = node("div", undefined, "monitor-identity");
      identity.append(icon("server"), node("h3", g.name));
      top.append(identity, statusLabel(g.status));
      if (g.drift && g.status === "in-sync") top.append(statusLabel("drift"));
      const stages = node("div", undefined, "monitor-stages");
      [
        ["Last fetch", g.last_seen],
        ["Last applied", g.applied_at],
      ].forEach(([label, when]) => {
        const stage = node("div");
        stage.append(node("small", label), node("strong", helpers.stamp(when)));
        stages.append(stage);
      });
      card.append(
        top,
        node("p", chamberName(g.chamber_id), "monitor-meta"),
        stages,
      );
      if (g.drift)
        card.append(
          node(
            "p",
            "The list this host reports holding is not the chamber's current one. Expected for up to a poll after a change; beyond that, check the Gatekeeper's log.",
            "monitor-meta",
          ),
        );
      fleetGrid.append(card);
    });
    fleetSection.append(
      gatekeepers.length
        ? fleetGrid
        : empty("No Gatekeepers match these filters."),
    );
    results.append(fleetSection);
    const workspace = node("div", undefined, "monitor-workspace"),
      deviceSection = node("section"),
      policySection = node("section");
    const devices = data.devices.filter(
      (d) =>
        matches(d.id, d.name, d.user_id) &&
        (!chamberFilter ||
          d.access.some((a) => a.chamber_id === chamberFilter)) &&
        (!attentionOnly ||
          d.status !== "online" ||
          !d.access.length ||
          d.knock.alert),
    );
    deviceSection.append(
      heading(
        "Client activity",
        "Presence, effective access and the policies behind it",
        devices.length,
      ),
    );
    const deviceGrid = node("div", undefined, "monitor-device-grid");
    devices.forEach((d) => {
      const card = node("article", undefined, "monitor-device"),
        top = node("div", undefined, "monitor-card-top"),
        identity = node("div", undefined, "monitor-identity");
      const copy = node("div");
      copy.append(
        node("h3", d.name),
        node("small", "User / " + d.user_id, "monitor-meta"),
      );
      identity.append(icon("device"), copy);
      const badges = node("div", undefined, "monitor-badges");
      badges.append(statusLabel(d.status));
      if (d.knock.alert) badges.append(statusLabel(d.knock.status));
      top.append(identity, badges);
      card.append(top);
      if (d.knock.alert)
        card.append(node("p", knockWarning(d.knock), "monitor-knock-warning"));
      const presence = node("div", undefined, "monitor-presence");
      d.presence.forEach((p) => {
        const line = node("div", undefined, "monitor-presence-line");
        line.append(node("code", p.ip), countdown(p.expires_at));
        const track = node("div", undefined, "monitor-presence-track"),
          bar = node("span");
        bar.dataset.presenceStart = p.last_seen;
        bar.dataset.presenceEnd = p.expires_at;
        track.append(bar);
        presence.append(line, track);
      });
      if (!d.presence.length)
        presence.append(
          node("p", "No fresh authenticated presence", "monitor-meta"),
        );
      card.append(presence);
      const access = d.access.filter(
        (a) => !chamberFilter || a.chamber_id === chamberFilter,
      );
      access.forEach((a) => {
        const grant = node("div", undefined, "monitor-grant"),
          title = node("div", undefined, "monitor-grant-title");
        title.append(
          icon("shield"),
          node("strong", chamberName(a.chamber_id)),
          countdown(a.expires_at),
        );
        const reasons = node("div", undefined, "monitor-reasons");
        a.policy_ids.forEach((id) => reasons.append(chip(policyName(id))));
        grant.append(title, reasons);
        card.append(grant);
      });
      if (!access.length)
        card.append(node("div", "No current access grant", "monitor-no-grant"));
      card.append(
        node(
          "small",
          "Last knock · " +
            helpers.stamp(d.knock.last_knock ?? d.last_seen) +
            (d.knock.interval ? ` · every ${d.knock.interval}s` : ""),
          "monitor-card-footer",
        ),
      );
      deviceGrid.append(card);
    });
    deviceSection.append(
      devices.length
        ? deviceGrid
        : empty(
            "No clients match these filters. Try another Chamber or search.",
          ),
    );
    const policies = data.policies.filter(
      (p) =>
        matches(p.id, p.name) &&
        (!chamberFilter || p.chamber_ids.includes(chamberFilter)) &&
        (!attentionOnly || ["expired", "disabled"].includes(p.status)),
    );
    policySection.append(
      heading(
        "Policy windows",
        "Current decisions and scheduled access",
        policies.length,
      ),
    );
    const policyList = node("div", undefined, "monitor-policy-list");
    policies.forEach((p) => {
      const card = node("article", undefined, "monitor-policy"),
        top = node("div", undefined, "monitor-card-top");
      top.append(node("h3", p.name), statusLabel(p.status));
      card.append(top);
      card.append(
        node(
          "p",
          p.chamber_ids.map(chamberName).join(" · ") || "No enabled targets",
          "monitor-meta",
        ),
      );
      if (p.schedule) {
        const schedule = p.schedule,
          start = schedule.start.split(":").map(Number),
          end = schedule.end.split(":").map(Number),
          left = ((start[0] * 60 + start[1]) / 1440) * 100,
          right = ((end[0] * 60 + end[1]) / 1440) * 100;
        const timeline = node("div", undefined, "monitor-timeline");
        timeline.setAttribute(
          "aria-label",
          `Access window ${schedule.start} to ${schedule.end}, ${schedule.timezone}`,
        );
        const ranges =
          left < right
            ? [[left, right]]
            : [
                [left, 100],
                [0, right],
              ];
        ranges.forEach(([a, b]) => {
          const range = node("span", undefined, "monitor-window");
          range.style.left = a + "%";
          range.style.width = b - a + "%";
          timeline.append(range);
        });
        const local = new Intl.DateTimeFormat("en-GB", {
          timeZone: schedule.timezone,
          hour: "2-digit",
          minute: "2-digit",
          hourCycle: "h23",
        })
          .format(new Date(clock() * 1000))
          .split(":")
          .map(Number);
        const marker = node("span", undefined, "monitor-now");
        marker.style.left = ((local[0] * 60 + local[1]) / 1440) * 100 + "%";
        timeline.append(marker);
        const ticks = node("div", undefined, "monitor-ticks");
        ["00:00", "06:00", "12:00", "18:00", "24:00"].forEach((t) =>
          ticks.append(node("span", t)),
        );
        card.append(
          timeline,
          ticks,
          node(
            "small",
            `${schedule.start}–${schedule.end} · ${schedule.timezone} · ${schedule.days.map((d) => ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"][d]).join(", ")}`,
            "monitor-meta",
          ),
        );
      } else
        card.append(
          node(
            "div",
            p.starts_at && Date.parse(p.starts_at) / 1000 > clock()
              ? "Starts " + helpers.stamp(Date.parse(p.starts_at) / 1000)
              : "All-day access window",
            "monitor-window-label",
          ),
        );
      const footer = node("div", undefined, "monitor-policy-footer");
      footer.append(
        node(
          "span",
          `${p.device_ids.length} ${p.device_ids.length === 1 ? "device" : "devices"} granted`,
        ),
        p.expires_at
          ? countdown(Date.parse(p.expires_at) / 1000)
          : node("span", "No fixed expiry"),
      );
      card.append(footer);
      policyList.append(card);
    });
    policySection.append(
      policies.length ? policyList : empty("No policies match these filters."),
    );
    workspace.append(deviceSection, policySection);
    results.append(workspace);
    const note = node("details", undefined, "monitor-explanation");
    note.open = Boolean(explanationOpen);
    note.append(
      node("summary", "How to interpret these signals"),
      node(
        "p",
        "Online means a fresh authenticated knock, not service reachability. In sync means the Gatekeeper fetched within the last minute and installed what it fetched within one 120-second lease; it is not a direct firewall probe. Paused or disconnected snapshots cannot confirm current enforcement. Existing connections follow the host’s established-connection rules. Needs attention shows unsynchronized enabled Gatekeepers, offline/disabled clients or clients without grants, and expired/disabled policies. Chamber filtering shows clients with a current grant in that Chamber.",
      ),
    );
    results.append(note);
    paintHealth();
    updateCountdowns();
  }
  async function refresh() {
    if (!root || busy) return;
    const current = session;
    busy = true;
    clearTimeout(timer);
    try {
      const snapshot = await helpers.api("monitor", {
        signal: AbortSignal.timeout(10000),
      });
      if (current !== session || !root) return;
      data = snapshot;
      receivedAt = Date.now();
      error = "";
      const select = root.querySelector("#monitor-chamber");
      select.replaceChildren(new Option("All Chambers", ""));
      data.chambers.forEach((c) => select.append(new Option(c.name, c.id)));
      if (!data.chambers.some((c) => c.id === chamberFilter))
        chamberFilter = "";
      select.value = chamberFilter;
      paint();
    } catch (e) {
      if (current === session && root) {
        error = e.message;
        paintHealth();
      }
    } finally {
      if (current === session && root) {
        busy = false;
        if (!paused && !document.hidden) timer = setTimeout(refresh, 5000);
      }
    }
  }
  document.addEventListener("visibilitychange", () => {
    if (!root) return;
    clearTimeout(timer);
    if (!document.hidden && !paused) refresh();
    paintHealth();
  });
  return { mount, stop, refresh };
})();
