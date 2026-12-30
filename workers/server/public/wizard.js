"use strict";
// Guided enrollment. One dialog walks the administrator through everything a
// Device or a Gatekeeper needs and sends it as a single request, so nothing is
// left half-created if a later step is refused. The credential comes back once,
// with the commands that install it.
const enrollmentWizard = (() => {
  const ID = /^[A-Za-z0-9_-]{1,64}$/;
  let ctx, d, step, error, done, busy;

  const slug = (text) =>
    text
      .toLowerCase()
      .replace(/[^a-z0-9]+/g, "-")
      .replace(/^-+|-+$/g, "")
      .slice(0, 64);
  const dlg = () => document.getElementById("wizard");
  const shown = (id) => ctx.getState()[id];

  function reset() {
    d = {
      type: null,
      userNew: !shown("users").length,
      userId: shown("users")[0]?.id || "",
      user: { id: "", name: "" },
      device: { id: "", name: "", idEdited: false },
      access: "none",
      chambers: [],
      chamberNew: !shown("chambers").length,
      chamberId: shown("chambers")[0]?.id || "",
      chamber: { id: "", name: "" },
      gatekeeper: { id: "", name: "", idEdited: false },
    };
    step = 0;
    error = "";
    done = null;
    busy = false;
  }

  // Each flow is a list of steps; a step renders into the body and returns an
  // error message from check() while its inputs are not yet usable.
  const flows = {
    device: [
      { name: "Owner", render: ownerStep, check: ownerCheck },
      { name: "Device", render: deviceStep, check: deviceCheck },
      { name: "Access", render: accessStep, check: accessCheck },
      { name: "Review", render: reviewStep },
    ],
    gatekeeper: [
      { name: "Chamber", render: chamberStep, check: chamberCheck },
      { name: "Gatekeeper", render: gatekeeperStep, check: gatekeeperCheck },
      { name: "Review", render: reviewStep },
    ],
  };

  function field(parent, label, value, onInput, attrs = {}) {
    const l = ctx.el("label", label),
      i = ctx.el("input");
    i.value = value;
    Object.assign(i, attrs);
    i.addEventListener("input", () => onInput(i.value, i));
    parent.append(l, i);
    return i;
  }
  function choose(parent, label, options, value, onChange) {
    const l = ctx.el("label", label),
      s = ctx.el("select");
    options.forEach(([v, text]) => {
      const o = new Option(text, v);
      o.selected = v === value;
      s.append(o);
    });
    s.addEventListener("change", () => onChange(s.value));
    parent.append(l, s);
    return s;
  }
  const hint = (parent, text) => {
    const p = ctx.el("p", text);
    p.className = "hint";
    parent.append(p);
  };

  function ownerStep(body) {
    hint(
      body,
      "The person who owns this machine. Their other Devices keep their own access.",
    );
    const options = [
      ...shown("users").map((u) => [u.id, `${u.name} (${u.id})`]),
      ["", "Create a new user…"],
    ];
    choose(body, "Owner", options, d.userNew ? "" : d.userId, (v) => {
      d.userNew = v === "";
      if (!d.userNew) d.userId = v;
      draw();
    });
    if (d.userNew) {
      field(body, "User name", d.user.name, (v, i) => {
        d.user.name = v;
        if (!d.user.idEdited) {
          d.user.id = slug(v);
          idInput.value = d.user.id;
        }
      });
      const idInput = field(body, "User ID", d.user.id, (v) => {
        d.user.id = v;
        d.user.idEdited = true;
      });
    }
  }
  function ownerCheck() {
    if (!d.userNew) return d.userId ? "" : "Choose an owner.";
    if (!d.user.name.trim()) return "Enter the user's name.";
    if (!ID.test(d.user.id))
      return "User ID: use 1–64 letters, digits, hyphens or underscores.";
    if (shown("users").some((u) => u.id === d.user.id))
      return `A user with ID “${d.user.id}” already exists; choose it as the owner.`;
    return "";
  }

  function deviceStep(body) {
    hint(body, "The machine that will run OpenSesame Client.");
    field(body, "Device name", d.device.name, (v) => {
      d.device.name = v;
      if (!d.device.idEdited) {
        d.device.id = slug(v);
        idInput.value = d.device.id;
      }
    });
    const idInput = field(body, "Device ID", d.device.id, (v) => {
      d.device.id = v;
      d.device.idEdited = true;
    });
  }
  function deviceCheck() {
    if (!d.device.name.trim()) return "Enter the Device's name.";
    if (!ID.test(d.device.id))
      return "Device ID: use 1–64 letters, digits, hyphens or underscores.";
    if (shown("devices").some((x) => x.id === d.device.id))
      return `A Device with ID “${d.device.id}” already exists.`;
    return "";
  }

  function accessStep(body) {
    hint(
      body,
      "Access is granted by a Policy. This one names only this Device; you can edit or replace it under Policies later.",
    );
    choose(
      body,
      "Grant access",
      [
        ["none", "Not yet — I will create a Policy later"],
        ["all", "To all Chambers, including future ones"],
        ["some", "To selected Chambers"],
      ],
      d.access,
      (v) => {
        d.access = v;
        draw();
      },
    );
    if (d.access === "some") {
      const chambers = shown("chambers");
      if (!chambers.length) hint(body, "No Chambers exist yet.");
      chambers.forEach((c) => {
        const l = ctx.el("label", `${c.name} (${c.id})`),
          i = ctx.el("input");
        i.type = "checkbox";
        i.checked = d.chambers.includes(c.id);
        i.addEventListener("change", () => {
          d.chambers = i.checked
            ? [...d.chambers, c.id]
            : d.chambers.filter((x) => x !== c.id);
        });
        l.className = "check";
        l.prepend(i);
        body.append(l);
      });
    }
  }
  function accessCheck() {
    return d.access === "some" && !d.chambers.length
      ? "Select at least one Chamber, or choose another option."
      : "";
  }

  function chamberStep(body) {
    hint(
      body,
      "The Chamber this Gatekeeper enforces. Several Gatekeepers can share one Chamber.",
    );
    const options = [
      ...shown("chambers").map((c) => [c.id, `${c.name} (${c.id})`]),
      ["", "Create a new Chamber…"],
    ];
    choose(body, "Chamber", options, d.chamberNew ? "" : d.chamberId, (v) => {
      d.chamberNew = v === "";
      if (!d.chamberNew) d.chamberId = v;
      draw();
    });
    if (d.chamberNew) {
      field(body, "Chamber name", d.chamber.name, (v) => {
        d.chamber.name = v;
        if (!d.chamber.idEdited) {
          d.chamber.id = slug(v);
          idInput.value = d.chamber.id;
        }
      });
      const idInput = field(body, "Chamber ID", d.chamber.id, (v) => {
        d.chamber.id = v;
        d.chamber.idEdited = true;
      });
    }
  }
  function chamberCheck() {
    if (!d.chamberNew) return d.chamberId ? "" : "Choose a Chamber.";
    if (!d.chamber.name.trim()) return "Enter the Chamber's name.";
    if (!ID.test(d.chamber.id))
      return "Chamber ID: use 1–64 letters, digits, hyphens or underscores.";
    if (shown("chambers").some((c) => c.id === d.chamber.id))
      return `A Chamber with ID “${d.chamber.id}” already exists; choose it instead.`;
    return "";
  }

  function gatekeeperStep(body) {
    hint(body, "The host that applies this Chamber's allowlist with nftables.");
    field(body, "Gatekeeper name", d.gatekeeper.name, (v) => {
      d.gatekeeper.name = v;
      if (!d.gatekeeper.idEdited) {
        d.gatekeeper.id = slug(v);
        idInput.value = d.gatekeeper.id;
      }
    });
    const idInput = field(body, "Gatekeeper ID", d.gatekeeper.id, (v) => {
      d.gatekeeper.id = v;
      d.gatekeeper.idEdited = true;
    });
  }
  function gatekeeperCheck() {
    if (!d.gatekeeper.name.trim()) return "Enter the Gatekeeper's name.";
    if (!ID.test(d.gatekeeper.id))
      return "Gatekeeper ID: use 1–64 letters, digits, hyphens or underscores.";
    if (shown("gatekeepers").some((g) => g.id === d.gatekeeper.id))
      return `A Gatekeeper with ID “${d.gatekeeper.id}” already exists.`;
    return "";
  }

  function plan() {
    if (d.type === "device") {
      return [
        d.userNew
          ? `Create user ${d.user.name.trim()} (${d.user.id})`
          : `Owner: ${shown("users").find((u) => u.id === d.userId)?.name} (${d.userId})`,
        `Create Device ${d.device.name.trim()} (${d.device.id}) and issue its credential`,
        d.access === "none"
          ? "No Policy yet — this Device will not be granted access until you add one"
          : `Create a Policy granting this Device ${
              d.access === "all"
                ? "all Chambers"
                : "Chambers " + d.chambers.join(", ")
            }`,
      ];
    }
    return [
      d.chamberNew
        ? `Create Chamber ${d.chamber.name.trim()} (${d.chamber.id})`
        : `Chamber: ${d.chamberId}`,
      `Create Gatekeeper ${d.gatekeeper.name.trim()} (${d.gatekeeper.id}) and issue its credential`,
    ];
  }
  function reviewStep(body) {
    hint(body, "Nothing is saved until you confirm. This is what will happen:");
    const list = ctx.el("ul");
    list.className = "plan";
    plan().forEach((line) => list.append(ctx.el("li", line)));
    body.append(list);
  }

  function request() {
    if (d.type === "device")
      return {
        type: "device",
        user: d.userNew
          ? { id: d.user.id, name: d.user.name.trim() }
          : { existing: d.userId },
        device: { id: d.device.id, name: d.device.name.trim() },
        ...(d.access === "none"
          ? {}
          : { access: { chambers: d.access === "all" ? "*" : d.chambers } }),
      };
    return {
      type: "gatekeeper",
      chamber: d.chamberNew
        ? { id: d.chamber.id, name: d.chamber.name.trim() }
        : { existing: d.chamberId },
      gatekeeper: { id: d.gatekeeper.id, name: d.gatekeeper.name.trim() },
    };
  }

  async function submit() {
    // Settled before the request, so a field edited while it is in flight
    // cannot make the result describe something other than what was sent.
    const sent = request();
    busy = true;
    draw();
    try {
      const r = await ctx.api("enroll", {
        method: "POST",
        body: JSON.stringify(sent),
      });
      done = { credential: r.credential, type: sent.type, request: sent };
      error = "";
      await ctx.reload();
    } catch (e) {
      error = e.message;
    }
    busy = false;
    present();
  }

  // Shows the current step. The credential in a finished enrollment is the one
  // copy anyone will ever see, so if the dialog was closed while the request
  // was out (Chrome closes a modal on a second Escape even when the first is
  // cancelled) it comes back rather than being drawn into a closed dialog.
  function present() {
    draw();
    const root = dlg();
    if (done && !root.open) {
      root.onclose = clear;
      root.showModal();
    }
  }

  const command = (text) => {
    const pre = ctx.el("pre", text);
    pre.className = "command";
    return pre;
  };
  function copyButton(text) {
    const b = ctx.el("button", "Copy");
    b.type = "button";
    b.addEventListener("click", async () => {
      try {
        await navigator.clipboard.writeText(text);
        b.textContent = "Copied";
      } catch {
        b.textContent = "Copy failed — select and copy by hand";
      }
    });
    return b;
  }

  function doneView(body) {
    const server = location.origin;
    const isDevice = done.type === "device";
    const id = isDevice ? done.request.device.id : done.request.gatekeeper.id;
    const ok = ctx.el(
      "p",
      isDevice ? `Device ${id} is enrolled.` : `Gatekeeper ${id} is enrolled.`,
    );
    ok.className = "success";
    body.append(ok);

    body.append(ctx.el("h3", "1. Save the credential"));
    hint(
      body,
      "Shown only now. If it is lost, use Rotate credential on the record.",
    );
    const secret = ctx.el("pre", done.credential);
    secret.id = "wizard-credential";
    body.append(secret, copyButton(done.credential));

    body.append(
      ctx.el(
        "h3",
        isDevice
          ? "2. Install it on the machine"
          : "2. Start the Gatekeeper on its host",
      ),
    );
    if (isDevice) {
      hint(
        body,
        "Run from a checkout of this repository on the machine. The installer asks for the credential at a hidden prompt, so it never appears in shell history.",
      );
      body.append(
        command(
          `sudo bash scripts/install-client.sh \\\n  --server ${server} --device ${id} \\\n  --binary ./bin/opensesame-client --family both`,
        ),
        ctx.el(
          "p",
          "On macOS, run it as your login user without sudo. To avoid copying a secret at all, use Enrollment code on the Device record and pass the code to the installer as --enroll-code: the machine then generates its own key pair.",
        ),
      );
    } else {
      const chamber = done.request.chamber.existing ?? done.request.chamber.id;
      hint(
        body,
        "Provide the credential to the process as an environment variable from a root-only file or service manager, not on the command line.",
      );
      body.append(
        command(
          `OPENSESAME_GATEKEEPER_SECRET=<the credential above> \\\nOPENSESAME_SERVER_KEY=${ctx.getState()?.server_key ?? "<server key>"} \\\nopensesame-gatekeeper --server ${server} \\\n  --gatekeeper ${id} --chamber ${chamber} --table filter`,
        ),
        ctx.el(
          "p",
          "The server key lets the Gatekeeper verify lists under the server's own signature. Prefer a key pair: use Enrollment code on the record and run the Gatekeeper with --enroll, so no secret is ever copied to the host.",
        ),
      );
    }

    body.append(ctx.el("h3", "3. Confirm it connects"));
    const status = ctx.el("p", "Not checked yet.");
    status.id = "wizard-status";
    const check = ctx.el("button", "Check connection");
    check.type = "button";
    check.addEventListener("click", async () => {
      try {
        const s = await ctx.api("state");
        const rows = isDevice
          ? s.devices.find((x) => x.id === id)
          : s.gatekeepers.find((x) => x.id === id);
        if (!rows) status.textContent = "Record not found.";
        else if (isDevice) {
          const seen = Object.values(rows.presence);
          status.textContent = seen.length
            ? `Connected — last knock from ${seen.map((p) => p.ip).join(", ")}.`
            : "No knock yet. Start the client, then check again.";
        } else
          status.textContent = rows.last_seen
            ? `Connected — last fetch ${ctx.stamp(rows.last_seen)}${
                rows.applied_at
                  ? `, applied ${ctx.stamp(rows.applied_at)}`
                  : ", nothing applied yet"
              }.`
            : "No fetch yet. Start the Gatekeeper, then check again.";
      } catch (e) {
        status.textContent = e.message;
      }
    });
    body.append(check, status);
  }

  function draw() {
    const root = dlg();
    const flow = d.type ? flows[d.type] : null;
    const body = root.querySelector("#wizard-body"),
      steps = root.querySelector("#wizard-steps"),
      actions = root.querySelector("#wizard-actions"),
      err = root.querySelector("#wizard-error");
    body.replaceChildren();
    steps.replaceChildren();
    actions.replaceChildren();
    err.textContent = error;
    root.querySelector("#wizard-close").disabled = busy;
    const button = (text, onClick, primary) => {
      const b = ctx.el("button", text);
      b.type = "button";
      b.disabled = busy;
      if (primary) b.className = "primary";
      b.addEventListener("click", () => onClick(b));
      actions.append(b);
      return b;
    };

    if (done) {
      root.querySelector("#wizard-title").textContent = "Enrollment complete";
      steps.hidden = true;
      doneView(body);
      button("Enroll another", () => {
        const type = d.type;
        reset();
        d.type = type;
        draw();
      });
      button("Done", () => root.close(), true);
      return;
    }
    if (!flow) {
      root.querySelector("#wizard-title").textContent = "Guided enrollment";
      steps.hidden = true;
      hint(body, "What are you enrolling?");
      [
        [
          "device",
          "A Device",
          "A machine running OpenSesame Client that knocks to open access.",
        ],
        [
          "gatekeeper",
          "A Gatekeeper",
          "A host that enforces a Chamber's allowlist with nftables.",
        ],
      ].forEach(([type, title, text]) => {
        const c = ctx.el("button");
        c.type = "button";
        c.className = "choice";
        c.append(ctx.el("strong", title), ctx.el("span", text));
        c.addEventListener("click", () => {
          d.type = type;
          draw();
        });
        body.append(c);
      });
      button("Cancel", () => root.close());
      return;
    }

    root.querySelector("#wizard-title").textContent =
      d.type === "device" ? "Enroll a Device" : "Enroll a Gatekeeper";
    steps.hidden = false;
    flow.forEach((s, i) => {
      const li = ctx.el("li", s.name);
      if (i === step) li.setAttribute("aria-current", "step");
      if (i < step) li.className = "past";
      steps.append(li);
    });
    flow[step].render(body);
    if (busy)
      body
        .querySelectorAll("input, select")
        .forEach((e) => (e.disabled = true));
    const first = body.querySelector("input, select");
    if (first && !error && !busy) first.focus();
    button(step ? "Back" : "Change type", () => {
      error = "";
      if (step) step--;
      else d.type = null;
      draw();
    });
    if (step < flow.length - 1)
      button(
        "Next",
        () => {
          error = flow[step].check();
          if (!error) step++;
          draw();
        },
        true,
      );
    else button(busy ? "Enrolling…" : "Enroll", submit, true);
  }

  function open(context, type = null) {
    ctx = context;
    reset();
    d.type = type;
    const root = dlg();
    root.onclose = clear;
    // Closing mid-request would lose the credential the request is about to
    // return, so it is refused while one is out.
    root.oncancel = (e) => busy && e.preventDefault();
    draw();
    root.showModal();
  }
  // The credential must not outlive the dialog.
  function clear() {
    done = null;
    const secret = document.getElementById("wizard-credential");
    if (secret) secret.textContent = "";
    dlg().querySelector("#wizard-body").replaceChildren();
  }

  return { open };
})();
