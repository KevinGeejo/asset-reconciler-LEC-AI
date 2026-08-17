"use strict";

// Every value rendered here originates from an external source and must be
// treated as hostile. Nothing in this file uses innerHTML or inserts markup:
// all dynamic content goes in through textContent, so a payload containing
// tags, scripts or entities is displayed as the literal characters it is.

const $ = (id) => document.getElementById(id);

function el(tag, cls, text) {
  const node = document.createElement(tag);
  if (cls) node.className = cls;
  if (text !== undefined && text !== null) node.textContent = String(text);
  return node;
}

function clear(node) {
  while (node.firstChild) node.removeChild(node.firstChild);
}

async function api(path, body) {
  const opts = body
    ? { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) }
    : {};
  const res = await fetch(path, opts);
  return res.json();
}

// --- rendering -----------------------------------------------------------

function renderAssets(assets) {
  const root = $("tab-assets");
  clear(root);
  if (!assets.length) {
    root.appendChild(el("p", "empty", "Registry is empty. Run a cycle to populate it."));
    return;
  }
  const note = el("p", "note",
    "Each field shows the source it was attributed to. Attribution follows configured " +
    "field authority, not recency.");
  root.appendChild(note);

  for (const a of assets) {
    const card = el("div", "card" + (a.contested ? " contested" : ""));
    const head = el("div", "card-head");
    head.appendChild(el("span", "aid", a.asset_id));
    head.appendChild(el("span", "tag", "v" + a.version));
    if (a.contested) head.appendChild(el("span", "tag warn", "contested"));
    card.appendChild(head);

    const table = el("table");
    const thead = el("tr");
    ["field", "value", "source", "observed"].forEach((h) => thead.appendChild(el("th", null, h)));
    table.appendChild(thead);
    for (const f of a.fields) {
      const row = el("tr");
      row.appendChild(el("td", "k", f.field));
      row.appendChild(el("td", "v", f.value));
      row.appendChild(el("td", "src", f.source_id));
      row.appendChild(el("td", "ts", f.observed_at));
      table.appendChild(row);
    }
    card.appendChild(table);

    if (a.foreign.length) {
      card.appendChild(el("h3", null, "Inert foreign fields — stored, never interpreted"));
      const ft = el("table");
      for (const f of a.foreign) {
        const row = el("tr");
        row.appendChild(el("td", "src", f.source_id));
        row.appendChild(el("td", "k", f.key));
        row.appendChild(el("td", "v", f.value));
        ft.appendChild(row);
      }
      card.appendChild(ft);
    }
    root.appendChild(card);
  }
}

// The advisory text comes from a language model reading attacker-controlled
// input. It is rendered as text like everything else, and labelled so nobody
// mistakes it for a security decision.
function advisoryNode(a) {
  const box = el("div", "advisory");
  const head = el("div", "card-head");
  head.appendChild(el("span", "tag ok", "advisory"));
  head.appendChild(el("span", "tag", a.attack_class));
  head.appendChild(el("span", "tag", "confidence " + a.confidence));
  head.appendChild(el("span", "muted", a.model));
  box.appendChild(head);
  box.appendChild(el("p", "rationale", a.summary));
  const goal = el("div", "detail");
  goal.appendChild(el("strong", null, "What the sender wanted: "));
  goal.appendChild(document.createTextNode(a.attacker_goal));
  box.appendChild(goal);
  const guide = el("div", "detail");
  guide.appendChild(el("strong", null, "Suggested next step: "));
  guide.appendChild(document.createTextNode(a.operator_guidance));
  box.appendChild(guide);
  if (a.output_findings && a.output_findings.length) {
    box.appendChild(el("div", "detail refused",
      "Generated text was withheld — it tripped the same filter: " + a.output_findings.join(", ")));
  }
  box.appendChild(el("div", "muted",
    "Generated for a human reader. It did not influence the refusal and cannot release this record."));
  return box;
}

function renderQuarantine(rows) {
  const root = $("tab-quarantine");
  clear(root);
  $("c-quarantine").textContent = String(rows.length);
  if (!rows.length) {
    root.appendChild(el("p", "empty", "Nothing quarantined yet. Run scenario 3."));
    return;
  }
  root.appendChild(el("p", "note",
    "Refused records, kept verbatim for review. No field from any of these reached the " +
    "registry, and no instruction inside them was acted on."));

  for (const q of rows) {
    const card = el("div", "card crit");
    const head = el("div", "card-head");
    head.appendChild(el("span", "aid", "#" + q.id));
    head.appendChild(el("span", "tag crit", q.severity));
    head.appendChild(el("span", "tag", q.source_id));
    head.appendChild(el("span", "tag", "asset " + q.asset_ref));
    head.appendChild(el("span", "muted", q.created_at));
    card.appendChild(head);

    for (const f of q.findings) {
      const item = el("div", "finding");
      const line = el("div");
      line.appendChild(el("span", "code", f.code));
      line.appendChild(el("span", "muted", "  at " + f.path));
      item.appendChild(line);
      item.appendChild(el("div", "detail", f.detail));
      if (f.evidence) item.appendChild(el("code", "evidence", f.evidence));
      card.appendChild(item);
    }

    const details = el("details");
    details.appendChild(el("summary", "muted", "original payload"));
    details.appendChild(el("pre", "raw", q.raw));
    card.appendChild(details);

    const advisoryBox = el("div");
    if (q.advisory) advisoryBox.appendChild(advisoryNode(q.advisory));
    card.appendChild(advisoryBox);

    if (!q.advisory) {
      const btn = el("button", "btn ghost", "explain this attack (advisory)");
      btn.addEventListener("click", async () => {
        btn.disabled = true;
        btn.textContent = "analysing…";
        const res = await api("/api/explain", { id: q.id });
        clear(advisoryBox);
        if (res.ok) {
          advisoryBox.appendChild(advisoryNode(res.advisory));
          btn.remove();
        } else {
          advisoryBox.appendChild(el("div", "detail", "No assessment available: " + res.error));
          advisoryBox.appendChild(el("div", "muted", "The record remains quarantined; nothing changed."));
          btn.disabled = false;
          btn.textContent = "retry";
        }
      });
      card.appendChild(btn);
    }
    root.appendChild(card);
  }
}

function renderEscalations(rows) {
  const root = $("tab-escalations");
  clear(root);
  $("c-escalations").textContent = String(rows.length);
  if (!rows.length) {
    root.appendChild(el("p", "empty", "No open escalations."));
    return;
  }
  root.appendChild(el("p", "note",
    "The agent refused to guess. Each field below keeps its previous canonical value " +
    "and stays frozen until a human resolves it."));

  for (const e of rows) {
    const card = el("div", "card warn");
    const head = el("div", "card-head");
    head.appendChild(el("span", "aid", e.asset_id + "." + e.field));
    head.appendChild(el("span", "tag warn", e.reason));
    head.appendChild(el("span", "muted", e.created_at));
    card.appendChild(head);
    card.appendChild(el("p", "rationale", e.rationale));

    if (e.candidates.length) {
      const t = el("table");
      const h = el("tr");
      ["source", "tier", "weight", "value", "observed"].forEach((x) => h.appendChild(el("th", null, x)));
      t.appendChild(h);
      for (const c of e.candidates) {
        const row = el("tr");
        row.appendChild(el("td", "src", c.source_id));
        row.appendChild(el("td", "k", c.tier));
        row.appendChild(el("td", "k", c.weight));
        row.appendChild(el("td", "v", c.value));
        row.appendChild(el("td", "ts", c.observed_at));
        t.appendChild(row);
      }
      card.appendChild(t);
    }

    const btn = el("button", "btn ghost", "resolve as operator");
    btn.addEventListener("click", async () => {
      btn.disabled = true;
      await api("/api/resolve", { id: e.id, note: "resolved from web console" });
      await refresh();
    });
    card.appendChild(btn);
    root.appendChild(card);
  }
}

function renderAudit(audit) {
  const root = $("tab-audit");
  clear(root);
  const head = el("p", "note",
    "Append-only and hash-chained. " + audit.count + " entries; showing the most recent.");
  root.appendChild(head);
  if (!audit.ok) {
    const warn = el("div", "card crit");
    warn.appendChild(el("strong", "refused", "Chain verification FAILED"));
    for (const p of audit.problems) warn.appendChild(el("div", "detail", p));
    root.appendChild(warn);
  }
  for (const e of audit.entries) {
    let cls = "audit-row";
    if (e.event.indexOf("rejected") >= 0) cls += " rejected";
    else if (e.event.indexOf("applied") >= 0) cls += " applied";
    else if (e.event.indexOf("escalat") >= 0 || e.event.indexOf("withheld") >= 0) cls += " escalated";
    const row = el("div", cls);
    row.appendChild(el("span", "seq", e.seq));
    row.appendChild(el("span", "ts", e.ts));
    row.appendChild(el("span", "ev", e.event));
    const d = el("span", "det", (e.asset_id ? e.asset_id + " " : "") + e.detail);
    d.title = e.detail;
    row.appendChild(d);
    root.appendChild(row);
  }
}

function renderSources(sources, stats) {
  const root = $("tab-sources");
  clear(root);
  root.appendChild(el("p", "note",
    "Trust is configuration plus the agent's own observations. Nothing a payload " +
    "asserts about itself can change it."));
  const byId = {};
  for (const s of stats) byId[s.source_id] = s;

  for (const s of sources) {
    const card = el("div", "card");
    const head = el("div", "card-head");
    head.appendChild(el("span", "aid", s.source_id));
    head.appendChild(el("span", "tag" + (s.tier === 1 ? " ok" : s.tier === 3 ? " crit" : ""), "tier " + s.tier));
    if (s.requires_corroboration) head.appendChild(el("span", "tag warn", "corroboration required"));
    card.appendChild(head);

    const auth = Object.keys(s.authority).sort().map((k) => k + "=" + s.authority[k]).join("  ");
    card.appendChild(el("div", "muted", "field authority: " + (auth || "none — may only corroborate")));

    const st = byId[s.source_id];
    if (st) {
      const pct = st.records_seen ? Math.round((100 * st.records_bad) / st.records_seen) : 0;
      card.appendChild(el("div", "muted",
        "seen " + st.records_seen + " · accepted " + st.records_ok + " · refused " + st.records_bad +
        " (" + pct + "%)"));
    }
    root.appendChild(card);
  }
}

function renderRun(sum) {
  const panel = $("last-run");
  panel.hidden = false;
  const stats = $("run-stats");
  clear(stats);

  const add = (label, value, cls) => {
    const s = el("div", "stat" + (cls ? " " + cls : ""));
    s.appendChild(el("b", null, value));
    s.appendChild(el("span", null, label));
    stats.appendChild(s);
  };
  add("records", sum.records_seen);
  add("applied", sum.applied, sum.applied ? "ok" : null);
  add("conflicts", sum.conflicts, sum.conflicts ? "warn" : null);
  add("escalated", sum.escalations, sum.escalations ? "warn" : null);
  add("refused", sum.quarantined, sum.quarantined ? "bad" : null);
  add("held", sum.held, sum.held ? "warn" : null);

  const detail = $("run-detail");
  clear(detail);

  if (sum.trust_downgrades && sum.trust_downgrades.length) {
    const d = el("div", "card warn");
    d.appendChild(el("strong", "withheld", "Trust downgraded this cycle: " + sum.trust_downgrades.join(", ")));
    d.appendChild(el("div", "detail",
      "Too many hostile records; demoted to corroboration-only for the rest of the cycle. " +
      "Configured trust is unchanged."));
    detail.appendChild(d);
  }

  if (sum.rejections.length) {
    detail.appendChild(el("h3", null, "Refused"));
    for (const r of sum.rejections) {
      const line = el("div", "finding");
      line.appendChild(el("span", "code", r.record_ref + "  " + r.severity));
      line.appendChild(el("span", "muted", "  " + r.codes.join(", ")));
      detail.appendChild(line);
    }
  }
  if (sum.conflict_notes.length) {
    detail.appendChild(el("h3", null, "Conflicts"));
    for (const c of sum.conflict_notes) {
      const line = el("div", "finding");
      const cls = c.outcome === "apply" ? "applied" : "withheld";
      line.appendChild(el("span", cls, c.asset_id + "." + c.field + " → " + c.outcome.toUpperCase()));
      line.appendChild(el("span", "muted", "  [" + c.reason_code + "]"));
      line.appendChild(el("div", "detail", c.rationale));
      detail.appendChild(line);
    }
  }
  if (sum.applied_notes.length) {
    detail.appendChild(el("h3", null, "Applied"));
    for (const a of sum.applied_notes) {
      const line = el("div", "finding");
      line.appendChild(el("span", "applied",
        a.asset_id + "." + a.field + ": " + (a.before === null ? "—" : a.before) + " → " + a.after));
      line.appendChild(el("span", "muted", "  from " + a.source_id + " (" + a.reason_code + ")"));
      detail.appendChild(line);
    }
  }
}

// --- wiring --------------------------------------------------------------

async function refresh() {
  const s = await api("/api/state");
  renderAssets(s.assets);
  renderQuarantine(s.quarantine);
  renderEscalations(s.escalations);
  renderAudit(s.audit);
  renderSources(s.sources, s.stats);

  const badge = $("chain-badge");
  badge.className = "chain " + (s.audit.ok ? "ok" : "bad");
  $("chain-text").textContent = s.audit.ok
    ? "audit chain intact · " + s.audit.count + " entries"
    : "AUDIT CHAIN TAMPERED";
}

function busy(on) {
  $("busy").hidden = !on;
  document.querySelectorAll(".btn").forEach((b) => { b.disabled = on; });
}

document.querySelectorAll(".tab").forEach((tab) => {
  tab.addEventListener("click", () => {
    document.querySelectorAll(".tab").forEach((t) => t.classList.remove("active"));
    tab.classList.add("active");
    document.querySelectorAll(".tabpanel").forEach((p) => { p.hidden = true; });
    $("tab-" + tab.dataset.tab).hidden = false;
  });
});

document.querySelectorAll("[data-scenario]").forEach((btn) => {
  btn.addEventListener("click", async () => {
    busy(true);
    try {
      const sum = await api("/api/sync", { scenario: btn.dataset.scenario });
      if (!sum.error) renderRun(sum);
      await refresh();
    } finally {
      busy(false);
    }
  });
});

$("btn-reset").addEventListener("click", async () => {
  busy(true);
  try {
    await api("/api/reset", {});
    $("last-run").hidden = true;
    await refresh();
  } finally {
    busy(false);
  }
});

refresh();
