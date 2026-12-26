import { lintAuto } from "./crypto_codec.js";

const SAMPLES = {
  zu_exp: "zu1jn75qa00cea69xtz3ncl6d4lvxqzzyxq500km3jd4g3gupc5s5hf00gxf9truqgf7n32vhwy0qg3qevvcdgk2e0my9fn269hcjvzsf2umpwq8ew2d2",
  tu_exp: "tu10he3a748avswjp76qk4c4q5fatc4vdlr9w95y53vlptqp56n7avq88sdcq678l563xa3t5lt6uyj7hyh6d774muny9dk9ahr6hk33srau36dz0shurxhd4jmt5vzvxhd7hpaytekm7azvagvf3mm6",
  r0_mixed: "u1pg2aaph7jp8rpf6yhsza25722sg5fcn3vaca6ze27hqjw7jvvhhuxkpcg0ge9xh6drsgdkda8qjq5chpehkcpxf87rnjryjqwymdheptpvnljqqrjqzjwkc2ma6hcq666kgwfytxwac8eyex6ndgr6ezte66706e3vaqrd25dzvzkc69kw0jgywtd0cmq52q5lkw6uh7hyvzjse8ksx",
  uvf_exp: "uvf1a7sa9w6wlamndcpz07cyjr4gkp537p0drf4e5ntd5p253z55z43v3fkz4h8z0x304t4p5jvs87c8xtc7hqdm2f5fk9y0j39jg50ccvs3h7mtqlyt7myhua80d6p6yt7t2r36gcg6hck5dwrnq4srcqtl0557fha6uu4922jg5nea4mx5e0nxwk9n75lxpw2sv9920j3raukculjflkfjgv4nkw62hdgpkwch4j948u4duf9wm4dqmqm2l0qj9hscpalcr0gcprykwj2zeje0mx2hlrkh2yhndhakrw9z9yuj7ew5353kmpua",
  tex: "tex10wur2u9clts5dcpu2vc6qg93uzyj7cca2xm732",
  uri: "zcash:zu1jn75qa00cea69xtz3ncl6d4lvxqzzyxq500km3jd4g3gupc5s5hf00gxf9truqgf7n32vhwy0qg3qevvcdgk2e0my9fn269hcjvzsf2umpwq8ew2d2?amount=0.42&memo=WklQLTMyMSBSMiB0ZXN0IG1lbW8&label=Zcash%20UA%20R2%20Doctor",
  bad_uri: "zcash:tex10wur2u9clts5dcpu2vc6qg93uzyj7cca2xm732?amount=0.1&memo=WklQLTMyMSBSMiB0ZXN0IG1lbW8&req-unknown=1",
};

let currentTipHeight = null;

function el(tag, attrs = {}, ...children) {
  const node = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (v === null || v === undefined) continue;
    if (k === "className") node.className = v;
    else if (k === "text") node.textContent = String(v);
    else node.setAttribute(k, String(v));
  }
  for (const child of children) {
    if (child !== null && child !== undefined) node.append(child);
  }
  return node;
}

function fmtNum(n) {
  return typeof n === "number" && Number.isFinite(n) ? n.toLocaleString("en-US") : "-";
}

function statusBadge(status) {
  const map = {
    synced: ["SYNCED", "badge-ok"],
    lagging: ["LAGGING", "badge-warn"],
    stale: ["STALE", "badge-err"],
    unreachable: ["OFFLINE", "badge-err"],
    error: ["ERROR", "badge-err"],
  };
  const [label, cls] = map[status] || [String(status || "UNKNOWN").toUpperCase(), "badge-info"];
  return el("span", { className: `badge ${cls}`, text: label });
}

function setupTabs() {
  const tabs = Array.from(document.querySelectorAll('[role="tab"]'));
  const panels = tabs.map((t) => document.getElementById(t.getAttribute("id").replace("tab-", "panel-")));

  function selectTab(target, focus = false) {
    tabs.forEach((tab, idx) => {
      const selected = tab === target;
      tab.setAttribute("aria-selected", selected ? "true" : "false");
      tab.setAttribute("tabindex", selected ? "0" : "-1");
      const panel = panels[idx];
      if (selected) {
        panel.removeAttribute("hidden");
        panel.setAttribute("tabindex", "0");
      } else {
        panel.hidden = "until-found";
        panel.removeAttribute("tabindex");
      }
    });
    if (focus) target.focus();
  }

  tabs.forEach((tab, idx) => {
    tab.addEventListener("click", () => selectTab(tab));
    tab.addEventListener("keydown", (e) => {
      let next = null;
      if (e.key === "ArrowRight") next = tabs[(idx + 1) % tabs.length];
      else if (e.key === "ArrowLeft") next = tabs[(idx - 1 + tabs.length) % tabs.length];
      else if (e.key === "Home") next = tabs[0];
      else if (e.key === "End") next = tabs[tabs.length - 1];
      if (next) {
        e.preventDefault();
        selectTab(next, true);
      }
    });
    panels[idx].addEventListener("beforematch", () => selectTab(tab));
  });
}

function renderStatus(data) {
  currentTipHeight = data.reference_tip || null;
  document.getElementById("kpi-tip").textContent = fmtNum(data.reference_tip);
  document.getElementById("kpi-updated").textContent = `Updated ${data.generated_at}`;
  document.getElementById("kpi-branch").textContent = `0x${data.active_consensus_branch || "?"}`;
  document.getElementById("kpi-upgrade").textContent = `${data.active_upgrade || "unknown"} (${data.branch_agreement ? "unanimous" : "split"})`;
  document.getElementById("kpi-online").textContent = `${data.mainnet_ok}/${data.mainnet_total}`;
  document.getElementById("kpi-skew").textContent = `Max lag ${fmtNum(data.max_mainnet_lag_blocks)} blocks`;
  document.getElementById("kpi-pq").textContent = `${data.mainnet_pq_ready}/${data.mainnet_ok}`;

  const tbody = document.getElementById("endpoints-body");
  tbody.replaceChildren();
  for (const ep of data.endpoints || []) {
    const pqLabel = ep.ok
      ? (ep.pq_transparent_support && ep.pq_compact_support ? "pqT + pqC" : "none")
      : "-";
    const pqBadge = ep.ok
      ? el("span", { className: `badge ${ep.pq_transparent_support && ep.pq_compact_support ? "badge-ok" : "badge-warn"}`, text: pqLabel })
      : el("span", { text: "-" });
    const row = el("tr", {},
      el("th", { scope: "row", className: "mono" }, `${ep.host}:${ep.port}`, el("div", { className: "kpi-sub", text: ep.network })),
      el("td", {}, statusBadge(ep.status)),
      el("td", { className: "mono", text: ep.ok ? `${fmtNum(ep.block_height)}${ep.lag_blocks !== null && ep.lag_blocks !== undefined ? ` (-${ep.lag_blocks})` : ""}` : "-" }),
      el("td", { className: "mono", text: ep.ok && ep.consensus_branch_id ? `0x${ep.consensus_branch_id}` : "-" }),
      el("td", { text: ep.ok ? `${ep.vendor || "?"} ${ep.version || ""} | ${ep.zcashd_subversion || ""}` : (ep.error || "unreachable") }),
      el("td", {}, pqBadge),
      el("td", { className: "mono", text: ep.latency_ms !== null && ep.latency_ms !== undefined ? `${ep.latency_ms} ms` : "-" }),
    );
    tbody.append(row);
  }

  const refsGrid = document.getElementById("refs-grid");
  refsGrid.replaceChildren();
  for (const src of data.reference_sources || []) {
    refsGrid.append(
      el("div", { className: "ref-card" },
        el("div", { className: "mono", style: "font-weight:700", text: src.name }),
        el("div", { text: src.ok ? `Height: ${fmtNum(src.height)}` : `Error: ${src.error}` }),
        src.target_block_spacing_secs ? el("div", { className: "kpi-sub", text: `Target spacing: ${src.target_block_spacing_secs}s` }) : null,
        src.avg_block_seconds ? el("div", { className: "kpi-sub", text: `Avg block time: ${src.avg_block_seconds}s` }) : null,
        src.mempool_transactions !== undefined ? el("div", { className: "kpi-sub", text: `Mempool txs: ${fmtNum(src.mempool_transactions)}` }) : null,
      )
    );
  }

  // Pools
  const pools = data.pools || {};
  const total = pools.total_supply_zec || 1;
  document.getElementById("pool-summary").textContent =
    `Total supply: ${fmtNum(pools.total_supply_zec)} ZEC | Shielded total: ${fmtNum(pools.shielded_zec)} ZEC (${pools.shielded_pct ?? "-"}%)`;
  const poolRows = [
    ["Transparent", pools.transparent_zec, "transparent"],
    ["Ironwood (shielded)", pools.ironwood_zec, "shielded"],
    ["Sapling (shielded)", pools.sapling_zec, "shielded"],
    ["Orchard (shielded)", pools.orchard_zec, "shielded"],
    ["Sprout (shielded)", pools.sprout_zec, "shielded"],
    ["Deferred Lockbox", pools.lockbox_zec, ""],
    ["Dev/Legal Lockbox", pools.fdldf_zec, ""],
  ];
  const bars = document.getElementById("pool-bars");
  bars.replaceChildren();
  for (const [label, val, cls] of poolRows) {
    if (typeof val !== "number") continue;
    const pct = Math.min(100, Math.max(0.4, (val / total) * 100));
    const fill = el("div", { className: `bar-fill ${cls}` });
    fill.style.width = `${pct.toFixed(2)}%`;
    bars.append(
      el("div", { className: "pool-row" },
        el("span", { text: label }),
        el("div", { className: "bar-track" }, fill),
        el("span", { className: "mono", style: "text-align:right", text: `${fmtNum(val)} ZEC` }),
      )
    );
  }

  // Upgrades table
  const upgBody = document.getElementById("upgrades-body");
  upgBody.replaceChildren();
  for (const u of (data.upgrades || []).slice().reverse()) {
    upgBody.append(
      el("tr", {},
        el("th", { scope: "row", text: u.name }),
        el("td", { className: "mono", text: fmtNum(u.height) }),
        el("td", { className: "mono", text: `0x${u.branch_id}` }),
      )
    );
  }
}

function renderHistory(csvText) {
  const container = document.getElementById("history-chart");
  container.replaceChildren();
  const lines = csvText.trim().split(/\r?\n/);
  if (lines.length < 2) {
    container.append(el("p", { text: "No history samples yet." }));
    return;
  }
  const headers = lines[0].split(",");
  const rows = lines.slice(1).map((line) => {
    const cols = line.split(",");
    const obj = {};
    headers.forEach((h, i) => { obj[h] = cols[i]; });
    return obj;
  });
  const latest = rows.slice(-48);
  const w = 680, h = 150, pad = 28;
  const svgNS = "http://www.w3.org/2000/svg";
  const svg = document.createElementNS(svgNS, "svg");
  svg.setAttribute("viewBox", `0 0 ${w} ${h}`);
  svg.setAttribute("class", "history-svg");
  svg.setAttribute("role", "img");
  svg.setAttribute("aria-label", `History chart with ${latest.length} probe samples`);

  const maxOk = Math.max(1, ...latest.map((r) => Number(r.mainnet_total) || 1));
  const stepX = latest.length > 1 ? (w - pad * 2) / (latest.length - 1) : 0;

  const axis = document.createElementNS(svgNS, "line");
  axis.setAttribute("x1", String(pad));
  axis.setAttribute("x2", String(w - pad));
  axis.setAttribute("y1", String(h - pad));
  axis.setAttribute("y2", String(h - pad));
  axis.setAttribute("stroke", "currentColor");
  axis.setAttribute("stroke-opacity", "0.25");
  svg.append(axis);

  latest.forEach((r, idx) => {
    const ok = Number(r.mainnet_ok) || 0;
    const pq = Number(r.mainnet_pq_ready) || 0;
    const x = latest.length > 1 ? pad + idx * stepX : w / 2;
    const yOk = h - pad - (ok / maxOk) * (h - pad * 2);
    const yPq = h - pad - (pq / maxOk) * (h - pad * 2);

    const c1 = document.createElementNS(svgNS, "circle");
    c1.setAttribute("cx", String(x));
    c1.setAttribute("cy", String(yOk));
    c1.setAttribute("r", "4");
    c1.setAttribute("fill", "#0f7b45");
    svg.append(c1);

    const c2 = document.createElementNS(svgNS, "circle");
    c2.setAttribute("cx", String(x));
    c2.setAttribute("cy", String(yPq));
    c2.setAttribute("r", "3");
    c2.setAttribute("fill", "#f4b728");
    svg.append(c2);
  });

  const caption = el("p", {
    className: "kpi-sub",
    text: `${rows.length} hourly sample(s) recorded. Green: mainnet gRPC online (${latest[latest.length - 1].mainnet_ok}/${latest[latest.length - 1].mainnet_total}). Gold: PQ-ready (${latest[latest.length - 1].mainnet_pq_ready}).`,
  });
  container.append(svg, caption);
}

function runInspector() {
  const input = document.getElementById("inspector-input").value;
  const out = document.getElementById("inspector-output");
  out.replaceChildren();
  if (!input.trim()) {
    out.append(el("p", { text: "Paste a Zcash address, viewing key, or payment URI, or click a sample button above." }));
    return;
  }
  const res = lintAuto(input, currentTipHeight);
  const badge = el("span", { className: `badge ${res.valid ? "badge-ok" : "badge-err"}`, text: res.valid ? "VALID" : "INVALID" });
  const summary = el("div", { className: "item-card" },
    el("div", {}, badge, " ", el("strong", { className: "mono", text: ` ${(res.format || "").toUpperCase()}` })),
    res.hrp ? el("div", { className: "kpi-sub mono", text: `HRP: ${res.hrp} | kind: ${res.kind || "tex"} | rev: ${res.revision ?? "-"} | network: ${res.network || "-"}` }) : null,
    res.equivalent_t1 ? el("div", { className: "kpi-sub mono", text: `Equivalent t1: ${res.equivalent_t1}` }) : null,
  );
  out.append(summary);

  if (res.items && res.items.length) {
    for (const it of res.items) {
      const metaBits = [];
      if (it.metadata?.expiry_height !== undefined) metaBits.push(`expiry_height=${it.metadata.expiry_height}`);
      if (it.metadata?.expiry_time !== undefined) metaBits.push(`expiry_time=${it.metadata.expiry_time} (${new Date(it.metadata.expiry_time * 1000).toISOString()})`);
      if (it.metadata?.birthday_height !== undefined) metaBits.push(`birthday_height=${it.metadata.birthday_height}`);
      if (it.metadata?.pq_scheme !== undefined) metaBits.push(`pq_scheme=${it.metadata.pq_scheme}`);
      out.append(
        el("div", { className: "item-card" },
          el("div", {}, el("strong", { className: "mono", text: it.typecode_hex }), ` ${it.name} (${it.length} bytes)`),
          metaBits.length ? el("div", { className: "kpi-sub mono", text: metaBits.join(" | ") }) : null,
          el("div", { className: "item-hex mono", text: it.value_hex }),
        )
      );
    }
  }

  if (res.payments && res.payments.length) {
    for (const p of res.payments) {
      out.append(
        el("div", { className: "item-card" },
          el("div", {}, el("strong", { text: `Payment ${p.index ?? 0}` }), ` (${p.address_type})`),
          el("div", { className: "kpi-sub mono", text: `amount=${p.amount ?? "-"} | label=${p.label ?? "-"} | memo=${p.memo_text ?? "-"}` }),
          el("div", { className: "item-hex mono", text: p.address }),
        )
      );
    }
  }

  if (res.issues && res.issues.length) {
    const ul = el("ul", { className: "issue-list" });
    for (const iss of res.issues) {
      const cls = iss.severity === "error" ? "badge-err" : iss.severity === "warning" ? "badge-warn" : "badge-info";
      ul.append(
        el("li", {},
          el("span", { className: `badge ${cls}`, text: iss.severity.toUpperCase() }),
          " ",
          el("code", { text: iss.code }),
          ` ${iss.message}`,
        )
      );
    }
    out.append(el("div", { className: "item-card" }, el("strong", { text: "Diagnostics" }), ul));
  }
}

async function init() {
  setupTabs();
  document.getElementById("btn-lint").addEventListener("click", runInspector);
  document.getElementById("btn-clear").addEventListener("click", () => {
    document.getElementById("inspector-input").value = "";
    document.getElementById("inspector-output").replaceChildren();
  });
  document.querySelectorAll("[data-sample]").forEach((btn) => {
    btn.addEventListener("click", () => {
      document.getElementById("inspector-input").value = SAMPLES[btn.dataset.sample];
      runInspector();
    });
  });

  try {
    const resp = await fetch("./data/status.json", { cache: "no-store" });
    if (!resp.ok) throw new Error(`HTTP ${resp.status}`);
    renderStatus(await resp.json());
  } catch (err) {
    document.getElementById("endpoints-body").replaceChildren(
      el("tr", {}, el("td", { colspan: "7", text: `Failed to load status.json: ${err.message}` }))
    );
  }

  try {
    const resp = await fetch("./data/history.csv", { cache: "no-store" });
    if (!resp.ok) throw new Error(`HTTP ${resp.status}`);
    renderHistory(await resp.text());
  } catch {
    document.getElementById("history-chart").textContent = "History CSV unavailable.";
  }

  // Preload default R2 sample in Inspector tab so it is immediately interactive
  document.getElementById("inspector-input").value = SAMPLES.zu_exp;
  runInspector();
}

init();
