"use strict";

const form = document.getElementById("filters");
const endpoint = document.getElementById("endpoint");
const timeline = document.getElementById("timeline");
const details = document.getElementById("details");
const status = document.getElementById("status");
const more = document.getElementById("more");
const submit = form.querySelector("button");
let cursor = "";
let activeEndpoint = "";
let loading = false;

function node(tag, text) {
  const element = document.createElement(tag);
  element.textContent = text;
  return element;
}

function field(list, label, value) {
  list.append(node("dt", label), node("dd", String(value ?? "unavailable")));
}

function expiry(value) {
  const date = new Date(value);
  if (!value || Number.isNaN(date.getTime())) return "unavailable";
  const remaining = date.getTime() - Date.now();
  if (remaining < 0) return `${date.toISOString()} (expired ${Math.ceil(-remaining / 86400000)} days ago)`;
  const days = Math.ceil(remaining / 86400000);
  return `${date.toISOString()} (${days} days remaining)`;
}

function showChain(parent, title, tls) {
  parent.append(node("h3", title));
  if (!tls || !tls.verified_chain || tls.verified_chain.length === 0) {
    parent.append(node("p", "No verified certificate chain recorded."));
    return;
  }
  const list = document.createElement("ol");
  for (const cert of tls.verified_chain) {
    const item = document.createElement("li");
    const info = document.createElement("dl");
    field(info, "Subject", cert.subject);
    field(info, "Issuer", cert.issuer);
    field(info, "Expires", expiry(cert.not_after));
    field(info, "Certificate SHA-256", cert.sha256);
    field(info, "SPKI SHA-256", cert.spki_sha256);
    field(info, "DNS names", (cert.dns_names || []).join(", ") || "none");
    field(info, "URI SANs", (cert.uri_sans || []).join(", ") || "none");
    item.append(info);
    list.append(item);
  }
  parent.append(list);
}

function showDetails(item) {
  details.replaceChildren();
  const info = document.createElement("dl");
  field(info, "Endpoint", item.endpoint.name);
  field(info, "Address", item.endpoint.address);
  field(info, "Checked", item.checked_at);
  field(info, "Decision", item.decision);
  field(info, "Run / check", `${item.run_id} / ${item.check_id}`);
  if (item.observation.tls) {
    field(info, "TLS version", item.observation.tls.version);
    field(info, "Cipher suite", item.observation.tls.cipher_suite);
    field(info, "Key exchange", item.observation.tls.key_exchange_group);
    field(info, "Key exchange class", item.observation.tls.key_exchange_class);
  }
  details.append(info);
  if (item.observation.tls || !(item.observation.replicas || []).length) {
    showChain(details, "Endpoint verified chain", item.observation.tls);
  }
  for (const replica of item.observation.replicas || []) {
    showChain(details, `Replica ${replica.address} verified chain`, replica.tls);
  }
  details.append(node("h3", "Drift / rotations"));
  const changes = item.drift?.changes || [];
  const replicas = item.drift?.replicas || [];
  if (!item.drift) {
    details.append(node("p", "No previous verified baseline."));
  } else if (changes.length === 0 && replicas.length === 0) {
    details.append(node("p", "No changes."));
  } else {
    const list = document.createElement("ul");
    for (const change of changes) list.append(node("li", `${change.field}: ${change.previous} → ${change.current}`));
    for (const replica of replicas) {
      for (const change of replica.changes || []) {
        list.append(node("li", `${replica.address} ${change.field}: ${change.previous} → ${change.current}`));
      }
    }
    details.append(list);
  }
  details.append(node("h3", "Findings"));
  const findings = document.createElement("ul");
  for (const finding of item.findings || []) {
    findings.append(node("li", `${finding.status}: ${finding.rule} — ${finding.message}`));
  }
  details.append(findings);
}

async function load(reset) {
  if (loading) return;
  loading = true;
  more.disabled = true;
  submit.disabled = true;
  endpoint.disabled = true;
  if (reset) {
    activeEndpoint = endpoint.value.trim();
    cursor = "";
    more.hidden = true;
    timeline.replaceChildren();
    details.replaceChildren("Select a check.");
  }
  status.textContent = "Loading history…";
  const params = new URLSearchParams({limit: "50"});
  if (activeEndpoint) params.set("endpoint", activeEndpoint);
  if (cursor) params.set("cursor", cursor);
  try {
    const response = await fetch(`/api/v1/history?${params}`, {cache: "no-store"});
    if (!response.ok) throw new Error(`History request failed (HTTP ${response.status}).`);
    const page = await response.json();
    for (const item of page.items) {
      const line = document.createElement("li");
      const button = node("button", `${item.checked_at} — ${item.endpoint.name} — ${item.decision}`);
      button.type = "button";
      button.className = `check ${item.decision === "pass" ? "pass" : "fail"}`;
      button.addEventListener("click", () => showDetails(item));
      line.append(button);
      timeline.append(line);
    }
    cursor = page.page.next_cursor || "";
    more.hidden = !cursor;
    status.textContent = timeline.children.length ? `${timeline.children.length} checks loaded.` : "No checks found.";
  } catch (error) {
    status.textContent = error.message;
  } finally {
    loading = false;
    more.disabled = false;
    submit.disabled = false;
    endpoint.disabled = false;
  }
}

form.addEventListener("submit", event => { event.preventDefault(); load(true); });
more.addEventListener("click", () => load(false));
load(true);
