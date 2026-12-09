import {
  SCHEMA_VERSION,
  safeJsonParse,
  validateAgentTerms,
  canonicalizeJson,
  evaluateAgentRequest,
} from "./lib/validator.js";

const els = {
  tabs: Array.from(document.querySelectorAll('[role="tab"]')),
  panels: Array.from(document.querySelectorAll('[role="tabpanel"]')),
  heroJson: document.getElementById("hero-json-preview"),
  heroDigest: document.getElementById("hero-digest-preview"),
  heroStatusChip: document.getElementById("hero-status-chip"),
  // Builder fields
  fName: document.getElementById("f-name"),
  fUrl: document.getElementById("f-url"),
  fTraining: document.getElementById("f-training"),
  fRetrieval: document.getElementById("f-retrieval"),
  fMonetization: document.getElementById("f-monetization"),
  fOrigin: document.getElementById("f-origin"),
  fPointer: document.getElementById("f-pointer"),
  fRate: document.getElementById("f-rate"),
  fNote: document.getElementById("f-note"),
  fAttr: document.getElementById("f-attr"),
  builderValidChip: document.getElementById("builder-valid-chip"),
  builderJsonOut: document.getElementById("builder-json-out"),
  builderDigestOut: document.getElementById("builder-digest-out"),
  btnCopy: document.getElementById("btn-copy-json"),
  btnDownload: document.getElementById("btn-download-json"),
  // Simulator
  simAgentType: document.getElementById("sim-agent-type"),
  simSupportsAttr: document.getElementById("sim-supports-attr"),
  simHasToken: document.getElementById("sim-has-token"),
  simHttpStatus: document.getElementById("sim-http-status"),
  simDecisionChip: document.getElementById("sim-decision-chip"),
  simReason: document.getElementById("sim-reason"),
  simCitationWrap: document.getElementById("sim-citation-wrap"),
  simCitation: document.getElementById("sim-citation"),
  simHeadersBody: document.getElementById("sim-headers-body"),
  // Audit Validator
  auditInput: document.getElementById("audit-input"),
  auditStatusChip: document.getElementById("audit-status-chip"),
  auditResults: document.getElementById("audit-results"),
  btnFixtureValid: document.getElementById("btn-fixture-valid"),
  btnFixtureBroken: document.getElementById("btn-fixture-broken"),
  btnFixtureAttack: document.getElementById("btn-fixture-attack"),
};

let currentPolicy = null;
let currentCanonicalText = "";
const FIXED_TIMESTAMP = "2026-12-09T00:00:00Z";

async function sha256Hex(text) {
  if (!globalThis.crypto?.subtle) {
    return "unavailable-in-insecure-context";
  }
  const data = new TextEncoder().encode(text);
  const digest = await crypto.subtle.digest("SHA-256", data);
  return Array.from(new Uint8Array(digest))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

function readBuilderDraft() {
  const rateNum = Number(els.fRate.value);
  return {
    schema_version: SCHEMA_VERSION,
    publisher: {
      name: els.fName.value,
      url: els.fUrl.value,
      contact: "rafaelrv31732@gmail.com",
    },
    policy: {
      training: els.fTraining.value,
      retrieval: els.fRetrieval.value,
      attribution_required: els.fAttr.checked,
      citation_format: "title_author_canonical_url",
    },
    monetization: {
      mode: els.fMonetization.value,
      ...(els.fPointer.value.trim() ? { payment_pointer: els.fPointer.value.trim() } : {}),
      rate_usd_per_1k: Number.isFinite(rateNum) ? rateNum : 0,
      currency: "USD",
    },
    provenance: {
      origin: els.fOrigin.value,
      ...(els.fNote.value.trim() ? { verification_note: els.fNote.value.trim() } : {}),
    },
    updated_at: FIXED_TIMESTAMP,
  };
}

function setChipState(el, kind, label) {
  el.className = `chip ${kind}`;
  el.textContent = label;
}

async function syncBuilderAndSimulator() {
  const draft = readBuilderDraft();
  const check = validateAgentTerms(draft);

  if (check.valid) {
    currentPolicy = check.normalized;
    currentCanonicalText = canonicalizeJson(check.normalized);
    els.builderJsonOut.textContent = currentCanonicalText;
    els.heroJson.textContent = currentCanonicalText;
    setChipState(els.builderValidChip, "chip-ok", "Valid policy");
    setChipState(els.heroStatusChip, "chip-ok", "Valid schema v0.1");
    els.btnCopy.disabled = false;
    els.btnDownload.disabled = false;

    const digest = await sha256Hex(currentCanonicalText);
    els.builderDigestOut.textContent = digest;
    els.heroDigest.textContent = `sha256:${digest.slice(0, 12)}`;
  } else {
    currentPolicy = draft;
    currentCanonicalText = "";
    els.builderJsonOut.textContent = check.errors.join("\n");
    setChipState(els.builderValidChip, "chip-bad", `${check.errors.length} validation error`);
    setChipState(els.heroStatusChip, "chip-bad", "Needs valid URL/fields");
    els.builderDigestOut.textContent = "Fix validation errors to compute SHA-256";
    els.btnCopy.disabled = true;
    els.btnDownload.disabled = true;
  }

  runSimulator();
}

const DECISION_LABELS = {
  ALLOW: "Allow",
  ALLOW_WITH_ATTRIBUTION: "Allow with attribution",
  PAYMENT_REQUIRED: "Payment required",
  DENY: "Deny",
};

function runSimulator() {
  const verdict = evaluateAgentRequest(currentPolicy, {
    agentType: els.simAgentType.value,
    supportsAttribution: els.simSupportsAttr.checked,
    hasPaymentToken: els.simHasToken.checked,
  });

  els.simHttpStatus.textContent = `HTTP ${verdict.httpStatus}`;
  const chipClass =
    verdict.httpStatus === 200 ? "chip-ok" : verdict.httpStatus === 402 ? "chip-warn" : "chip-bad";
  setChipState(els.simDecisionChip, chipClass, DECISION_LABELS[verdict.decision] || verdict.decision);
  els.simReason.textContent = verdict.reason;

  if (verdict.requiredCitation) {
    els.simCitationWrap.hidden = false;
    els.simCitation.textContent = verdict.requiredCitation;
  } else {
    els.simCitationWrap.hidden = true;
    els.simCitation.textContent = "";
  }

  // Strictly DOM-based table population (zero innerHTML)
  els.simHeadersBody.replaceChildren();
  for (const [k, v] of Object.entries(verdict.headers)) {
    const tr = document.createElement("tr");
    const th = document.createElement("th");
    th.scope = "row";
    th.textContent = k;
    const td = document.createElement("td");
    td.textContent = String(v);
    tr.append(th, td);
    els.simHeadersBody.append(tr);
  }
}

function appendDiagnostic(text, kind) {
  const li = document.createElement("li");
  li.className = `diagnostic-item ${kind}`;
  li.textContent = text;
  els.auditResults.append(li);
}

function runAuditValidator() {
  els.auditResults.replaceChildren();
  const parsed = safeJsonParse(els.auditInput.value);
  if (!parsed.ok) {
    setChipState(els.auditStatusChip, "chip-bad", "Rejected");
    appendDiagnostic(parsed.error, "is-error");
    return;
  }

  const check = validateAgentTerms(parsed.value);
  if (!check.valid) {
    setChipState(els.auditStatusChip, "chip-bad", `${check.errors.length} failed`);
    for (const err of check.errors) {
      appendDiagnostic(err, "is-error");
    }
  } else {
    setChipState(els.auditStatusChip, "chip-ok", "Passed security & schema");
    appendDiagnostic("Passed prototype-pollution and payload size checks.", "is-ok");
    appendDiagnostic("Publisher HTTPS URL and payment pointer validated.", "is-ok");
  }

  for (const w of check.warnings) {
    appendDiagnostic(`Warning: ${w}`, "is-warn");
  }
}

function switchTab(selectedTab) {
  for (const tab of els.tabs) {
    const isMatch = tab === selectedTab;
    tab.setAttribute("aria-selected", String(isMatch));
    const targetId = tab.getAttribute("aria-controls");
    const panel = document.getElementById(targetId);
    if (panel) {
      panel.hidden = !isMatch;
    }
  }
}

// Fixtures for Security Audit Tab
const FIXTURE_BROKEN = {
  schema_version: "0.1",
  publisher: {
    name: "",
    url: "http://insecure-example.org",
  },
  policy: {
    training: "scrape_freely",
    retrieval: "allow_with_attribution",
    attribution_required: "yes",
    citation_format: "title_author_canonical_url",
  },
  monetization: { mode: "none" },
  provenance: { origin: "human" },
  updated_at: "not-a-date",
};

const FIXTURE_ATTACK = `{
  "schema_version": "0.1",
  "__proto__": { "isAdmin": true },
  "publisher": {
    "name": "<img src=x onerror=alert(1)>",
    "url": "javascript:alert(document.cookie)"
  },
  "policy": {
    "training": "disallow",
    "retrieval": "allow_with_attribution",
    "attribution_required": true,
    "citation_format": "title_author_canonical_url"
  },
  "monetization": {
    "mode": "direct_tip",
    "payment_pointer": "https://user:secret@evil.example/pay"
  },
  "provenance": { "origin": "human" },
  "updated_at": "2026-12-09T00:00:00Z"
}`;

// Wire UI events
for (const tab of els.tabs) {
  tab.addEventListener("click", () => switchTab(tab));
}

for (const input of [
  els.fName,
  els.fUrl,
  els.fTraining,
  els.fRetrieval,
  els.fMonetization,
  els.fOrigin,
  els.fPointer,
  els.fRate,
  els.fNote,
  els.fAttr,
]) {
  input.addEventListener("input", () => {
    void syncBuilderAndSimulator();
  });
  input.addEventListener("change", () => {
    void syncBuilderAndSimulator();
  });
}

for (const simCtrl of [els.simAgentType, els.simSupportsAttr, els.simHasToken]) {
  simCtrl.addEventListener("change", runSimulator);
}

els.btnCopy.addEventListener("click", async () => {
  if (!currentCanonicalText) return;
  try {
    await navigator.clipboard.writeText(currentCanonicalText);
    const prev = els.btnCopy.textContent;
    els.btnCopy.textContent = "Copied";
    setTimeout(() => {
      els.btnCopy.textContent = prev;
    }, 1500);
  } catch {
    els.btnCopy.textContent = "Copy blocked";
  }
});

els.btnDownload.addEventListener("click", () => {
  if (!currentCanonicalText) return;
  const blob = new Blob([currentCanonicalText + "\n"], { type: "application/json" });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = "agent-terms.json";
  a.click();
  URL.revokeObjectURL(url);
});

els.auditInput.addEventListener("input", runAuditValidator);

els.btnFixtureValid.addEventListener("click", () => {
  els.auditInput.value = currentCanonicalText || JSON.stringify(readBuilderDraft(), null, 2);
  runAuditValidator();
});

els.btnFixtureBroken.addEventListener("click", () => {
  els.auditInput.value = JSON.stringify(FIXTURE_BROKEN, null, 2);
  runAuditValidator();
});

els.btnFixtureAttack.addEventListener("click", () => {
  els.auditInput.value = FIXTURE_ATTACK;
  runAuditValidator();
});

// Initial boot
void syncBuilderAndSimulator().then(() => {
  els.auditInput.value = currentCanonicalText;
  runAuditValidator();
});
