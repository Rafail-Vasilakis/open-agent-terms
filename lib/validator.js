/**
 * Open Agent Terms — Zero-dependency security-hardened validator,
 * canonicalizer, and agent compliance simulator (browser & Node 18+).
 */

export const MAX_JSON_BYTES = 65_536;
export const SCHEMA_VERSION = "0.1";

const FORBIDDEN_KEYS = new Set(["__proto__", "constructor", "prototype"]);
const TRAINING_MODES = new Set(["disallow", "allow_with_license", "allow"]);
const RETRIEVAL_MODES = new Set(["allow_with_attribution", "allow_paid", "disallow"]);
const CITATION_FORMATS = new Set(["title_author_canonical_url", "author_url_only"]);
const MONETIZATION_MODES = new Set(["none", "direct_tip", "pay_per_fetch"]);
const CURRENCIES = new Set(["USD", "EUR"]);
const ORIGINS = new Set(["human", "human_ai_assisted", "automated"]);

const PUBLISHER_ALLOWED_KEYS = new Set(["name", "url", "contact"]);
const ROOT_ALLOWED_KEYS = new Set([
  "schema_version",
  "publisher",
  "policy",
  "monetization",
  "provenance",
  "updated_at",
]);
const POLICY_ALLOWED_KEYS = new Set([
  "training",
  "retrieval",
  "attribution_required",
  "citation_format",
]);
const MONETIZATION_ALLOWED_KEYS = new Set([
  "mode",
  "payment_pointer",
  "rate_usd_per_1k",
  "currency",
]);
const PROVENANCE_ALLOWED_KEYS = new Set(["origin", "verification_note"]);

/**
 * Accepts only plain HTTPS URLs without embedded credentials or control chars.
 */
export function sanitizeHttpsUrl(value) {
  if (typeof value !== "string") return null;
  const trimmed = value.trim();
  if (!trimmed || trimmed.length > 512) return null;
  if (/[\u0000-\u001f\u007f]/.test(trimmed)) return null;
  let parsed;
  try {
    parsed = new URL(trimmed);
  } catch {
    return null;
  }
  if (parsed.protocol !== "https:") return null;
  if (parsed.username || parsed.password) return null;
  if (!parsed.hostname || !parsed.hostname.includes(".")) return null;
  return parsed.toString();
}

function isPlainObject(val) {
  return Boolean(val) && typeof val === "object" && !Array.isArray(val);
}

/**
 * Safely parses JSON up to MAX_JSON_BYTES and rejects prototype-pollution keys
 * before returning an object built with clean null/Object prototypes.
 */
export function safeJsonParse(rawText) {
  if (typeof rawText !== "string") {
    return { ok: false, error: "Input must be a JSON string." };
  }
  const byteLength = new TextEncoder().encode(rawText).length;
  if (byteLength === 0) {
    return { ok: false, error: "Input JSON is empty." };
  }
  if (byteLength > MAX_JSON_BYTES) {
    return {
      ok: false,
      error: `Payload exceeds maximum allowed size of ${MAX_JSON_BYTES} bytes.`,
    };
  }

  let dangerKey = null;
  let parsed;
  try {
    parsed = JSON.parse(rawText, (key, val) => {
      if (FORBIDDEN_KEYS.has(key)) {
        dangerKey = key;
      }
      return val;
    });
  } catch (err) {
    return {
      ok: false,
      error: `Invalid JSON syntax: ${err instanceof Error ? err.message : "parse error"}`,
    };
  }

  if (dangerKey) {
    return {
      ok: false,
      error: `Security rejection: forbidden prototype key "${dangerKey}" detected.`,
    };
  }
  if (!isPlainObject(parsed)) {
    return { ok: false, error: "Root value must be a JSON object." };
  }
  return { ok: true, value: parsed };
}

function rejectUnknownKeys(obj, allowed, path, errors) {
  for (const key of Object.keys(obj)) {
    if (!allowed.has(key)) {
      errors.push(`Unknown property "${path}.${key}" is not allowed.`);
    }
  }
}

/**
 * Validates an Open Agent Terms object against schema v0.1 and security invariants.
 */
export function validateAgentTerms(obj) {
  const errors = [];
  const warnings = [];

  if (!isPlainObject(obj)) {
    return { valid: false, errors: ["Policy root must be a plain JSON object."], warnings, normalized: null };
  }

  rejectUnknownKeys(obj, ROOT_ALLOWED_KEYS, "root", errors);

  if (obj.schema_version !== SCHEMA_VERSION) {
    errors.push(`schema_version must equal "${SCHEMA_VERSION}".`);
  }

  // Publisher
  if (!isPlainObject(obj.publisher)) {
    errors.push("publisher must be an object with name and url.");
  } else {
    rejectUnknownKeys(obj.publisher, PUBLISHER_ALLOWED_KEYS, "publisher", errors);
    if (typeof obj.publisher.name !== "string" || obj.publisher.name.trim().length < 1 || obj.publisher.name.trim().length > 120) {
      errors.push("publisher.name must be a non-empty string (max 120 chars).");
    }
    const cleanUrl = sanitizeHttpsUrl(obj.publisher.url);
    if (!cleanUrl) {
      errors.push("publisher.url must be a valid https:// URL without embedded credentials.");
    }
    if (obj.publisher.contact !== undefined) {
      if (typeof obj.publisher.contact !== "string" || obj.publisher.contact.trim().length > 120) {
        errors.push("publisher.contact must be a string (max 120 chars).");
      }
    }
  }

  // Policy
  if (!isPlainObject(obj.policy)) {
    errors.push("policy must be an object.");
  } else {
    rejectUnknownKeys(obj.policy, POLICY_ALLOWED_KEYS, "policy", errors);
    if (!TRAINING_MODES.has(obj.policy.training)) {
      errors.push('policy.training must be "disallow", "allow_with_license", or "allow".');
    }
    if (!RETRIEVAL_MODES.has(obj.policy.retrieval)) {
      errors.push('policy.retrieval must be "allow_with_attribution", "allow_paid", or "disallow".');
    }
    if (typeof obj.policy.attribution_required !== "boolean") {
      errors.push("policy.attribution_required must be a boolean.");
    }
    if (!CITATION_FORMATS.has(obj.policy.citation_format)) {
      errors.push('policy.citation_format must be "title_author_canonical_url" or "author_url_only".');
    }
    if (obj.policy.retrieval === "allow_with_attribution" && obj.policy.attribution_required === false) {
      warnings.push("retrieval is set to allow_with_attribution while attribution_required is false.");
    }
  }

  // Monetization
  let cleanPointer = undefined;
  if (!isPlainObject(obj.monetization)) {
    errors.push("monetization must be an object.");
  } else {
    rejectUnknownKeys(obj.monetization, MONETIZATION_ALLOWED_KEYS, "monetization", errors);
    if (!MONETIZATION_MODES.has(obj.monetization.mode)) {
      errors.push('monetization.mode must be "none", "direct_tip", or "pay_per_fetch".');
    }
    if (obj.monetization.payment_pointer !== undefined && obj.monetization.payment_pointer !== "") {
      if (typeof obj.monetization.payment_pointer !== "string" || obj.monetization.payment_pointer.length > 200) {
        errors.push("monetization.payment_pointer must be a string up to 200 chars.");
      } else if (obj.monetization.payment_pointer.trim().startsWith("$")) {
        // Interledger payment pointers ($wallet.example/user) are plain ASCII host/path tokens
        if (!/^\$[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}(\/[^\s\u0000-\u001f]*)?$/.test(obj.monetization.payment_pointer.trim())) {
          errors.push("monetization.payment_pointer Interledger pointer syntax is invalid.");
        } else {
          cleanPointer = obj.monetization.payment_pointer.trim();
        }
      } else {
        cleanPointer = sanitizeHttpsUrl(obj.monetization.payment_pointer);
        if (!cleanPointer) {
          errors.push("monetization.payment_pointer must be a valid https:// URL or $wallet Interledger pointer.");
        }
      }
    }
    if (obj.monetization.rate_usd_per_1k !== undefined) {
      if (
        typeof obj.monetization.rate_usd_per_1k !== "number" ||
        !Number.isFinite(obj.monetization.rate_usd_per_1k) ||
        obj.monetization.rate_usd_per_1k < 0 ||
        obj.monetization.rate_usd_per_1k > 1000
      ) {
        errors.push("monetization.rate_usd_per_1k must be a finite number between 0 and 1000.");
      }
    }
    if (obj.monetization.currency !== undefined && !CURRENCIES.has(obj.monetization.currency)) {
      errors.push('monetization.currency must be "USD" or "EUR".');
    }
    if (obj.monetization.mode === "pay_per_fetch" && !(obj.monetization.rate_usd_per_1k > 0)) {
      warnings.push("pay_per_fetch is selected without a positive rate_usd_per_1k.");
    }
  }

  // Provenance
  if (!isPlainObject(obj.provenance)) {
    errors.push("provenance must be an object.");
  } else {
    rejectUnknownKeys(obj.provenance, PROVENANCE_ALLOWED_KEYS, "provenance", errors);
    if (!ORIGINS.has(obj.provenance.origin)) {
      errors.push('provenance.origin must be "human", "human_ai_assisted", or "automated".');
    }
    if (obj.provenance.verification_note !== undefined) {
      if (typeof obj.provenance.verification_note !== "string" || obj.provenance.verification_note.length > 280) {
        errors.push("provenance.verification_note must be a string up to 280 chars.");
      }
    }
  }

  // Timestamp
  if (typeof obj.updated_at !== "string" || Number.isNaN(Date.parse(obj.updated_at))) {
    errors.push("updated_at must be a valid ISO-8601 date-time string.");
  }

  if (errors.length > 0) {
    return { valid: false, errors, warnings, normalized: null };
  }

  const normalized = {
    schema_version: SCHEMA_VERSION,
    publisher: {
      name: obj.publisher.name.trim(),
      url: sanitizeHttpsUrl(obj.publisher.url),
      ...(obj.publisher.contact ? { contact: obj.publisher.contact.trim() } : {}),
    },
    policy: {
      training: obj.policy.training,
      retrieval: obj.policy.retrieval,
      attribution_required: obj.policy.attribution_required,
      citation_format: obj.policy.citation_format,
    },
    monetization: {
      mode: obj.monetization.mode,
      ...(cleanPointer ? { payment_pointer: cleanPointer } : {}),
      ...(obj.monetization.rate_usd_per_1k !== undefined
        ? { rate_usd_per_1k: obj.monetization.rate_usd_per_1k }
        : {}),
      ...(obj.monetization.currency ? { currency: obj.monetization.currency } : {}),
    },
    provenance: {
      origin: obj.provenance.origin,
      ...(obj.provenance.verification_note
        ? { verification_note: obj.provenance.verification_note.trim() }
        : {}),
    },
    updated_at: new Date(obj.updated_at).toISOString().replace(/\.\d{3}Z$/, "Z"),
  };

  return { valid: true, errors: [], warnings, normalized };
}

function sortDeep(value) {
  if (Array.isArray(value)) {
    return value.map(sortDeep);
  }
  if (isPlainObject(value)) {
    const out = {};
    for (const k of Object.keys(value).sort()) {
      out[k] = sortDeep(value[k]);
    }
    return out;
  }
  return value;
}

/**
 * Deterministic canonical JSON formatting (sorted object keys, 2-space indent).
 */
export function canonicalizeJson(obj) {
  return JSON.stringify(sortDeep(obj), null, 2);
}

/**
 * Evaluates a simulated AI agent request against a validated Open Agent Terms policy.
 */
export function evaluateAgentRequest(policyDoc, request) {
  const check = validateAgentTerms(policyDoc);
  if (!check.valid) {
    return {
      decision: "DENY",
      httpStatus: 403,
      headers: { "X-Agent-Terms": "invalid-policy" },
      reason: `Policy failed validation: ${check.errors[0]}`,
      requiredCitation: null,
    };
  }

  const p = check.normalized;
  const agentType = request?.agentType || "search_answer";
  const hasPaymentToken = Boolean(request?.hasPaymentToken);
  const supportsAttribution = request?.supportsAttribution !== false;

  const citation =
    p.policy.citation_format === "title_author_canonical_url"
      ? `Source: "${p.publisher.name}" — ${p.publisher.url}`
      : `${p.publisher.name} (${p.publisher.url})`;

  if (agentType === "model_training") {
    if (p.policy.training === "disallow") {
      return {
        decision: "DENY",
        httpStatus: 403,
        headers: {
          "X-Agent-Terms": `v${SCHEMA_VERSION}`,
          "X-Training-Consent": "disallow",
          "X-Provenance-Origin": p.provenance.origin,
        },
        reason: "Publisher explicitly forbids model training ingestion in policy.training.",
        requiredCitation: null,
      };
    }
    if (p.policy.training === "allow_with_license" && !hasPaymentToken) {
      return {
        decision: "PAYMENT_REQUIRED",
        httpStatus: 402,
        headers: {
          "X-Agent-Terms": `v${SCHEMA_VERSION}`,
          "X-License-Rail": p.monetization.payment_pointer || p.publisher.url,
          "WWW-Authenticate": 'AgentLicense realm="training"',
        },
        reason: "Training requires a valid publisher license or direct payment rail token.",
        requiredCitation: p.policy.attribution_required ? citation : null,
      };
    }
    return {
      decision: p.policy.attribution_required ? "ALLOW_WITH_ATTRIBUTION" : "ALLOW",
      httpStatus: 200,
      headers: {
        "X-Agent-Terms": `v${SCHEMA_VERSION}`,
        "X-Training-Consent": p.policy.training,
      },
      reason: "Training request satisfies publisher policy and licensing conditions.",
      requiredCitation: p.policy.attribution_required ? citation : null,
    };
  }

  // Live retrieval / RAG answer or research agent
  if (p.policy.retrieval === "disallow") {
    return {
      decision: "DENY",
      httpStatus: 403,
      headers: {
        "X-Agent-Terms": `v${SCHEMA_VERSION}`,
        "X-Retrieval-Consent": "disallow",
      },
      reason: "Publisher forbids automated retrieval in policy.retrieval.",
      requiredCitation: null,
    };
  }

  if (
    (p.policy.retrieval === "allow_paid" || p.monetization.mode === "pay_per_fetch") &&
    !hasPaymentToken
  ) {
    return {
      decision: "PAYMENT_REQUIRED",
      httpStatus: 402,
      headers: {
        "X-Agent-Terms": `v${SCHEMA_VERSION}`,
        "X-Payment-Mode": p.monetization.mode,
        "X-Rate-Per-1K": `${p.monetization.rate_usd_per_1k ?? 0} ${p.monetization.currency || "USD"}`,
        ...(p.monetization.payment_pointer ? { "X-Payment-Pointer": p.monetization.payment_pointer } : {}),
      },
      reason: "Micro-payment token required for pay_per_fetch retrieval.",
      requiredCitation: p.policy.attribution_required ? citation : null,
    };
  }

  if (p.policy.attribution_required && !supportsAttribution) {
    return {
      decision: "DENY",
      httpStatus: 403,
      headers: {
        "X-Agent-Terms": `v${SCHEMA_VERSION}`,
        "X-Attribution-Required": "true",
      },
      reason: "Agent does not support mandatory source attribution and clickable canonical link.",
      requiredCitation: citation,
    };
  }

  if (p.policy.attribution_required || p.policy.retrieval === "allow_with_attribution") {
    return {
      decision: "ALLOW_WITH_ATTRIBUTION",
      httpStatus: 200,
      headers: {
        "X-Agent-Terms": `v${SCHEMA_VERSION}`,
        "X-Attribution-Required": "true",
        "X-Provenance-Origin": p.provenance.origin,
      },
      reason: "Retrieval granted with mandatory verbatim source attribution and canonical URL.",
      requiredCitation: citation,
    };
  }

  return {
    decision: "ALLOW",
    httpStatus: 200,
    headers: {
      "X-Agent-Terms": `v${SCHEMA_VERSION}`,
      "X-Provenance-Origin": p.provenance.origin,
    },
    reason: "Open retrieval granted under publisher terms.",
    requiredCitation: null,
  };
}
