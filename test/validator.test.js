import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import {
  MAX_JSON_BYTES,
  sanitizeHttpsUrl,
  safeJsonParse,
  validateAgentTerms,
  canonicalizeJson,
  evaluateAgentRequest,
} from "../lib/validator.js";

const HERE = dirname(fileURLToPath(import.meta.url));
const EXAMPLE_POLICY = JSON.parse(
  readFileSync(join(HERE, "../examples/independent-author.agent-terms.json"), "utf8")
);

test("accepts official example policy and produces deterministic canonical JSON", () => {
  const res = validateAgentTerms(EXAMPLE_POLICY);
  assert.equal(res.valid, true);
  assert.equal(res.errors.length, 0);
  const reordered = {
    updated_at: EXAMPLE_POLICY.updated_at,
    provenance: EXAMPLE_POLICY.provenance,
    monetization: EXAMPLE_POLICY.monetization,
    policy: EXAMPLE_POLICY.policy,
    publisher: EXAMPLE_POLICY.publisher,
    schema_version: EXAMPLE_POLICY.schema_version,
  };
  assert.equal(canonicalizeJson(res.normalized), canonicalizeJson(reordered));
});

test("sanitizeHttpsUrl rejects javascript:, data:, http:, and embedded credential URLs", () => {
  assert.equal(sanitizeHttpsUrl("https://example.com/book"), "https://example.com/book");
  assert.equal(sanitizeHttpsUrl("javascript:alert(1)"), null);
  assert.equal(sanitizeHttpsUrl("data:text/html,<script>alert(1)</script>"), null);
  assert.equal(sanitizeHttpsUrl("http://example.com/book"), null);
  assert.equal(sanitizeHttpsUrl("https://user:pass@example.com/book"), null);
  assert.equal(sanitizeHttpsUrl("https://localhost/test"), null);
});

test("safeJsonParse rejects prototype pollution keys and oversized payloads", () => {
  const protoPayload = '{"__proto__":{"polluted":true},"schema_version":"0.1"}';
  const r1 = safeJsonParse(protoPayload);
  assert.equal(r1.ok, false);
  assert.match(r1.error, /forbidden prototype key/i);

  const ctorPayload = '{"publisher":{"constructor":{"x":1}}}';
  const r2 = safeJsonParse(ctorPayload);
  assert.equal(r2.ok, false);
  assert.match(r2.error, /forbidden prototype key/i);

  const huge = '{"a":"' + "x".repeat(MAX_JSON_BYTES + 100) + '"}';
  const r3 = safeJsonParse(huge);
  assert.equal(r3.ok, false);
  assert.match(r3.error, /exceeds maximum/i);
});

test("rejects unknown keys and invalid enum values", () => {
  const bad = structuredClone(EXAMPLE_POLICY);
  bad.policy.training = "scrape_everything";
  bad.unexpected = 123;
  const res = validateAgentTerms(bad);
  assert.equal(res.valid, false);
  assert.ok(res.errors.some((e) => e.includes("policy.training")));
  assert.ok(res.errors.some((e) => e.includes("root.unexpected")));
});

test("evaluates all four compliance decisions accurately", () => {
  // 1. Search answer with attribution -> 200 ALLOW_WITH_ATTRIBUTION
  const rSearch = evaluateAgentRequest(EXAMPLE_POLICY, {
    agentType: "search_answer",
    hasPaymentToken: false,
    supportsAttribution: true,
  });
  assert.equal(rSearch.decision, "ALLOW_WITH_ATTRIBUTION");
  assert.equal(rSearch.httpStatus, 200);
  assert.ok(rSearch.requiredCitation?.includes("Rafail Vasilakis"));

  // 2. Model training -> 403 DENY
  const rTrain = evaluateAgentRequest(EXAMPLE_POLICY, {
    agentType: "model_training",
    hasPaymentToken: false,
    supportsAttribution: true,
  });
  assert.equal(rTrain.decision, "DENY");
  assert.equal(rTrain.httpStatus, 403);

  // 3. Search answer without attribution support -> 403 DENY
  const rNoAttr = evaluateAgentRequest(EXAMPLE_POLICY, {
    agentType: "search_answer",
    hasPaymentToken: false,
    supportsAttribution: false,
  });
  assert.equal(rNoAttr.decision, "DENY");
  assert.equal(rNoAttr.httpStatus, 403);

  // 4. Pay-per-fetch policy without payment token -> 402 PAYMENT_REQUIRED
  const paidPolicy = structuredClone(EXAMPLE_POLICY);
  paidPolicy.policy.retrieval = "allow_paid";
  paidPolicy.monetization.mode = "pay_per_fetch";
  paidPolicy.monetization.rate_usd_per_1k = 2.5;
  const rUnpaid = evaluateAgentRequest(paidPolicy, {
    agentType: "paid_research",
    hasPaymentToken: false,
    supportsAttribution: true,
  });
  assert.equal(rUnpaid.decision, "PAYMENT_REQUIRED");
  assert.equal(rUnpaid.httpStatus, 402);

  // 5. Pay-per-fetch with valid token -> 200 ALLOW_WITH_ATTRIBUTION
  const rPaid = evaluateAgentRequest(paidPolicy, {
    agentType: "paid_research",
    hasPaymentToken: true,
    supportsAttribution: true,
  });
  assert.equal(rPaid.decision, "ALLOW_WITH_ATTRIBUTION");
  assert.equal(rPaid.httpStatus, 200);
});
