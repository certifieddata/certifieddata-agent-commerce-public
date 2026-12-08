"use strict";

const crypto = require("crypto");
const fs = require("fs");
const path = require("path");
const { ROOT, walkJson, loadAjv, formatErrors, validatorFor } = require("./schema-lib");

function readJson(relativeFile) {
  return JSON.parse(fs.readFileSync(path.join(ROOT, relativeFile), "utf8"));
}

function sign(secret, timestamp, payload) {
  return crypto.createHmac("sha256", secret).update(`${timestamp}.${payload}`).digest("hex");
}

function main() {
  const failures = [];
  const { ajv, byFile } = loadAjv();
  const provenance = validatorFor(ajv, byFile, "resources/provenance-link-set.schema.json", "");
  const payeeCreate = validatorFor(
    ajv,
    byFile,
    "resources/payee.schema.json",
    "#/$defs/CreatePayeeParams",
  );
  const eventSchema = validatorFor(ajv, byFile, "resources/event.schema.json", "");
  const catalog = readJson("schemas/errors/error-catalog.json");
  const errorCodes = new Set((catalog.errors || []).map((item) => item.code));

  const vecRoot = path.join(ROOT, "test-vectors");
  const files = walkJson(vecRoot);
  if (files.length === 0) {
    console.error("No test vectors found.");
    process.exit(1);
  }

  for (const file of files.filter((item) => item.includes(`${path.sep}webhook-signature${path.sep}`))) {
    const relative = path.relative(ROOT, file);
    const vec = JSON.parse(fs.readFileSync(file, "utf8"));
    if (vec.algorithm !== "hmac-sha256") {
      failures.push(`${relative}: algorithm must be hmac-sha256`);
    }
    if (vec.signed_payload_template !== "{timestamp}.{payload}") {
      failures.push(`${relative}: signed_payload_template must be {timestamp}.{payload}`);
    }
    const secret = vec.secret_label;
    if (typeof secret !== "string" || !secret) {
      failures.push(`${relative}: secret_label is required`);
      continue;
    }
    const mac = sign(secret, vec.timestamp, vec.payload);
    const header = `t=${vec.timestamp},v1=${mac}`;
    const wantValid = vec.verification_expectations && vec.verification_expectations.valid === true;
    if (wantValid && vec.expected_signature_header !== header) {
      failures.push(
        `${relative}: expected_signature_header does not match HMAC of secret_label over {timestamp}.{payload}`,
      );
    }
    if (!wantValid && vec.expected_signature_header === header) {
      failures.push(`${relative}: invalid vector signature unexpectedly verifies`);
    }
  }

  for (const file of files.filter((item) => item.includes(`${path.sep}provenance${path.sep}`))) {
    const relative = path.relative(ROOT, file);
    const vec = JSON.parse(fs.readFileSync(file, "utf8"));
    if (!provenance(vec.request_body)) {
      failures.push(`${relative}: request_body ${formatErrors(provenance.errors)}`);
    }
    if (vec.expected_error) {
      if (!errorCodes.has(vec.expected_error.code)) {
        failures.push(`${relative}: unknown error code ${vec.expected_error.code}`);
      }
      if (vec.expected_error.http_status !== 409) {
        failures.push(`${relative}: expected HTTP 409 for an immutable provenance attach`);
      }
    }
  }

  for (const file of files.filter((item) => item.includes(`${path.sep}idempotency${path.sep}`))) {
    const relative = path.relative(ROOT, file);
    const vec = JSON.parse(fs.readFileSync(file, "utf8"));
    const bodies = [vec.request_body, vec.first_request_body, vec.second_request_body].filter(Boolean);
    if (bodies.length === 0) {
      failures.push(`${relative}: no request body to validate`);
    }
    for (const [index, body] of bodies.entries()) {
      if (!payeeCreate(body)) {
        failures.push(`${relative}: body[${index}] ${formatErrors(payeeCreate.errors)}`);
      }
    }
    if (vec.expected_error && !errorCodes.has(vec.expected_error.code)) {
      failures.push(`${relative}: unknown error code ${vec.expected_error.code}`);
    }
  }

  for (const file of files.filter((item) => item.includes(`${path.sep}event-fixtures${path.sep}`))) {
    const relative = path.relative(ROOT, file);
    const vec = JSON.parse(fs.readFileSync(file, "utf8"));
    const event = vec.event || vec;
    if (!eventSchema(event)) {
      failures.push(`${relative}: event ${formatErrors(eventSchema.errors)}`);
    }
  }

  if (failures.length) {
    console.error(`Test vector validation failed (${failures.length}):`);
    for (const failure of failures) console.error(`  - ${failure}`);
    process.exit(1);
  }
  console.log(`Test vector validation passed (${files.length} vectors).`);
}

main();
