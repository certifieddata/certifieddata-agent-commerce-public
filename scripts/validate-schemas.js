"use strict";

const fs = require("fs");
const path = require("path");
const { ROOT, walkJson, loadAjv, formatErrors, validatorFor } = require("./schema-lib");

const EXAMPLE_SCHEMAS = {
  "payee.create.request.json": ["resources/payee.schema.json", "#/$defs/CreatePayeeParams"],
  "payee.create.response.json": ["resources/payee.schema.json", ""],
  "payee-alias.create.request.json": [
    "resources/payee-alias.schema.json",
    "#/$defs/CreatePayeeAliasParams",
  ],
  "payout-destination.create.request.json": [
    "resources/payout-destination.schema.json",
    "#/$defs/CreatePayoutDestinationParams",
  ],
  "payment-intent.create.request.json": [
    "resources/payment-intent.schema.json",
    "#/$defs/CreatePaymentIntentParams",
  ],
  "transaction.create.request.json": [
    "resources/transaction.schema.json",
    "#/$defs/CreateTransactionParams",
  ],
  "transaction.create.response.json": ["resources/transaction.schema.json", ""],
  "transaction.with-full-provenance.response.json": ["resources/transaction.schema.json", ""],
  "transaction.attach-links.request.json": ["resources/provenance-link-set.schema.json", ""],
  "settlement.create.request.json": [
    "resources/settlement.schema.json",
    "#/$defs/CreateSettlementParams",
  ],
  "event.transaction.captured.json": ["resources/event.schema.json", ""],
  "event.settlement.succeeded.json": ["resources/event.schema.json", ""],
};

function main() {
  const failures = [];

  for (const file of walkJson(path.join(ROOT, "schemas"))) {
    try {
      JSON.parse(fs.readFileSync(file, "utf8"));
    } catch (err) {
      failures.push(`${path.relative(ROOT, file)}: invalid JSON (${err.message})`);
    }
  }

  const { ajv, byFile } = loadAjv();

  for (const [relativeFile, { uri, schema }] of byFile) {
    let validate;
    try {
      validate = ajv.getSchema(uri);
    } catch (err) {
      failures.push(`${relativeFile}: failed to compile (${err.message})`);
      continue;
    }
    for (const [index, example] of (schema.examples || []).entries()) {
      if (!validate(example)) {
        failures.push(
          `${relativeFile} examples[${index}]: ${formatErrors(validate.errors)}`,
        );
      }
    }
  }

  const openapi = fs.readFileSync(
    path.join(ROOT, "openapi/certifieddata-agent-commerce-v1.openapi.yaml"),
    "utf8",
  );
  const refs = new Set();
  for (const match of openapi.matchAll(/\$ref: "\.\.\/schemas\/([^"]+)"/g)) {
    refs.add(match[1]);
  }
  for (const ref of refs) {
    const hashAt = ref.indexOf("#");
    const relativeFile = hashAt === -1 ? ref : ref.slice(0, hashAt);
    const fragment = hashAt === -1 ? "" : ref.slice(hashAt);
    const rawPath = path.join(ROOT, "schemas", relativeFile);
    let raw;
    try {
      raw = JSON.parse(fs.readFileSync(rawPath, "utf8"));
    } catch (err) {
      failures.push(`openapi ref ../schemas/${ref}: ${err.message}`);
      continue;
    }
    // Example documents (capability manifests) are not JSON Schemas.
    if (typeof raw.$schema !== "string") continue;
    try {
      validatorFor(ajv, byFile, relativeFile, fragment);
    } catch (err) {
      failures.push(`openapi ref ../schemas/${ref}: ${err.message}`);
    }
  }

  const exampleDir = path.join(ROOT, "examples/json");
  for (const name of fs.readdirSync(exampleDir)) {
    const mapped = EXAMPLE_SCHEMAS[name];
    if (!mapped) {
      failures.push(`examples/json/${name}: no schema mapping in validate-schemas.js`);
      continue;
    }
    const instance = JSON.parse(fs.readFileSync(path.join(exampleDir, name), "utf8"));
    const validate = validatorFor(ajv, byFile, mapped[0], mapped[1]);
    if (!validate(instance)) {
      failures.push(`examples/json/${name}: ${formatErrors(validate.errors)}`);
    }
  }

  if (failures.length) {
    console.error(`Schema validation failed (${failures.length}):`);
    for (const failure of failures) console.error(`  - ${failure}`);
    process.exit(1);
  }
  console.log(
    `Schema validation passed (${byFile.size} schemas, ${refs.size} OpenAPI refs, ${Object.keys(EXAMPLE_SCHEMAS).length} examples).`,
  );
}

main();
