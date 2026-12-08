"use strict";

const fs = require("fs");
const path = require("path");
const { pathToFileURL } = require("url");
const Ajv2020 = require("ajv/dist/2020");
const addFormats = require("ajv-formats");

const ROOT = path.resolve(__dirname, "..");

function walkJson(dir, acc = []) {
  for (const ent of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, ent.name);
    if (ent.isDirectory()) walkJson(full, acc);
    else if (ent.name.endsWith(".json")) acc.push(full);
  }
  return acc;
}

function rewriteRefs(node, fileDir) {
  if (Array.isArray(node)) {
    for (const item of node) rewriteRefs(item, fileDir);
    return;
  }
  if (!node || typeof node !== "object") return;
  if (typeof node.$ref === "string" && !node.$ref.startsWith("#")) {
    const hashAt = node.$ref.indexOf("#");
    const rel = hashAt === -1 ? node.$ref : node.$ref.slice(0, hashAt);
    const hash = hashAt === -1 ? "" : node.$ref.slice(hashAt);
    if (!/^https?:\/\//.test(rel)) {
      node.$ref = pathToFileURL(path.resolve(fileDir, rel)).href + hash;
    }
  }
  for (const value of Object.values(node)) rewriteRefs(value, fileDir);
}

function loadAjv() {
  const ajv = new Ajv2020({
    allErrors: true,
    strict: false,
    validateSchema: false,
  });
  addFormats(ajv);

  const schemaFiles = walkJson(path.join(ROOT, "schemas")).filter((file) => {
    const raw = JSON.parse(fs.readFileSync(file, "utf8"));
    return typeof raw.$schema === "string";
  });

  const byFile = new Map();
  for (const file of schemaFiles) {
    const schema = JSON.parse(fs.readFileSync(file, "utf8"));
    delete schema.$id;
    rewriteRefs(schema, path.dirname(file));
    const uri = pathToFileURL(file).href;
    ajv.addSchema(schema, uri);
    byFile.set(path.relative(path.join(ROOT, "schemas"), file), { file, uri, schema });
  }
  return { ajv, byFile };
}

function formatErrors(errors) {
  return (errors || [])
    .map((err) => `${err.instancePath || "/"} ${err.message}`)
    .join("; ");
}

function validatorFor(ajv, byFile, relativeFile, fragment) {
  const entry = byFile.get(relativeFile);
  if (!entry) {
    throw new Error(`Unknown schema file ${relativeFile}`);
  }
  const ref = entry.uri + (fragment || "");
  const validate = ajv.getSchema(ref) || ajv.compile({ $ref: ref });
  return validate;
}

module.exports = {
  ROOT,
  walkJson,
  loadAjv,
  formatErrors,
  validatorFor,
};
