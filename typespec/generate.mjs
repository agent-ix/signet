// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Agent-IX

import { execFileSync } from "node:child_process";
import { copyFileSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const source = dirname(fileURLToPath(import.meta.url));
const target = resolve(source, "../schemas/git-tag-purpose-proof-v1.schema.json");
const schemaId = "urn:agent-ix:signet:git-tag-purpose-proof:v1";
const scratch = mkdtempSync(join(tmpdir(), "signet-schemas-"));
try {
  for (const file of ["main.tsp", "tspconfig.yaml", "package.json", "pnpm-lock.yaml"]) {
    copyFileSync(join(source, file), join(scratch, file));
  }
  execFileSync("pnpm", ["install", "--frozen-lockfile", "--ignore-scripts", "--prefer-offline"], {
    cwd: scratch,
    stdio: "inherit",
  });
  execFileSync(
    process.execPath,
    [
      join(scratch, "node_modules/@typespec/compiler/entrypoints/cli.js"),
      "compile", join(scratch, "main.tsp"), "--output-dir", join(scratch, "generated"),
    ],
    { cwd: scratch, stdio: "inherit" },
  );
  const schema = JSON.parse(
    readFileSync(
      join(scratch, "generated", "@typespec/json-schema", "GitTagPurposeProof.json"),
      "utf8",
    ),
  );
  if (schema.$id !== schemaId) throw new Error("Unexpected Git tag proof schema ID");
  const pending = [schema];
  while (pending.length > 0) {
    const node = pending.pop();
    if (node === null || typeof node !== "object") continue;
    if (node !== schema && "$id" in node) throw new Error("Nested schema resource");
    if ("$ref" in node) {
      const local = /^#\/\$defs\/([^/]+)$/.exec(node.$ref);
      if (!local || !Object.hasOwn(schema.$defs ?? {}, local[1])) {
        throw new Error(`Unresolved or nonlocal schema reference: ${node.$ref}`);
      }
    }
    pending.push(...Object.values(node));
  }
  const expected = `${JSON.stringify(schema, null, 2)}\n`;
  if (process.argv.includes("--check")) {
    if (readFileSync(target, "utf8") !== expected) {
      throw new Error("Git tag proof schema drift. Run pnpm --dir typespec generate.");
    }
  } else {
    writeFileSync(target, expected);
  }
} finally {
  rmSync(scratch, { force: true, recursive: true });
}
