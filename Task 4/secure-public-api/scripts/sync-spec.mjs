// Single source of truth: openapi/public-api.yaml is served at /openapi.yaml.
// public/ is not tracked by git (the copy is gitignored), so create it first.
import { copyFileSync, mkdirSync } from "node:fs";

mkdirSync("public", { recursive: true });
copyFileSync("openapi/public-api.yaml", "public/openapi.yaml");
console.log("synced openapi/public-api.yaml -> public/openapi.yaml");
