import "./hooks.mjs";
import { pathToFileURL } from "node:url";
const file = process.argv[2];
await import(pathToFileURL(file).href);
const { failed } = await globalThis.__vh.run(file);
process.exit(failed ? 1 : 0);
