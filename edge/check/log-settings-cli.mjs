// Usage: node check/log-settings-cli.mjs <wrangler config>.json
// Prints OK and exits 0, or prints each problem and exits 1. The file must be plain JSON.

import { readFileSync } from "node:fs";
import process from "node:process";
import { checkLogSettings } from "./log-settings.mjs";

const path = process.argv[2];
if (path === undefined) {
  process.stderr.write("usage: node check/log-settings-cli.mjs <wrangler config>.json\n");
  process.exit(2);
}
let problems;
try {
  problems = checkLogSettings(JSON.parse(readFileSync(path, "utf8")));
} catch {
  problems = ["the file cannot be read as JSON"];
}
if (problems.length === 0) {
  process.stdout.write("OK: Workers Logs, Logpush and tail consumers are off in " + path + "\n");
} else {
  process.stdout.write(problems.map((problem) => "FAIL: " + problem + "\n").join(""));
  process.exit(1);
}
