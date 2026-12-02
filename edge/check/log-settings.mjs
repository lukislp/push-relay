// Checks that a wrangler configuration keeps Workers Logs, Logpush and tail consumers off. The same
// function backs the test of the committed template and the command the owner runs against the
// deployed copy (edge/wrangler.<app>.json, kept outside the repository):
//   node edge/check/log-settings-cli.mjs edge/wrangler.<app>.json

function isRecord(value) {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function checkSection(section, label, problems) {
  if (section.observability !== undefined) {
    const observability = section.observability;
    if (!isRecord(observability) || observability.enabled !== false || JSON.stringify(observability).includes("true")) {
      problems.push(`${label}observability must be exactly { "enabled": false }`);
    }
  }
  if (section.logpush !== undefined && section.logpush !== false) {
    problems.push(`${label}logpush must be false`);
  }
  if (section.tail_consumers !== undefined) {
    problems.push(`${label}tail_consumers must not be set`);
  }
}

/** Returns one message per problem; an empty list means the settings are as the privacy claims need. */
export function checkLogSettings(config) {
  if (!isRecord(config)) {
    return ["the configuration is not a JSON object"];
  }
  const problems = [];
  // The top level must say it explicitly: Cloudflare enables observability on new Workers by default.
  if (!isRecord(config.observability) || config.observability.enabled !== false) {
    problems.push('observability must be set explicitly to { "enabled": false }');
  }
  if (config.logpush !== false) {
    problems.push("logpush must be set explicitly to false");
  }
  checkSection(config, "", problems);
  if (config.workers_dev !== false) {
    problems.push("workers_dev must be false");
  }
  if (config.preview_urls !== false) {
    problems.push("preview_urls must be false");
  }
  // An environment section can switch an inherited setting back on.
  if (isRecord(config.env)) {
    for (const [name, section] of Object.entries(config.env)) {
      if (isRecord(section)) {
        checkSection(section, `env.${name}.`, problems);
      }
    }
  }
  return problems;
}
