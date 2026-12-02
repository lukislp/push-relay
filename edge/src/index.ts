// Worker entry: wires the platform bindings to the pure core. No decisions are made here.

import { loadRuntime, type Env } from "./adapters/env.js";
import { createUpstream } from "./adapters/upstream.js";
import { ConfigError } from "./core/config.js";
import { createHandler } from "./core/handler.js";
import { toResponse, unavailable } from "./core/results.js";

type Handler = (request: Request) => Promise<Response>;

// One handler per bindings object. Validation runs on the first request of an isolate and every
// later request reuses the result; a broken deployment fails loudly instead of half working.
const handlers = new WeakMap<object, Handler>();

function handlerFor(env: Env): Handler {
  const existing = handlers.get(env);
  if (existing !== undefined) {
    return existing;
  }
  const runtime = loadRuntime(env);
  const handler = createHandler(runtime.config, {
    limiters: runtime.limiters,
    keyHasher: runtime.keyHasher,
    credentialFingerprint: runtime.credentialFingerprint,
    upstream: createUpstream({
      credentials: runtime.credentials,
      fetchImpl: (request) => fetch(request),
      now: () => new Date(),
    }),
    // The address is read here and handed on to be hashed into a limiter key; it goes nowhere else.
    clientAddress: (request) => request.headers.get("cf-connecting-ip"),
  });
  handlers.set(env, handler);
  return handler;
}

export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    try {
      return await handlerFor(env)(request);
    } catch (error) {
      if (error instanceof ConfigError) {
        // Surfaces as a Worker exception with the clear message; nothing about the request.
        throw error;
      }
      // Unknown state: do not claim the push was not handed off.
      return toResponse(unavailable(true));
    }
  },
} satisfies ExportedHandler<Env>;
