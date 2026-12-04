// Shared vocabulary of the edge adapter. Mirrors ADR 0001 sections 3 and 6.

export type PushType = "alert" | "background" | "liveactivity";
export type Urgency = "normal" | "time_sensitive" | "critical";

export const PUSH_TYPES: readonly PushType[] = ["alert", "background", "liveactivity"];
export const URGENCIES: readonly Urgency[] = ["normal", "time_sensitive", "critical"];

/**
 * The relay's own limit for an envelope body (`MaxEnvelopeBytes`, contract README section 6). The
 * 4096-byte figure is the provider's payload limit, which applies to the payload a gateway builds,
 * not to the envelope.
 */
export const MAX_ENVELOPE_BYTES = 8192;

export type LimitPeriodSeconds = 10 | 60;

/** One target region: the two origins of its functions. */
export interface RegionConfig {
  /** Region name used for request signing, e.g. "eu-central-1". */
  name: string;
  /** Origin of the function that serves challenge, register and app info (and health). */
  registerOrigin: string;
  /** Origin of the function that serves push. */
  pushOrigin: string;
}

/** Everything that differs per app. Parsed and validated by parseConfig. */
export interface AppConfig {
  appId: string;
  /** Primary first, secondary second. */
  regions: readonly [RegionConfig, RegionConfig];
  /** Window of each limiter binding. The counts live in the binding itself. */
  limitPeriods: {
    ip: LimitPeriodSeconds;
    /** Window of the tighter bucket of the unsigned routes; the window of `ip` when not configured. */
    ipPublic: LimitPeriodSeconds;
    server: Record<Urgency, LimitPeriodSeconds>;
  };
  /** server_id values (base64url of SHA-256 of the public key) that are always refused. */
  denyList: ReadonlySet<string>;
  /** Lower-case names of the request headers that may reach the relay. */
  forwardHeaders: readonly string[];
  upstreamTimeoutMs: number;
}
