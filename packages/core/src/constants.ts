/** Version of the specification this package implements. */
export const SPEC_VERSION = "1.0";
/** Conversation rule set of spec/06 Section 7. */
export const CONVERSATION_VERSION = "1";
/** Path prefix of the federation API (spec/09). */
export const FEDERATION_PREFIX = "/_hail/federation/v1";
/** Path prefix of the A2A entry point (spec/09 Section 5). */
export const A2A_PREFIX = "/_hail/a2a/v1";
/** Path of the well-known delegation file (spec/04 Section 1). */
export const WELL_KNOWN_PATH = "/.well-known/hail/server";
/** URI of the Hail Agent Card extension (spec/10). */
export const EXTENSION_URI = "https://hailprotocol.org/ext/v1";
/** Base URI of the JSON Schemas. */
export const SCHEMA_BASE = "https://hailprotocol.org/schema/v1/";
/** One minute, one hour, one day and one week in milliseconds. */
export const MINUTE_MS = 60_000;
export const HOUR_MS = 60 * MINUTE_MS;
export const DAY_MS = 24 * HOUR_MS;
export const WEEK_MS = 7 * DAY_MS;
