/** Entry point: reads configuration from the environment and listens. */
import { serve } from "@hono/node-server";
import { loadConfig } from "./config.js";
import { builtInConnectors } from "./connectors/index.js";
import { JsonLinesEvidenceStore } from "./evidence.js";
import { Gateway } from "./gateway.js";
import { createServer } from "./server.js";

const log = (entry: Record<string, unknown>) =>
    console.log(JSON.stringify({ time: new Date().toISOString(), ...entry }));

const configFile = process.env.GATEWAY_CONFIG ?? "config/gateway.json";
const evidenceFile = process.env.GATEWAY_EVIDENCE_FILE ?? "evidence.jsonl";
const port = Number(process.env.PORT ?? 8080);
const apiKey = process.env.GATEWAY_API_KEY || undefined;
const allowNoAuth = process.env.GATEWAY_ALLOW_NO_AUTH === "true";

if (!apiKey && !allowNoAuth) {
    console.error(
        "GATEWAY_API_KEY is not set. Set it, or GATEWAY_ALLOW_NO_AUTH=true for local development.",
    );
    process.exit(1);
}

const publicUrl = (
    process.env.GATEWAY_PUBLIC_URL ?? `http://localhost:${port}`
).replace(/\/$/, "");

const gateway = new Gateway({
    config: await loadConfig(configFile),
    connectors: builtInConnectors,
    evidence: new JsonLinesEvidenceStore(evidenceFile),
    runtime: { callbackUrl: `${publicUrl}/callback` },
    onSourceError: (sourceId, error) =>
        log({
            level: "warn",
            sourceId,
            error: error instanceof Error ? error.message : String(error),
        }),
});

const app = createServer({
    gateway,
    apiKey,
    apiKeyHeader: process.env.GATEWAY_API_KEY_HEADER ?? "x-api-key",
    publicUrl,
    log,
});

serve({ fetch: app.fetch, port }, (info) =>
    log({ level: "info", message: `listening on ${info.port}` }),
);
