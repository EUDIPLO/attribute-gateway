/**
 * Generic JSON source. The gateway POSTs
 *   { "session", "subject": { ... }, "claims": [["path", ...], ...] }
 * and expects
 *   { "found": true, "retrieved_at": "<RFC 3339>",
 *     "values": [{ "path": ["path", ...], "value": ... }] }
 * Redirects are refused; the answer is capped at 1 MiB.
 */
import { z } from "zod";
import { pathKey } from "../claims.js";
import type { Connector, ConnectorFactory } from "./connector.js";

const MAX_RESPONSE_BYTES = 1024 * 1024;

const HttpOptionsSchema = z.object({
    url: z.url(),
    /** Header values; "env:NAME" is read from the environment at startup. */
    headers: z.record(z.string(), z.string()).default({}),
    timeoutMs: z.number().int().positive().max(60_000).default(10_000),
    /** Plain HTTP for local development only. */
    allowHttp: z.boolean().default(false),
});

const HttpAnswerSchema = z.object({
    found: z.boolean(),
    retrieved_at: z.iso.datetime({ offset: true }),
    values: z
        .array(
            z.object({
                path: z.array(z.string().min(1)).min(1),
                value: z.unknown(),
            }),
        )
        .default([]),
});

async function readCapped(
    response: Response,
    sourceId: string,
): Promise<string> {
    const tooLarge = () => new Error(`source "${sourceId}" answer too large`);
    if (Number(response.headers.get("content-length")) > MAX_RESPONSE_BYTES) {
        throw tooLarge();
    }
    const chunks: Uint8Array[] = [];
    let size = 0;
    for await (const chunk of response.body ?? []) {
        size += chunk.byteLength;
        if (size > MAX_RESPONSE_BYTES) throw tooLarge();
        chunks.push(chunk);
    }
    return Buffer.concat(chunks).toString("utf8");
}

function resolveHeader(sourceId: string, value: string): string {
    if (!value.startsWith("env:")) return value;
    const name = value.slice(4);
    const resolved = process.env[name];
    if (resolved === undefined) {
        throw new Error(`source "${sourceId}": environment ${name} is not set`);
    }
    return resolved;
}

export const httpConnector: ConnectorFactory = (sourceId, options) => {
    const parsed = HttpOptionsSchema.safeParse(options);
    if (!parsed.success) {
        throw new Error(
            `source "${sourceId}": ${z.prettifyError(parsed.error)}`,
        );
    }
    const { url, timeoutMs, allowHttp } = parsed.data;
    if (new URL(url).protocol !== "https:" && !allowHttp) {
        throw new Error(`source "${sourceId}": url must use https`);
    }
    const headers = Object.fromEntries(
        Object.entries(parsed.data.headers).map(([name, value]) => [
            name,
            resolveHeader(sourceId, value),
        ]),
    );

    const connector: Connector = {
        async query({ subject, claims, session }) {
            const response = await fetch(url, {
                method: "POST",
                redirect: "error",
                signal: AbortSignal.timeout(timeoutMs),
                headers: { ...headers, "content-type": "application/json" },
                body: JSON.stringify({ session, subject, claims }),
            });
            if (!response.ok) {
                throw new Error(
                    `source "${sourceId}" answered ${response.status}`,
                );
            }
            const raw = await readCapped(response, sourceId);
            const answer = HttpAnswerSchema.safeParse(JSON.parse(raw));
            if (!answer.success) {
                throw new Error(
                    `source "${sourceId}" answered an invalid body: ${z.prettifyError(answer.error)}`,
                );
            }
            const requested = new Set(claims.map(pathKey));
            const values: Record<string, unknown> = {};
            for (const { path, value } of answer.data.values) {
                if (requested.has(pathKey(path))) values[pathKey(path)] = value;
            }
            return {
                found: answer.data.found,
                values,
                retrievedAt: new Date(answer.data.retrieved_at),
                raw,
            };
        },
    };
    return connector;
};
