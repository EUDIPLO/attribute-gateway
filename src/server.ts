/** HTTP surface: the attribute provider endpoint EUDIPLO calls. */
import { timingSafeEqual } from "node:crypto";
import { Hono } from "hono";
import { bodyLimit } from "hono/body-limit";
import { AttributeRequestSchema } from "./contract.js";
import type { Gateway } from "./gateway.js";

export interface ServerOptions {
    gateway: Gateway;
    /** Header EUDIPLO sends the API key in (attribute provider `auth`). */
    apiKeyHeader: string;
    /** `undefined` only when authentication is explicitly disabled. */
    apiKey: string | undefined;
    log?: (entry: Record<string, unknown>) => void;
}

function sameSecret(a: string, b: string): boolean {
    const left = Buffer.from(a);
    const right = Buffer.from(b);
    return left.length === right.length && timingSafeEqual(left, right);
}

export function createServer(options: ServerOptions): Hono {
    const log = options.log ?? (() => {});
    const app = new Hono();

    app.get("/health", (c) => c.json({ status: "ok" }));

    app.post(
        "/claims",
        bodyLimit({
            maxSize: 1024 * 1024,
            onError: (c) => c.json({ error: "body too large" }, 413),
        }),
        async (c) => {
            if (options.apiKey !== undefined) {
                const presented = c.req.header(options.apiKeyHeader);
                if (!presented || !sameSecret(presented, options.apiKey)) {
                    return c.json({ error: "unauthorized" }, 401);
                }
            }
            let body: unknown;
            try {
                body = await c.req.json();
            } catch {
                return c.json({ error: "body is not JSON" }, 400);
            }
            const request = AttributeRequestSchema.safeParse(body);
            if (!request.success) {
                return c.json({ error: "invalid attribute request" }, 400);
            }
            const { session, credential_configuration_id: credential } =
                request.data;
            const outcome = await options.gateway.resolve(request.data);
            switch (outcome.kind) {
                case "claims":
                    log({
                        session,
                        credential,
                        outcome: "claims",
                        sources: outcome.sources,
                    });
                    return c.json({ [credential]: outcome.claims });
                case "deferred":
                    log({
                        session,
                        credential,
                        outcome: "deferred",
                        pending: outcome.pending,
                    });
                    return c.json({
                        deferred: true,
                        ...(outcome.interval
                            ? { interval: outcome.interval }
                            : {}),
                    });
                case "failed":
                    log({
                        session,
                        credential,
                        outcome: "failed",
                        missing: outcome.missing,
                    });
                    return c.json(
                        {
                            error: "claims unavailable",
                            missing: outcome.missing,
                        },
                        422,
                    );
                case "unknown_credential":
                    log({ session, credential, outcome: "unknown_credential" });
                    return c.json(
                        { error: "credential configuration not mapped" },
                        404,
                    );
            }
        },
    );

    return app;
}
