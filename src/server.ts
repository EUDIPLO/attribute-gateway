/**
 * HTTP surface: the attribute provider endpoint EUDIPLO calls, and the
 * authorization step at authentic source interface providers.
 */
import { timingSafeEqual } from "node:crypto";
import type { Context } from "hono";
import { Hono } from "hono";
import { bodyLimit } from "hono/body-limit";
import { deleteCookie, getCookie, setCookie } from "hono/cookie";
import { z } from "zod";
import { AttributeRequestSchema } from "./contract.js";
import type { Gateway } from "./gateway.js";

export interface ServerOptions {
    gateway: Gateway;
    /** Header EUDIPLO sends the API key in (attribute provider `auth`). */
    apiKeyHeader: string;
    /** `undefined` only when authentication is explicitly disabled. */
    apiKey: string | undefined;
    /** Public base URL of the gateway, for authorization links. */
    publicUrl?: string;
    log?: (entry: Record<string, unknown>) => void;
}

const AuthorizationLinkSchema = z.object({
    session: z.string().min(1),
    source: z.string().min(1),
    returnTo: z.url(),
});

const BINDING_COOKIE = "agw_authorization";

function withStatus(returnTo: string, status: "done" | "failed"): string {
    const url = new URL(returnTo);
    url.searchParams.set("authorization", status);
    return url.toString();
}

function sameSecret(a: string, b: string): boolean {
    const left = Buffer.from(a);
    const right = Buffer.from(b);
    return left.length === right.length && timingSafeEqual(left, right);
}

export function createServer(options: ServerOptions): Hono {
    const log = options.log ?? (() => {});
    const app = new Hono();

    const authorized = (c: Context): boolean => {
        if (options.apiKey === undefined) return true;
        const presented = c.req.header(options.apiKeyHeader);
        return !!presented && sameSecret(presented, options.apiKey);
    };
    const gateway = options.gateway;
    const authorizations = gateway.runtime.authorizations;
    const publicUrl = (options.publicUrl ?? "http://localhost:8080").replace(
        /\/$/,
        "",
    );

    app.get("/health", (c) => c.json({ status: "ok" }));

    // Your backend asks for a one-time link for the person to authorise at
    // an authentic source, for example in EUDIPLO's redirect_to_web step.
    app.post(
        "/authorizations",
        bodyLimit({
            maxSize: 16 * 1024,
            onError: (c) => c.json({ error: "body too large" }, 413),
        }),
        async (c) => {
            if (!authorized(c)) return c.json({ error: "unauthorized" }, 401);
            const body = AuthorizationLinkSchema.safeParse(
                await c.req.json().catch(() => undefined),
            );
            if (!body.success) {
                return c.json({ error: "invalid authorization request" }, 400);
            }
            const source = gateway.asipSource(body.data.source);
            if (!source) {
                return c.json({ error: "unknown etsi-119478 source" }, 404);
            }
            if (!source.allowsReturnTo(body.data.returnTo)) {
                return c.json({ error: "returnTo origin not allowed" }, 400);
            }
            const id = authorizations.createLink(
                body.data.session,
                body.data.source,
                body.data.returnTo,
            );
            return c.json({ url: `${publicUrl}/authorize/${id}` }, 201);
        },
    );

    app.get("/authorize/:id", async (c) => {
        const id = c.req.param("id");
        const pendingLink = authorizations.peekLink(id);
        const source = pendingLink && gateway.asipSource(pendingLink.sourceId);
        if (!source) {
            return c.text("This link is unknown or has expired.", 404);
        }
        const started = authorizations.startLink(id, source.newPkce());
        if (!started) {
            return c.text("This link is unknown or has expired.", 404);
        }
        setCookie(c, BINDING_COOKIE, started.pending.browserBinding ?? "", {
            httpOnly: true,
            secure: publicUrl.startsWith("https:"),
            sameSite: "Lax",
            path: "/callback",
            maxAge: 600,
        });
        log({
            session: started.pending.session,
            source: started.pending.sourceId,
            outcome: "authorization_started",
        });
        let target: string;
        try {
            target = await source.beginAuthorization(
                started.state,
                started.pending.pkce ?? source.newPkce(),
                started.pending.nonce ?? "",
            );
        } catch (error) {
            log({
                session: started.pending.session,
                source: started.pending.sourceId,
                outcome: "authorization_failed",
                error: error instanceof Error ? error.message : "error",
            });
            return c.redirect(
                withStatus(started.pending.returnTo, "failed"),
                302,
            );
        }
        return c.redirect(target, 302);
    });

    app.get("/callback", async (c) => {
        const state = c.req.query("state") ?? "";
        const binding = getCookie(c, BINDING_COOKIE);
        const peeked = authorizations.peekState(state);
        if (
            !peeked?.browserBinding ||
            !binding ||
            !sameSecret(binding, peeked.browserBinding)
        ) {
            return c.text("This authorization is unknown or has expired.", 400);
        }
        const pendingState = authorizations.takeState(state);
        if (!pendingState?.pkce) {
            return c.text("This authorization is unknown or has expired.", 400);
        }
        deleteCookie(c, BINDING_COOKIE, { path: "/callback" });
        const { session, sourceId, returnTo, pkce, nonce } = pendingState;
        const source = gateway.asipSource(sourceId);
        const code = c.req.query("code");
        if (
            !source ||
            !code ||
            !source.acceptsCallbackIssuer(c.req.query("iss"))
        ) {
            log({
                session,
                source: sourceId,
                outcome: "authorization_failed",
                error: c.req.query("error") ?? "no code",
            });
            return c.redirect(withStatus(returnTo, "failed"), 302);
        }
        try {
            await source.completeAuthorization(
                session,
                code,
                pkce,
                nonce ?? "",
            );
        } catch (error) {
            log({
                session,
                source: sourceId,
                outcome: "authorization_failed",
                error: error instanceof Error ? error.message : "error",
            });
            return c.redirect(withStatus(returnTo, "failed"), 302);
        }
        log({ session, source: sourceId, outcome: "authorization_done" });
        return c.redirect(withStatus(returnTo, "done"), 302);
    });

    app.post(
        "/claims",
        bodyLimit({
            maxSize: 1024 * 1024,
            onError: (c) => c.json({ error: "body too large" }, 413),
        }),
        async (c) => {
            if (!authorized(c)) return c.json({ error: "unauthorized" }, 401);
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
                        verified: outcome.verified,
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
