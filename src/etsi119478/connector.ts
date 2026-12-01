/**
 * `etsi-119478` connector: an authentic source interface provider (ASIP)
 * per ETSI TS 119 478 clause 6.1, the mechanism Annex IV of CIR (EU)
 * 2025/1569 refers to. The person authorises each request at the ASIP's
 * authorization server; the gateway hosts that step (see server.ts) and
 * keeps the DPoP-bound token for the EUDIPLO session.
 */
import { readFile } from "node:fs/promises";
import {
    createRemoteJWKSet,
    decodeJwt,
    importJWK,
    type JWK,
    jwtVerify,
} from "jose";
import { z } from "zod";
import { getClaim, pathKey } from "../claims.js";
import { AttributeIdentifierSchema } from "../config.js";
import type {
    Connector,
    ConnectorRuntime,
    SourceResult,
} from "../connectors/connector.js";
import type { AttributeRequest } from "../contract.js";
import { type AsipAnswer, retrieve, verify } from "./client.js";
import {
    authorizationUrl,
    createPkce,
    exchangeCode,
    type OAuthClient,
    type Pkce,
    pushAuthorizationRequest,
} from "./oauth.js";
import type { Attribute, VerifyResponse } from "./types.js";

const ClaimPairSchema = z.object({
    /** Claim path in the ID token (or access token). */
    token: z.array(z.string().min(1)).min(1),
    /** Claim path in the presented credential. */
    presented: z.array(z.string().min(1)).min(1),
});

export const AsipOptionsSchema = z
    .object({
        /** Issuer identifier of the authorization server. */
        issuer: z.url(),
        authorizationEndpoint: z.url(),
        tokenEndpoint: z.url(),
        /** Pushed authorization requests (RFC 9126), used when set. */
        pushedAuthorizationRequestEndpoint: z.url().optional(),
        /** JWKS of the authorization server, to verify ID tokens. */
        jwksUri: z.url().optional(),
        /**
         * `aud` of the client assertion: the issuer identifier (FAPI 2.0)
         * or the token endpoint (OpenID Connect Core clause 9).
         */
        assertionAudience: z
            .enum(["issuer", "token_endpoint"])
            .default("issuer"),
        /** Refuse callbacks without the `iss` parameter (RFC 9207). */
        requireIssParameter: z.boolean().default(false),
        verifyEndpoint: z.url().optional(),
        retrieveEndpoint: z.url().optional(),
        clientId: z.string().min(1),
        /** Private JWK file of the key registered for private_key_jwt. */
        clientKeyFile: z.string().min(1),
        alg: z
            .enum(["ES256", "ES384", "ES512", "PS256", "RS256"])
            .default("ES256"),
        kid: z.string().optional(),
        /** PEM file with the client certificate chain, sent as x5c. */
        certificateChainFile: z.string().optional(),
        scope: z.string().default("verify retrieve"),
        /** Origins `returnTo` may point to after the authorization. */
        returnToOrigins: z.array(z.url()).min(1),
        /** Plain HTTP endpoints, for local development only. */
        allowHttp: z.boolean().default(false),
        /**
         * Ties the authorization to the wallet holder: claims about the
         * person who signed in must equal claims of a credential the wallet
         * presented. Required. `id_token` (default) requests an OpenID
         * Connect ID token and verifies it. `access_token` reads the access
         * token instead, for servers without OpenID Connect; RFC 9068
         * clause 6 tells clients not to, and it fails with encrypted tokens.
         * "none" only where you bind the person to the session yourself.
         */
        holderBinding: z.union([
            z.literal("none"),
            z.object({
                from: z.enum(["id_token", "access_token"]).default("id_token"),
                credentialId: z.string().min(1),
                claims: z.array(ClaimPairSchema).min(1),
            }),
        ]),
        /** Claim path ↔ attribute identifier (URI) for Retrieve. */
        attributes: z
            .array(
                z.object({
                    path: z.array(z.string().min(1)).min(1),
                    attributeIdentifier: AttributeIdentifierSchema,
                }),
            )
            .default([]),
    })
    .refine((o) => o.verifyEndpoint || o.retrieveEndpoint, {
        message: "set verifyEndpoint, retrieveEndpoint or both",
    })
    .refine(
        (o) =>
            o.holderBinding === "none" ||
            o.holderBinding.from !== "id_token" ||
            o.jwksUri !== undefined,
        { message: "holderBinding from id_token needs jwksUri" },
    )
    .refine(
        (o) =>
            o.allowHttp ||
            [
                o.authorizationEndpoint,
                o.tokenEndpoint,
                o.pushedAuthorizationRequestEndpoint,
                o.jwksUri,
                o.verifyEndpoint,
                o.retrieveEndpoint,
            ].every((u) => u === undefined || new URL(u).protocol === "https:"),
        { message: "endpoints must use https" },
    );

export type AsipOptions = z.infer<typeof AsipOptionsSchema>;

export class AsipUnauthorizedError extends Error {}

function pemChainToX5c(pem: string): string[] {
    return [
        ...pem.matchAll(
            /-----BEGIN CERTIFICATE-----([\s\S]+?)-----END CERTIFICATE-----/g,
        ),
    ].map((m) => (m[1] ?? "").replace(/\s+/g, ""));
}

export class AsipConnector implements Connector {
    private client?: Promise<OAuthClient>;

    constructor(
        readonly sourceId: string,
        readonly options: AsipOptions,
        private readonly runtime: ConnectorRuntime,
    ) {}

    private oauthClient(): Promise<OAuthClient> {
        this.client ??= (async () => {
            const jwk = JSON.parse(
                await readFile(this.options.clientKeyFile, "utf8"),
            ) as JWK;
            const key = await importJWK(jwk, this.options.alg);
            if (key instanceof Uint8Array) {
                throw new Error(
                    `source "${this.sourceId}": client key is not asymmetric`,
                );
            }
            const x5c = this.options.certificateChainFile
                ? pemChainToX5c(
                      await readFile(this.options.certificateChainFile, "utf8"),
                  )
                : undefined;
            return {
                clientId: this.options.clientId,
                key,
                alg: this.options.alg,
                kid: this.options.kid ?? jwk.kid,
                x5c,
            };
        })();
        return this.client;
    }

    /** Checks `returnTo` against the configured origins. */
    allowsReturnTo(returnTo: string): boolean {
        let origin: string;
        try {
            origin = new URL(returnTo).origin;
        } catch {
            return false;
        }
        return this.options.returnToOrigins.some(
            (allowed) => new URL(allowed).origin === origin,
        );
    }

    private get scope(): string {
        const scopes = new Set(this.options.scope.split(/\s+/).filter(Boolean));
        if (
            this.options.holderBinding !== "none" &&
            this.options.holderBinding.from === "id_token"
        ) {
            scopes.add("openid");
        }
        return [...scopes].join(" ");
    }

    private get assertionAudience(): string {
        return this.options.assertionAudience === "issuer"
            ? this.options.issuer
            : this.options.tokenEndpoint;
    }

    /** Where to send the person: directly, or via PAR when configured. */
    async beginAuthorization(
        state: string,
        pkce: Pkce,
        nonce: string,
    ): Promise<string> {
        const params = {
            clientId: this.options.clientId,
            redirectUri: this.runtime.callbackUrl,
            scope: this.scope,
            state,
            pkce,
            nonce,
        };
        if (!this.options.pushedAuthorizationRequestEndpoint) {
            return authorizationUrl({
                authorizationEndpoint: this.options.authorizationEndpoint,
                ...params,
            });
        }
        const requestUri = await pushAuthorizationRequest({
            parEndpoint: this.options.pushedAuthorizationRequestEndpoint,
            client: await this.oauthClient(),
            assertionAudience: this.assertionAudience,
            ...params,
        });
        const url = new URL(this.options.authorizationEndpoint);
        url.searchParams.set("client_id", this.options.clientId);
        url.searchParams.set("request_uri", requestUri);
        return url.toString();
    }

    /** RFC 9207: `iss` in the callback, when sent, must be this issuer. */
    acceptsCallbackIssuer(iss: string | undefined): boolean {
        if (iss === undefined) return !this.options.requireIssParameter;
        return iss === this.options.issuer;
    }

    newPkce(): Pkce {
        return createPkce();
    }

    private jwks?: ReturnType<typeof createRemoteJWKSet>;

    async completeAuthorization(
        session: string,
        code: string,
        pkce: Pkce,
        nonce: string,
    ): Promise<void> {
        const token = await exchangeCode({
            tokenEndpoint: this.options.tokenEndpoint,
            assertionAudience: this.assertionAudience,
            client: await this.oauthClient(),
            code,
            redirectUri: this.runtime.callbackUrl,
            pkce,
        });
        const binding = this.options.holderBinding;
        if (binding !== "none" && binding.from === "id_token") {
            if (!token.idToken) {
                throw new Error(
                    `source "${this.sourceId}": token response has no ID token`,
                );
            }
            this.jwks ??= createRemoteJWKSet(
                new URL(this.options.jwksUri ?? ""),
                { timeoutDuration: 10_000 },
            );
            const { payload } = await jwtVerify(token.idToken, this.jwks, {
                issuer: this.options.issuer,
                audience: this.options.clientId,
            });
            if (payload.nonce !== nonce) {
                throw new Error(
                    `source "${this.sourceId}": ID token nonce does not match`,
                );
            }
            token.holder = payload;
        } else if (binding !== "none") {
            try {
                token.holder = decodeJwt(token.accessToken);
            } catch {
                // Not a readable JWT: the binding check refuses the token.
            }
        }
        token.idToken = undefined;
        this.runtime.authorizations.saveToken(session, this.sourceId, token);
    }

    /**
     * The access token for this session, after checking that the person
     * who authorised is the wallet holder (`holderBinding`).
     */
    private token(request: AttributeRequest) {
        const token = this.runtime.authorizations.token(
            request.session,
            this.sourceId,
        );
        if (!token) {
            throw new AsipUnauthorizedError(
                `source "${this.sourceId}": no authorization for this session`,
            );
        }
        const binding = this.options.holderBinding;
        if (binding === "none") return token;
        const tokenClaims = token.holder;
        if (!tokenClaims) {
            throw new AsipUnauthorizedError(
                `source "${this.sourceId}": no identification data about the person who authorised`,
            );
        }
        const presented = request.credentials?.find(
            (c) => c.id === binding.credentialId,
        )?.values[0];
        const bound =
            !!presented &&
            binding.claims.every((pair) => {
                const a = getClaim(tokenClaims, pair.token);
                const b = getClaim(presented, pair.presented);
                return a !== undefined && b !== undefined && sameIdentity(a, b);
            });
        if (!bound) {
            throw new AsipUnauthorizedError(
                `source "${this.sourceId}": the person who authorised is not the wallet holder`,
            );
        }
        return token;
    }

    /** I3 (Retrieve) as a claim source. */
    async query({
        claims,
        request,
    }: Parameters<Connector["query"]>[0]): Promise<SourceResult> {
        if (!this.options.retrieveEndpoint) {
            throw new Error(
                `source "${this.sourceId}" has no retrieveEndpoint`,
            );
        }
        const byPath = new Map(
            this.options.attributes.map((a) => [pathKey(a.path), a]),
        );
        const wanted = claims
            .map((path) => byPath.get(pathKey(path)))
            .filter((a) => a !== undefined);
        if (wanted.length === 0) {
            return {
                found: false,
                values: {},
                retrievedAt: this.runtime.now(),
            };
        }
        const answer = await retrieve(
            this.options.retrieveEndpoint,
            wanted.map((a) => a.attributeIdentifier),
            this.token(request),
        );
        const values: Record<string, unknown> = {};
        for (const attribute of answer.body.attributes ?? []) {
            const mapping = wanted.find(
                (a) => a.attributeIdentifier === attribute.attributeIdentifier,
            );
            if (mapping)
                values[pathKey(mapping.path)] = attribute.attributeValue;
        }
        return {
            found: Object.keys(values).length > 0,
            values,
            retrievedAt: this.runtime.now(),
            raw: answer.raw,
            attestedBy: providerNames(answer.body),
        };
    }

    /** I2 (Verify) for values obtained from any source. */
    async verify(
        request: AttributeRequest,
        attributes: Attribute[],
    ): Promise<AsipAnswer<VerifyResponse>> {
        if (!this.options.verifyEndpoint) {
            throw new Error(`source "${this.sourceId}" has no verifyEndpoint`);
        }
        return verify(
            this.options.verifyEndpoint,
            attributes,
            this.token(request),
        );
    }
}

/** Same value, ignoring Unicode normalisation form, case and outer spaces. */
function sameIdentity(a: unknown, b: unknown): boolean {
    if (typeof a !== "string" && typeof a !== "number") return false;
    if (typeof b !== "string" && typeof b !== "number") return false;
    const norm = (v: string | number) =>
        String(v).normalize("NFC").trim().toLocaleLowerCase("und");
    return norm(a) === norm(b);
}

export function providerNames(body: {
    provider: { legalName: string };
    authenticSource?: { legalName: string };
}): { provider: string; authenticSource?: string } {
    return {
        provider: body.provider.legalName,
        ...(body.authenticSource
            ? { authenticSource: body.authenticSource.legalName }
            : {}),
    };
}

export function isAsipConnector(c: Connector): c is AsipConnector {
    return c instanceof AsipConnector;
}

export function etsi119478Connector(
    sourceId: string,
    options: Record<string, unknown>,
    runtime: ConnectorRuntime,
): AsipConnector {
    const parsed = AsipOptionsSchema.safeParse(options);
    if (!parsed.success) {
        throw new Error(
            `source "${sourceId}": ${z.prettifyError(parsed.error)}`,
        );
    }
    return new AsipConnector(sourceId, parsed.data, runtime);
}
