/**
 * OAuth 2.0 client side of ETSI TS 119 478 clause 6.1.3: authorization code
 * flow with PKCE (RFC 7636, S256), client authentication with
 * private_key_jwt (OpenID Connect Core clause 9, RFC 7523) and
 * sender-constrained tokens with DPoP (RFC 9449).
 */
import { createHash, randomBytes, randomUUID } from "node:crypto";
import {
    type CryptoKey,
    exportJWK,
    generateKeyPair,
    type JWK,
    SignJWT,
} from "jose";
import { z } from "zod";
import { parseJson, readCapped } from "../http.js";

const TIMEOUT_MS = 10_000;

function base64url(bytes: Uint8Array): string {
    return Buffer.from(bytes).toString("base64url");
}

export interface Pkce {
    verifier: string;
    challenge: string;
}

export function createPkce(): Pkce {
    const verifier = base64url(randomBytes(32));
    const challenge = base64url(createHash("sha256").update(verifier).digest());
    return { verifier, challenge };
}

/** The gateway's registered client at one authorization server. */
export interface OAuthClient {
    clientId: string;
    /** Private key registered for private_key_jwt. */
    key: CryptoKey;
    alg: string;
    kid?: string;
    /** Certificate chain (base64 DER), sent as `x5c` when configured. */
    x5c?: string[];
}

/** A per-authorization DPoP key pair; the public JWK goes in each proof. */
export interface DpopKey {
    privateKey: CryptoKey;
    publicJwk: JWK;
}

export async function createDpopKey(): Promise<DpopKey> {
    const { privateKey, publicKey } = await generateKeyPair("ES256");
    const publicJwk = await exportJWK(publicKey);
    return { privateKey, publicJwk };
}

export async function dpopProof(
    key: DpopKey,
    method: string,
    url: string,
    options: { nonce?: string; accessToken?: string } = {},
): Promise<string> {
    const target = new URL(url);
    const claims: Record<string, unknown> = {
        jti: randomUUID(),
        htm: method,
        htu: `${target.origin}${target.pathname}`,
    };
    if (options.nonce) claims.nonce = options.nonce;
    if (options.accessToken) {
        claims.ath = base64url(
            createHash("sha256").update(options.accessToken).digest(),
        );
    }
    return new SignJWT(claims)
        .setProtectedHeader({
            alg: "ES256",
            typ: "dpop+jwt",
            jwk: key.publicJwk,
        })
        .setIssuedAt()
        .sign(key.privateKey);
}

export async function clientAssertion(
    client: OAuthClient,
    audience: string,
): Promise<string> {
    return new SignJWT({ jti: randomUUID() })
        .setProtectedHeader({
            alg: client.alg,
            ...(client.kid ? { kid: client.kid } : {}),
            ...(client.x5c ? { x5c: client.x5c } : {}),
        })
        .setIssuer(client.clientId)
        .setSubject(client.clientId)
        .setAudience(audience)
        .setIssuedAt()
        .setExpirationTime("60s")
        .sign(client.key);
}

export interface AuthorizationParams {
    clientId: string;
    redirectUri: string;
    scope: string;
    state: string;
    pkce: Pkce;
    /** OpenID Connect nonce, echoed in the ID token. */
    nonce: string;
}

function authorizationParams(params: AuthorizationParams): URLSearchParams {
    return new URLSearchParams({
        response_type: "code",
        client_id: params.clientId,
        redirect_uri: params.redirectUri,
        scope: params.scope,
        state: params.state,
        nonce: params.nonce,
        code_challenge: params.pkce.challenge,
        code_challenge_method: "S256",
    });
}

export function authorizationUrl(
    params: AuthorizationParams & { authorizationEndpoint: string },
): string {
    const url = new URL(params.authorizationEndpoint);
    for (const [k, v] of authorizationParams(params)) {
        url.searchParams.set(k, v);
    }
    return url.toString();
}

const ParResponseSchema = z.looseObject({
    request_uri: z.string().min(1),
    expires_in: z.number().positive(),
});

/**
 * Pushed authorization request (RFC 9126) with private_key_jwt; returns
 * the `request_uri` for the redirect.
 */
export async function pushAuthorizationRequest(
    params: AuthorizationParams & {
        parEndpoint: string;
        client: OAuthClient;
        assertionAudience: string;
    },
): Promise<string> {
    const body = authorizationParams(params);
    body.set(
        "client_assertion_type",
        "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
    );
    body.set(
        "client_assertion",
        await clientAssertion(params.client, params.assertionAudience),
    );
    const response = await fetch(params.parEndpoint, {
        method: "POST",
        redirect: "error",
        signal: AbortSignal.timeout(TIMEOUT_MS),
        headers: { "content-type": "application/x-www-form-urlencoded" },
        body: body.toString(),
    });
    const raw = await readCapped(response, "PAR endpoint");
    if (response.status !== 201 && response.status !== 200) {
        throw new Error(`PAR endpoint answered ${response.status}`);
    }
    const parsed = ParResponseSchema.safeParse(parseJson(raw, "PAR endpoint"));
    if (!parsed.success) {
        throw new Error("PAR endpoint answered without request_uri");
    }
    return parsed.data.request_uri;
}

const TokenResponseSchema = z.looseObject({
    access_token: z.string().min(1),
    token_type: z.string(),
    expires_in: z.number().positive().optional(),
    id_token: z.string().optional(),
});

export interface AccessToken {
    accessToken: string;
    expiresAt: Date;
    dpopKey: DpopKey;
    /** Last DPoP nonce the resource server sent, reused for the next proof. */
    nonce?: string;
    /** ID token from the token response, until it is verified. */
    idToken?: string;
    /** Verified claims about the person who authorised. */
    holder?: Record<string, unknown>;
}

/**
 * Sends a request with a DPoP proof and retries once when the server asks
 * for a nonce (RFC 9449 clauses 8 and 9).
 */
export async function fetchWithDpop(
    url: string,
    init: {
        method: string;
        headers: Record<string, string>;
        /** Built per attempt, so one-time values (client assertion) are fresh. */
        body: () => Promise<string>;
    },
    key: DpopKey,
    options: { nonce?: string; accessToken?: string } = {},
): Promise<{ response: Response; nonce?: string }> {
    let nonce = options.nonce;
    for (let attempt = 0; attempt < 2; attempt++) {
        const proof = await dpopProof(key, init.method, url, {
            nonce,
            accessToken: options.accessToken,
        });
        const response = await fetch(url, {
            method: init.method,
            body: await init.body(),
            redirect: "error",
            signal: AbortSignal.timeout(TIMEOUT_MS),
            headers: { ...init.headers, DPoP: proof },
        });
        const next = response.headers.get("dpop-nonce") ?? undefined;
        if (
            attempt === 0 &&
            next &&
            next !== nonce &&
            (await asksForNonce(response))
        ) {
            nonce = next;
            await response.body?.cancel().catch(() => {});
            continue;
        }
        return { response, nonce: next ?? nonce };
    }
    throw new Error("unreachable");
}

async function asksForNonce(response: Response): Promise<boolean> {
    if (response.status === 401) {
        return /use_dpop_nonce/.test(
            response.headers.get("www-authenticate") ?? "",
        );
    }
    if (response.status === 400) {
        const body = await readCapped(
            response.clone(),
            "nonce probe",
            16 * 1024,
        )
            .then((raw) => parseJson(raw, "nonce probe"))
            .catch(() => undefined);
        return (
            (body as { error?: string } | undefined)?.error === "use_dpop_nonce"
        );
    }
    return false;
}

export async function exchangeCode(params: {
    tokenEndpoint: string;
    /** `aud` of the client assertion; the issuer identifier where known. */
    assertionAudience: string;
    client: OAuthClient;
    code: string;
    redirectUri: string;
    pkce: Pkce;
    now?: () => Date;
}): Promise<AccessToken> {
    const dpopKey = await createDpopKey();
    // A new client assertion (new jti) for each attempt: OpenID Connect
    // Core clause 9 allows each to be used once.
    const body = async () =>
        new URLSearchParams({
            grant_type: "authorization_code",
            code: params.code,
            redirect_uri: params.redirectUri,
            code_verifier: params.pkce.verifier,
            client_id: params.client.clientId,
            client_assertion_type:
                "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
            client_assertion: await clientAssertion(
                params.client,
                params.assertionAudience,
            ),
        }).toString();
    const { response } = await fetchWithDpop(
        params.tokenEndpoint,
        {
            method: "POST",
            headers: { "content-type": "application/x-www-form-urlencoded" },
            body,
        },
        dpopKey,
    );
    const raw = await readCapped(response, "token endpoint");
    if (!response.ok) {
        throw new Error(`token endpoint answered ${response.status}`);
    }
    const token = TokenResponseSchema.safeParse(
        parseJson(raw, "token endpoint"),
    );
    if (!token.success) {
        throw new Error("token endpoint answered an invalid token response");
    }
    if (token.data.token_type.toLowerCase() !== "dpop") {
        throw new Error(
            `token endpoint issued a ${token.data.token_type} token, expected DPoP`,
        );
    }
    const now = (params.now ?? (() => new Date()))();
    const lifetime = token.data.expires_in ?? 300;
    return {
        accessToken: token.data.access_token,
        expiresAt: new Date(now.getTime() + lifetime * 1000),
        dpopKey,
        idToken: token.data.id_token,
        // The token endpoint's nonce is not valid at the resource server
        // (RFC 9449 clause 9); resource nonces are learned on first use.
    };
}
