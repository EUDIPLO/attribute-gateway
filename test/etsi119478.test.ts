/**
 * End-to-end test of the etsi-119478 connector against a fake authentic
 * source interface provider that checks PKCE, private_key_jwt and DPoP.
 */
import { createHash, randomUUID } from "node:crypto";
import { mkdtemp, writeFile } from "node:fs/promises";
import { createServer, type Server } from "node:http";
import type { AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
    calculateJwkThumbprint,
    exportJWK,
    generateKeyPair,
    type JWK,
    jwtVerify,
    SignJWT,
} from "jose";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { GatewayConfigSchema } from "../src/config.js";
import { builtInConnectors } from "../src/connectors/index.js";
import { VerificationResult } from "../src/etsi119478/types.js";
import { MemoryEvidenceStore } from "../src/evidence.js";
import { Gateway } from "../src/gateway.js";
import { createServer as createGatewayServer } from "../src/server.js";

const CLIENT_ID = "gateway-client";
const ADDRESS = "urn:eu:attributes:address:1";
const BIRTH_PLACE = "urn:eu:attributes:place_of_birth:1";
const BARE_MATCH = "urn:eu:attributes:bare_match:1";

let asip: Server;
let base: string;
let clientJwk: JWK;
const issuedCodes = new Map<string, { challenge: string; nonce: string }>();
const parRequests = new Map<string, URLSearchParams>(); // request_uri -> params
const tokens = new Map<string, string>(); // access token -> DPoP jkt
const seen = { tokenNonceRetry: false, verifyBodies: [] as unknown[] };
const usedJti = new Set<string>();
/** Who signs in at the authentic source's authorization server. */
let authorisingPerson = { family_name: "Mustermann", birth_date: "1964-08-12" };
let asKey: Awaited<ReturnType<typeof generateKeyPair>>;

function readBody(req: import("node:http").IncomingMessage): Promise<string> {
    return new Promise((resolve) => {
        let data = "";
        req.on("data", (c) => {
            data += c;
        });
        req.on("end", () => resolve(data));
    });
}

async function checkDpop(
    proof: string | undefined,
    method: string,
    url: string,
    accessToken?: string,
): Promise<string> {
    if (!proof) throw new Error("no DPoP");
    const header = JSON.parse(
        Buffer.from(proof.split(".")[0] ?? "", "base64url").toString(),
    );
    const { payload } = await jwtVerify(proof, header.jwk, {
        typ: "dpop+jwt",
    });
    if (payload.htm !== method || payload.htu !== url) throw new Error("htu");
    if (accessToken) {
        const ath = createHash("sha256")
            .update(accessToken)
            .digest("base64url");
        if (payload.ath !== ath) throw new Error("ath");
    }
    return calculateJwkThumbprint(header.jwk);
}

beforeAll(async () => {
    asKey = await generateKeyPair("ES256");
    const client = await generateKeyPair("ES256", { extractable: true });
    clientJwk = { ...(await exportJWK(client.privateKey)), kid: "k1" };
    const clientPublic = await exportJWK(client.publicKey);

    asip = createServer(async (req, res) => {
        const url = `${base}${req.url?.split("?")[0]}`;
        const send = (status: number, body: unknown, headers = {}) => {
            res.writeHead(status, {
                "content-type": "application/json",
                ...headers,
            });
            res.end(JSON.stringify(body));
        };
        try {
            if (req.url === "/jwks") {
                return send(200, {
                    keys: [
                        {
                            ...(await exportJWK(asKey.publicKey)),
                            kid: "as-1",
                            alg: "ES256",
                        },
                    ],
                });
            }
            if (req.url === "/par") {
                const form = new URLSearchParams(await readBody(req));
                await jwtVerify(
                    form.get("client_assertion") ?? "",
                    clientPublic,
                    { issuer: CLIENT_ID, subject: CLIENT_ID, audience: base },
                );
                const requestUri = `urn:ietf:params:oauth:request_uri:${randomUUID()}`;
                parRequests.set(requestUri, form);
                return send(201, { request_uri: requestUri, expires_in: 60 });
            }
            if (req.url?.startsWith("/token")) {
                const form = new URLSearchParams(await readBody(req));
                const proof = req.headers.dpop as string | undefined;
                const header = JSON.parse(
                    Buffer.from(
                        (proof ?? "").split(".")[1] ?? "",
                        "base64url",
                    ).toString() || "{}",
                );
                // Authenticate the client first and record its jti, as
                // strict servers do, then ask for a DPoP nonce.
                const { payload } = await jwtVerify(
                    form.get("client_assertion") ?? "",
                    clientPublic,
                    { issuer: CLIENT_ID, subject: CLIENT_ID, audience: base },
                );
                const jti = String(payload.jti);
                if (usedJti.has(jti)) {
                    return send(400, { error: "invalid_client" });
                }
                usedJti.add(jti);
                if (header.nonce !== "as-nonce") {
                    seen.tokenNonceRetry = true;
                    return send(
                        400,
                        { error: "use_dpop_nonce" },
                        { "DPoP-Nonce": "as-nonce" },
                    );
                }
                const jkt = await checkDpop(proof, "POST", url);
                const issued = issuedCodes.get(form.get("code") ?? "");
                const challenge = issued?.challenge;
                const verifier = form.get("code_verifier") ?? "";
                if (
                    challenge !==
                    createHash("sha256").update(verifier).digest("base64url")
                ) {
                    return send(400, { error: "invalid_grant" });
                }
                // Opaque access token: the gateway must not need to read it.
                const token = randomUUID();
                tokens.set(token, jkt);
                const idToken = await new SignJWT({
                    family_name: authorisingPerson.family_name,
                    birthdate: authorisingPerson.birth_date,
                    nonce: issued?.nonce,
                })
                    .setProtectedHeader({ alg: "ES256", kid: "as-1" })
                    .setIssuer(base)
                    .setAudience(CLIENT_ID)
                    .setSubject("person-1")
                    .setIssuedAt()
                    .setExpirationTime("5m")
                    .sign(asKey.privateKey);
                return send(200, {
                    access_token: token,
                    token_type: "DPoP",
                    expires_in: 300,
                    id_token: idToken,
                });
            }
            const auth = req.headers.authorization ?? "";
            const token = auth.replace(/^DPoP /, "");
            const jkt = tokens.get(token);
            if (!auth.startsWith("DPoP ") || !jkt) {
                return send(401, { title: "Unauthorized", status: 401 });
            }
            const rsProof = JSON.parse(
                Buffer.from(
                    String(req.headers.dpop ?? "").split(".")[1] ?? "",
                    "base64url",
                ).toString() || "{}",
            );
            if (rsProof.nonce !== "rs-nonce") {
                return send(
                    401,
                    { title: "nonce", status: 401 },
                    {
                        "DPoP-Nonce": "rs-nonce",
                        "WWW-Authenticate": 'DPoP error="use_dpop_nonce"',
                    },
                );
            }
            if (
                (await checkDpop(
                    req.headers.dpop as string,
                    "POST",
                    url,
                    token,
                )) !== jkt
            ) {
                return send(401, { title: "wrong key", status: 401 });
            }
            const body = JSON.parse(await readBody(req));
            const provider = { legalName: "Register Provider" };
            if (req.url === "/verify") {
                seen.verifyBodies.push(body);
                return send(200, {
                    provider,
                    authenticSource: { legalName: "Population Register" },
                    attributeVerificationResults: body.attributes.map(
                        (a: { attributeIdentifier: string }) =>
                            a.attributeIdentifier === ADDRESS
                                ? {
                                      attributeIdentifier: ADDRESS,
                                      attributeVerificationResult:
                                          VerificationResult.MatchWithVariation,
                                      attributeValue: {
                                          locality: "Köln",
                                          street: "Heidestraße 17",
                                      },
                                  }
                                : a.attributeIdentifier === BARE_MATCH
                                  ? {
                                        // Non-conformant: Match without
                                        // attributeValue.
                                        attributeIdentifier: BARE_MATCH,
                                        attributeVerificationResult:
                                            VerificationResult.Match,
                                    }
                                  : {
                                        attributeIdentifier:
                                            a.attributeIdentifier,
                                        attributeVerificationResult:
                                            VerificationResult.NoMatch,
                                    },
                    ),
                });
            }
            if (req.url === "/retrieve") {
                return send(200, {
                    provider,
                    attributes: body.attributeIdentifiers.map(
                        (a: { attributeIdentifier: string }) => ({
                            attributeIdentifier: a.attributeIdentifier,
                            attributeValue: { place: "Berlin" },
                        }),
                    ),
                });
            }
            send(404, {});
        } catch (error) {
            send(400, { error: String(error) });
        }
    });
    await new Promise<void>((resolve) => asip.listen(0, resolve));
    base = `http://127.0.0.1:${(asip.address() as AddressInfo).port}`;
});

afterAll(() => new Promise<void>((resolve) => asip.close(() => resolve())));

async function setup(verifyRules: Record<string, unknown>[], usePar = false) {
    const dir = await mkdtemp(join(tmpdir(), "agw-"));
    const keyFile = join(dir, "client.jwk");
    await writeFile(keyFile, JSON.stringify(clientJwk));
    const config = GatewayConfigSchema.parse({
        sources: {
            user: {
                connector: "mock",
                options: {
                    records: {
                        "u-1": {
                            address: {
                                locality: "Koeln",
                                street: "Heidestr. 17",
                            },
                            nationality: { country: "DE" },
                        },
                    },
                },
            },
            register: {
                connector: "etsi-119478",
                options: {
                    issuer: base,
                    jwksUri: `${base}/jwks`,
                    ...(usePar
                        ? { pushedAuthorizationRequestEndpoint: `${base}/par` }
                        : {}),
                    authorizationEndpoint: `${base}/authorize`,
                    tokenEndpoint: `${base}/token`,
                    verifyEndpoint: `${base}/verify`,
                    retrieveEndpoint: `${base}/retrieve`,
                    clientId: CLIENT_ID,
                    clientKeyFile: keyFile,
                    returnToOrigins: ["https://issuer.example"],
                    allowHttp: true,
                    holderBinding: {
                        credentialId: "pid",
                        claims: [
                            {
                                token: ["family_name"],
                                presented: ["family_name"],
                            },
                            { token: ["birthdate"], presented: ["birthdate"] },
                        ],
                    },
                    attributes: [
                        {
                            path: ["place_of_birth"],
                            attributeIdentifier: BIRTH_PLACE,
                        },
                    ],
                },
            },
        },
        credentials: { residence: { claims: verifyRules } },
    });
    const evidence = new MemoryEvidenceStore();
    const gateway = new Gateway({
        config,
        connectors: builtInConnectors,
        evidence,
        runtime: { callbackUrl: "https://gw.example/callback" },
    });
    const app = createGatewayServer({
        gateway,
        apiKey: "secret",
        apiKeyHeader: "x-api-key",
        publicUrl: "https://gw.example",
    });
    return { app, evidence };
}

const json = { "content-type": "application/json", "x-api-key": "secret" };

async function authorise(
    app: Awaited<ReturnType<typeof setup>>["app"],
    iss?: string,
) {
    const link = await app.request("/authorizations", {
        method: "POST",
        headers: json,
        body: JSON.stringify({
            session: "s-1",
            source: "register",
            returnTo: "https://issuer.example/done?x=1",
        }),
    });
    expect(link.status).toBe(201);
    const { url } = (await link.json()) as { url: string };
    expect(url).toMatch(/^https:\/\/gw\.example\/authorize\//);

    const start = await app.request(new URL(url).pathname);
    expect(start.status).toBe(302);
    const setCookie = start.headers.get("set-cookie") ?? "";
    expect(setCookie).toMatch(/HttpOnly/);
    expect(setCookie).toMatch(/Secure/);
    expect(setCookie).toMatch(/SameSite=Lax/);
    const cookie = setCookie.split(";")[0] ?? "";
    const location = new URL(start.headers.get("location") ?? "");
    expect(location.origin + location.pathname).toBe(`${base}/authorize`);
    const pushed = parRequests.get(
        location.searchParams.get("request_uri") ?? "",
    );
    const redirect = { searchParams: pushed ?? location.searchParams };
    if (pushed) expect(location.searchParams.get("client_id")).toBe(CLIENT_ID);
    expect(redirect.searchParams.get("scope")).toMatch(/\bopenid\b/);
    expect(redirect.searchParams.get("code_challenge_method")).toBe("S256");
    expect(redirect.searchParams.get("redirect_uri")).toBe(
        "https://gw.example/callback",
    );
    // The link works once.
    expect((await app.request(new URL(url).pathname)).status).toBe(404);

    const code = randomUUID();
    issuedCodes.set(code, {
        challenge: redirect.searchParams.get("code_challenge") ?? "",
        nonce: redirect.searchParams.get("nonce") ?? "",
    });
    const state = redirect.searchParams.get("state") ?? "";
    // A callback from another browser (no or wrong cookie) is refused and
    // does not consume the state.
    expect(
        (await app.request(`/callback?code=${code}&state=${state}`)).status,
    ).toBe(400);
    expect(
        (
            await app.request(`/callback?code=${code}&state=${state}`, {
                headers: { cookie: "agw_authorization=forged" },
            })
        ).status,
    ).toBe(400);
    const back = await app.request(
        `/callback?code=${code}&state=${state}${iss ? `&iss=${encodeURIComponent(iss)}` : ""}`,
        { headers: { cookie } },
    );
    expect(back.status).toBe(302);
    expect(back.headers.get("location")).toBe(
        "https://issuer.example/done?x=1&authorization=done",
    );
    // The state works once.
    expect(
        (
            await app.request(`/callback?code=${code}&state=${state}`, {
                headers: { cookie },
            })
        ).status,
    ).toBe(400);
}

function claimsRequest() {
    return {
        method: "POST",
        headers: json,
        body: JSON.stringify({
            session: "s-1",
            credential_configuration_id: "residence",
            identity: {
                iss: "https://as.example",
                sub: "u-1",
                token_claims: {},
            },
            credentials: [
                {
                    id: "pid",
                    values: [
                        // Differs only in case and spaces from the ID token.
                        { family_name: "MUSTERMANN ", birthdate: "1964-08-12" },
                    ],
                },
            ],
        }),
    };
}

describe("etsi-119478 connector", () => {
    it("verifies values after the person authorised, with PKCE, private_key_jwt and DPoP", async () => {
        const { app, evidence } = await setup([
            {
                path: ["address"],
                sources: ["user"],
                verify: { source: "register", attributeIdentifier: ADDRESS },
            },
            { path: ["place_of_birth"], sources: ["register"] },
        ]);
        await authorise(app);
        expect(seen.tokenNonceRetry).toBe(true);

        const res = await app.request("/claims", claimsRequest());
        expect(res.status).toBe(200);
        expect(await res.json()).toEqual({
            residence: {
                // MatchWithVariation: the authentic source's value is issued.
                address: { locality: "Köln", street: "Heidestraße 17" },
                place_of_birth: { place: "Berlin" },
            },
        });
        expect(seen.verifyBodies.at(-1)).toEqual({
            attributes: [
                {
                    attributeIdentifier: ADDRESS,
                    attributeValue: {
                        locality: "Koeln",
                        street: "Heidestr. 17",
                    },
                },
            ],
        });
        const verifyRecord = evidence.records.find(
            (r) => r.operation === "verify",
        );
        expect(verifyRecord).toMatchObject({
            sourceId: "register",
            claims: ["address"],
            results: { address: VerificationResult.MatchWithVariation },
            attestedBy: {
                provider: "Register Provider",
                authenticSource: "Population Register",
            },
        });
        expect(JSON.stringify(evidence.records)).not.toContain("Heidestr");
    });

    it("fails or defers a claim the authentic source does not confirm", async () => {
        const rule = (onUnverified: string) => [
            {
                path: ["nationality"],
                sources: ["user"],
                verify: {
                    source: "register",
                    attributeIdentifier: "urn:eu:attributes:nationality:1",
                    onUnverified,
                },
            },
        ];
        const failing = await setup(rule("fail"));
        await authorise(failing.app);
        expect(
            (await failing.app.request("/claims", claimsRequest())).status,
        ).toBe(422);

        const deferring = await setup(rule("defer"));
        await authorise(deferring.app);
        expect(
            await (
                await deferring.app.request("/claims", claimsRequest())
            ).json(),
        ).toEqual({ deferred: true });
    });

    it("uses pushed authorization requests when configured", async () => {
        const { app } = await setup(
            [{ path: ["place_of_birth"], sources: ["register"] }],
            true,
        );
        await authorise(app, base);
        expect(
            await (await app.request("/claims", claimsRequest())).json(),
        ).toEqual({ residence: { place_of_birth: { place: "Berlin" } } });
    });

    it("refuses a callback whose iss is another authorization server", async () => {
        const { app } = await setup([
            { path: ["place_of_birth"], sources: ["register"] },
        ]);
        await expect(
            authorise(app, "https://other-as.example"),
        ).rejects.toThrow();
    });

    it("does not use an authorization by someone other than the wallet holder", async () => {
        // The attacker forwards their link; the victim signs in.
        authorisingPerson = { family_name: "Opfer", birth_date: "1990-01-01" };
        try {
            const { app, evidence } = await setup([
                { path: ["place_of_birth"], sources: ["register"] },
            ]);
            await authorise(app);
            expect((await app.request("/claims", claimsRequest())).status).toBe(
                422,
            );
            expect(evidence.records).toHaveLength(0);
        } finally {
            authorisingPerson = {
                family_name: "Mustermann",
                birth_date: "1964-08-12",
            };
        }
    });

    it("requires a holder binding choice for etsi-119478 sources", async () => {
        const { etsi119478Connector } = await import(
            "../src/etsi119478/connector.js"
        );
        expect(() =>
            etsi119478Connector(
                "r",
                {
                    authorizationEndpoint: "https://as.example/a",
                    tokenEndpoint: "https://as.example/t",
                    verifyEndpoint: "https://rs.example/verify",
                    issuer: "https://as.example",
                    clientId: "c",
                    clientKeyFile: "k",
                    returnToOrigins: ["https://issuer.example"],
                },
                {} as never,
            ),
        ).toThrow(/holderBinding/);
    });

    it("does not take a Match without attributeValue as verified", async () => {
        const { app } = await setup([
            {
                path: ["nationality"],
                sources: ["user"],
                verify: { source: "register", attributeIdentifier: BARE_MATCH },
            },
        ]);
        await authorise(app);
        expect((await app.request("/claims", claimsRequest())).status).toBe(
            422,
        );
    });

    it("rejects attribute identifiers that are not URIs", () => {
        expect(() =>
            GatewayConfigSchema.parse({
                sources: {
                    m: { connector: "mock", options: { records: {} } },
                    r: { connector: "etsi-119478", options: {} },
                },
                credentials: {
                    c: {
                        claims: [
                            {
                                path: ["x"],
                                sources: ["m"],
                                verify: {
                                    source: "r",
                                    attributeIdentifier: "address",
                                },
                            },
                        ],
                    },
                },
            }),
        ).toThrow(/must be a URI/);
    });

    it("does not verify without an authorization for the session", async () => {
        const { app, evidence } = await setup([
            {
                path: ["address"],
                sources: ["user"],
                verify: { source: "register", attributeIdentifier: ADDRESS },
            },
        ]);
        expect((await app.request("/claims", claimsRequest())).status).toBe(
            422,
        );
        expect(
            evidence.records.find((r) => r.operation === "verify"),
        ).toMatchObject({
            found: false,
            error: expect.stringMatching(/no authorization/),
        });
    });

    it("refuses authorization links without the API key or to other origins", async () => {
        const { app } = await setup([
            { path: ["place_of_birth"], sources: ["register"] },
        ]);
        const body = (returnTo: string) =>
            JSON.stringify({ session: "s-1", source: "register", returnTo });
        expect(
            (
                await app.request("/authorizations", {
                    method: "POST",
                    headers: { "content-type": "application/json" },
                    body: body("https://issuer.example/x"),
                })
            ).status,
        ).toBe(401);
        expect(
            (
                await app.request("/authorizations", {
                    method: "POST",
                    headers: json,
                    body: body("https://evil.example/x"),
                })
            ).status,
        ).toBe(400);
        expect(
            (
                await app.request("/authorizations", {
                    method: "POST",
                    headers: json,
                    body: JSON.stringify({
                        session: "s-1",
                        source: "user",
                        returnTo: "https://issuer.example/x",
                    }),
                })
            ).status,
        ).toBe(404);
    });

    it("rejects two claims verifying the same attribute at one source", () => {
        expect(() =>
            GatewayConfigSchema.parse({
                sources: {
                    m: { connector: "mock", options: { records: {} } },
                    r: {
                        connector: "etsi-119478",
                        options: {},
                    },
                },
                credentials: {
                    c: {
                        claims: ["a", "b"].map((name) => ({
                            path: [name],
                            sources: ["m"],
                            verify: {
                                source: "r",
                                attributeIdentifier: "urn:x",
                            },
                        })),
                    },
                },
            }),
        ).toThrow(/by another claim/);
    });

    it("rejects a verify rule that names a non-etsi source", () => {
        expect(() =>
            GatewayConfigSchema.parse({
                sources: { m: { connector: "mock", options: { records: {} } } },
                credentials: {
                    c: {
                        claims: [
                            {
                                path: ["x"],
                                sources: ["m"],
                                verify: {
                                    source: "m",
                                    attributeIdentifier: "urn:x",
                                },
                            },
                        ],
                    },
                },
            }),
        ).toThrow(/not an etsi-119478 source/);
    });
});

describe("client registration", () => {
    it("sends RFC 7591 metadata with a software statement sealed with x5c", async () => {
        const { buildRegistrationRequest } = await import(
            "../src/etsi119478/registration.js"
        );
        const seal = await generateKeyPair("ES256");
        const client = await generateKeyPair("ES256");
        const clientPublicJwk = await exportJWK(client.publicKey);
        const body = await buildRegistrationRequest({
            registrationEndpoint: "https://as.example/register",
            redirectUri: "https://gw.example/callback",
            scope: "verify",
            registryUri: "https://register.example/rp/1",
            issuer: "https://issuer.example",
            sealingKey: { key: seal.privateKey, alg: "ES256", x5c: ["MIIB"] },
            clientPublicJwk,
        });
        expect(body).toMatchObject({
            redirect_uris: ["https://gw.example/callback"],
            token_endpoint_auth_method: "private_key_jwt",
            dpop_bound_access_tokens: true,
            jwks: { keys: [clientPublicJwk] },
        });
        const { payload, protectedHeader } = await jwtVerify(
            body.software_statement as string,
            seal.publicKey,
        );
        expect(protectedHeader.x5c).toEqual(["MIIB"]);
        expect(payload.registryURI).toBe("https://register.example/rp/1");
        expect(payload.iss).toBe("https://issuer.example");
        expect(JSON.stringify(body)).not.toContain('"d"');
    });

    it("refuses to seal without a certificate chain", async () => {
        const { buildRegistrationRequest } = await import(
            "../src/etsi119478/registration.js"
        );
        const seal = await generateKeyPair("ES256");
        await expect(
            buildRegistrationRequest({
                registrationEndpoint: "https://as.example/register",
                redirectUri: "https://gw.example/callback",
                scope: "verify",
                registryUri: "https://register.example/rp/1",
                issuer: "https://issuer.example",
                sealingKey: { key: seal.privateKey, alg: "ES256" },
                clientPublicJwk: {},
            }),
        ).rejects.toThrow(/x5c/);
    });
});
