/**
 * Dynamic client registration at an ASIP's authorization server with a
 * software statement sealed with the (Q)TSP's certificate, ETSI TS 119 478
 * clause 6.1.3.2 and IETF RFC 7591 clause 3.1.1.
 */
import { randomUUID } from "node:crypto";
import { type JWK, SignJWT } from "jose";
import { z } from "zod";
import { parseJson, readCapped } from "../http.js";
import type { OAuthClient } from "./oauth.js";

export interface RegistrationInput {
    registrationEndpoint: string;
    redirectUri: string;
    scope: string;
    /** URI of the (Q)TSP in the national register of relying parties. */
    registryUri: string;
    /** `iss` of the software statement: the party that seals it (RFC 7591 clause 2.3). */
    issuer: string;
    /** Key and certificate chain (x5c) that seal the software statement. */
    sealingKey: Omit<OAuthClient, "clientId">;
    /** Public key the gateway will use for private_key_jwt. */
    clientPublicJwk: JWK;
}

const RegistrationResponseSchema = z.looseObject({
    client_id: z.string().min(1),
});

export async function buildRegistrationRequest(
    input: RegistrationInput,
): Promise<Record<string, unknown>> {
    if (!input.sealingKey.x5c?.length) {
        throw new Error(
            "the software statement needs the certificate chain (x5c) of the sealing key",
        );
    }
    const metadata = {
        redirect_uris: [input.redirectUri],
        grant_types: ["authorization_code"],
        response_types: ["code"],
        token_endpoint_auth_method: "private_key_jwt",
        dpop_bound_access_tokens: true,
        scope: input.scope,
        jwks: { keys: [input.clientPublicJwk] },
    };
    const softwareStatement = await new SignJWT({
        ...metadata,
        registryURI: input.registryUri,
        jti: randomUUID(),
    })
        .setProtectedHeader({
            alg: input.sealingKey.alg,
            x5c: input.sealingKey.x5c,
            ...(input.sealingKey.kid ? { kid: input.sealingKey.kid } : {}),
        })
        .setIssuer(input.issuer)
        .setIssuedAt()
        .sign(input.sealingKey.key);
    return { ...metadata, software_statement: softwareStatement };
}

export async function register(
    input: RegistrationInput,
): Promise<{ clientId: string; response: Record<string, unknown> }> {
    const body = await buildRegistrationRequest(input);
    const response = await fetch(input.registrationEndpoint, {
        method: "POST",
        redirect: "error",
        signal: AbortSignal.timeout(10_000),
        headers: { "content-type": "application/json" },
        body: JSON.stringify(body),
    });
    const raw = await readCapped(response, "registration endpoint");
    if (!response.ok) {
        throw new Error(
            `registration endpoint answered ${response.status}: ${raw.slice(0, 500)}`,
        );
    }
    const parsed = RegistrationResponseSchema.safeParse(
        parseJson(raw, "registration endpoint"),
    );
    if (!parsed.success) {
        throw new Error("registration endpoint answered without client_id");
    }
    return { clientId: parsed.data.client_id, response: parsed.data };
}
