/**
 * Registers the gateway as a client at an authentic source interface
 * provider's authorization server (ETSI TS 119 478 clause 6.1.3.2).
 *
 *   node dist/register.js \
 *     --registration-endpoint https://as.example/register \
 *     --redirect-uri https://gateway.example/callback \
 *     --registry-uri https://register.example/rp/123 \
 *     --issuer https://issuer.example \
 *     --sealing-key seal.jwk --sealing-chain seal-chain.pem \
 *     --client-key client.jwk [--scope "verify retrieve"]
 *
 * Prints the client_id to put into the source's `clientId`.
 */
import { readFile } from "node:fs/promises";
import { parseArgs } from "node:util";
import { exportJWK, importJWK, type JWK } from "jose";
import { register } from "./etsi119478/registration.js";

const { values } = parseArgs({
    options: {
        "registration-endpoint": { type: "string" },
        "redirect-uri": { type: "string" },
        "registry-uri": { type: "string" },
        issuer: { type: "string" },
        "sealing-key": { type: "string" },
        "sealing-chain": { type: "string" },
        "sealing-alg": { type: "string", default: "ES256" },
        "client-key": { type: "string" },
        "client-alg": { type: "string", default: "ES256" },
        scope: { type: "string", default: "verify retrieve" },
    },
});

function required(name: keyof typeof values): string {
    const value = values[name];
    if (typeof value !== "string" || value === "") {
        console.error(`--${name} is required`);
        process.exit(2);
    }
    return value;
}

const sealingJwk = JSON.parse(
    await readFile(required("sealing-key"), "utf8"),
) as JWK;
const sealingAlg = required("sealing-alg");
const sealingKey = await importJWK(sealingJwk, sealingAlg);
if (sealingKey instanceof Uint8Array) {
    throw new Error("sealing key is not asymmetric");
}
const chain = await readFile(required("sealing-chain"), "utf8");
const x5c = [
    ...chain.matchAll(
        /-----BEGIN CERTIFICATE-----([\s\S]+?)-----END CERTIFICATE-----/g,
    ),
].map((m) => (m[1] ?? "").replace(/\s+/g, ""));

const clientJwk = JSON.parse(
    await readFile(required("client-key"), "utf8"),
) as JWK;
const clientKey = await importJWK(clientJwk, required("client-alg"));
if (clientKey instanceof Uint8Array) {
    throw new Error("client key is not asymmetric");
}
// Only the public part is registered.
const {
    d: _d,
    p: _p,
    q: _q,
    dp: _dp,
    dq: _dq,
    qi: _qi,
    key_ops: _keyOps,
    ...publicJwk
} = clientJwk;
const clientPublicJwk = publicJwk.kty ? publicJwk : await exportJWK(clientKey);

const { clientId, response } = await register({
    registrationEndpoint: required("registration-endpoint"),
    redirectUri: required("redirect-uri"),
    registryUri: required("registry-uri"),
    issuer: required("issuer"),
    scope: required("scope"),
    sealingKey: { key: sealingKey, alg: sealingAlg, x5c, kid: sealingJwk.kid },
    clientPublicJwk: {
        ...clientPublicJwk,
        alg: required("client-alg"),
        use: "sig",
    },
});
// RFC 7591 clause 3.2.1 lets the server replace metadata; the gateway
// needs these two as requested.
for (const [field, expected] of [
    ["token_endpoint_auth_method", "private_key_jwt"],
    ["dpop_bound_access_tokens", true],
] as const) {
    if (field in response && response[field] !== expected) {
        console.error(
            `warning: the server registered ${field}=${JSON.stringify(response[field])}, the gateway needs ${JSON.stringify(expected)}`,
        );
    }
}
console.log(JSON.stringify({ clientId, response }, null, 2));
