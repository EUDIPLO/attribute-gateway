import { readFile } from "node:fs/promises";
import { describe, expect, it } from "vitest";
import { GatewayConfigSchema } from "../src/config.js";
import { builtInConnectors } from "../src/connectors/index.js";
import { MemoryEvidenceStore } from "../src/evidence.js";
import { Gateway } from "../src/gateway.js";
import { createServer } from "../src/server.js";

const config = GatewayConfigSchema.parse(
    JSON.parse(await readFile("config/gateway.example.json", "utf8")),
);

function app(apiKey: string | undefined = "secret") {
    return createServer({
        gateway: new Gateway({
            config,
            connectors: builtInConnectors,
            evidence: new MemoryEvidenceStore(),
        }),
        apiKey,
        apiKeyHeader: "x-api-key",
    });
}

const erika = {
    id: "pid",
    values: [
        {
            family_name: "Mustermann",
            given_name: "Erika",
            birthdate: "1964-08-12",
        },
    ],
};

function post(body: unknown, key = "secret") {
    return app().request("/claims", {
        method: "POST",
        headers: { "content-type": "application/json", "x-api-key": key },
        body: JSON.stringify(body),
    });
}

const base = {
    session: "s-1",
    identity: { iss: "https://as.example", sub: "u-1", token_claims: {} },
    credentials: [erika],
};

describe("POST /claims", () => {
    it("answers claims under the credential configuration ID", async () => {
        const res = await post({
            ...base,
            credential_configuration_id: "residence",
        });
        expect(res.status).toBe(200);
        expect(await res.json()).toEqual({
            residence: {
                address: {
                    street_address: "Heidestraße 17",
                    locality: "Köln",
                    postal_code: "51147",
                },
            },
        });
    });

    it("answers deferred with the configured interval", async () => {
        const res = await post({
            ...base,
            credentials: [
                {
                    id: "pid",
                    values: [{ ...erika.values[0], given_name: "X" }],
                },
            ],
            credential_configuration_id: "diploma",
        });
        expect(await res.json()).toEqual({ deferred: true, interval: 60 });
    });

    it("fails the request when a required claim is unavailable", async () => {
        const res = await post({
            ...base,
            credentials: [],
            credential_configuration_id: "residence",
        });
        expect(res.status).toBe(422);
    });

    it("answers 404 for an unmapped credential configuration", async () => {
        const res = await post({ ...base, credential_configuration_id: "x" });
        expect(res.status).toBe(404);
    });

    it("refuses a wrong API key and an invalid body", async () => {
        expect(
            (
                await post(
                    { ...base, credential_configuration_id: "residence" },
                    "nope",
                )
            ).status,
        ).toBe(401);
        expect((await post({ session: "s-1" })).status).toBe(400);
    });
});
