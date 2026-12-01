import { describe, expect, it } from "vitest";
import { type GatewayConfig, GatewayConfigSchema } from "../src/config.js";
import { builtInConnectors } from "../src/connectors/index.js";
import type { AttributeRequest } from "../src/contract.js";
import { MemoryEvidenceStore } from "../src/evidence.js";
import { Gateway } from "../src/gateway.js";

const pidSubject = {
    from: "credential",
    credentialId: "pid",
    claims: [["family_name"], ["birthdate"]],
} as const;

const request: AttributeRequest = {
    session: "s-1",
    reference: "case-7",
    credential_configuration_id: "residence",
    identity: { iss: "https://as.example", sub: "u-1", token_claims: {} },
    credentials: [
        {
            id: "pid",
            values: [{ family_name: "Mustermann", birthdate: "1964-08-12" }],
        },
    ],
};

function gateway(config: unknown) {
    const evidence = new MemoryEvidenceStore();
    const errors: string[] = [];
    const g = new Gateway({
        config: GatewayConfigSchema.parse(config),
        connectors: builtInConnectors,
        evidence,
        onSourceError: (id) => errors.push(id),
    });
    return { g, evidence, errors };
}

function mock(records: Record<string, unknown>, ageSeconds = 0) {
    return {
        connector: "mock",
        subject: pidSubject,
        options: { records, ageSeconds },
    };
}

const key = "Mustermann|1964-08-12";

describe("Gateway", () => {
    it("returns claims from the first permitted source and records evidence", async () => {
        const { g, evidence } = gateway({
            sources: {
                a: mock({ [key]: { address: { locality: "Köln" } } }),
            },
            credentials: {
                residence: {
                    claims: [{ path: ["address", "locality"], sources: ["a"] }],
                },
            },
        });
        const outcome = await g.resolve(request);
        expect(outcome).toEqual({
            kind: "claims",
            claims: { address: { locality: "Köln" } },
            sources: { "address.locality": "a" },
            verified: {},
        });
        expect(evidence.records).toHaveLength(1);
        expect(evidence.records[0]).toMatchObject({
            session: "s-1",
            reference: "case-7",
            sourceId: "a",
            found: true,
            claims: ["address.locality"],
        });
        expect(evidence.records[0]?.answerDigest).toMatch(/^[0-9a-f]{64}$/);
        expect(JSON.stringify(evidence.records)).not.toContain("Köln");
    });

    it("falls back to the next source when the first is stale", async () => {
        const { g } = gateway({
            sources: {
                old: mock({ [key]: { name: "old" } }, 7200),
                fresh: mock({ [key]: { name: "fresh" } }),
            },
            credentials: {
                residence: {
                    claims: [
                        {
                            path: ["name"],
                            sources: ["old", "fresh"],
                            maxAgeSeconds: 3600,
                        },
                    ],
                },
            },
        });
        expect(await g.resolve(request)).toMatchObject({
            kind: "claims",
            claims: { name: "fresh" },
        });
    });

    it("queries each source once per request", async () => {
        let calls = 0;
        const config: GatewayConfig = GatewayConfigSchema.parse({
            sources: { a: { connector: "count", subject: pidSubject } },
            credentials: {
                residence: {
                    claims: [
                        { path: ["x"], sources: ["a"] },
                        { path: ["y"], sources: ["a"] },
                    ],
                },
            },
        });
        const g = new Gateway({
            config,
            evidence: new MemoryEvidenceStore(),
            connectors: {
                count: () => ({
                    async query({ claims }) {
                        calls++;
                        expect(claims).toEqual([["x"], ["y"]]);
                        return {
                            found: true,
                            values: { '["x"]': 1, '["y"]': 2 },
                            retrievedAt: new Date(),
                        };
                    },
                }),
            },
        });
        expect(await g.resolve(request)).toMatchObject({
            claims: { x: 1, y: 2 },
        });
        expect(calls).toBe(1);
    });

    it("fails, defers or omits a missing claim as configured", async () => {
        const sources = { a: mock({}) };
        const claimsWith = (onMissing: string) => ({
            sources,
            credentials: {
                residence: {
                    deferInterval: 30,
                    claims: [{ path: ["x"], sources: ["a"], onMissing }],
                },
            },
        });
        expect(await gateway(claimsWith("fail")).g.resolve(request)).toEqual({
            kind: "failed",
            missing: ["x"],
        });
        expect(await gateway(claimsWith("defer")).g.resolve(request)).toEqual({
            kind: "deferred",
            interval: 30,
            pending: ["x"],
        });
        expect(await gateway(claimsWith("omit")).g.resolve(request)).toEqual({
            kind: "claims",
            claims: {},
            sources: {},
            verified: {},
        });
    });

    it("treats a missing PID as an unavailable source", async () => {
        const { g, errors } = gateway({
            sources: { a: mock({ [key]: { x: 1 } }) },
            credentials: {
                residence: { claims: [{ path: ["x"], sources: ["a"] }] },
            },
        });
        const outcome = await g.resolve({ ...request, credentials: [] });
        expect(outcome).toEqual({ kind: "failed", missing: ["x"] });
        expect(errors).toEqual(["a"]);
    });

    it("does not resolve inherited keys as records or credentials", async () => {
        const { g } = gateway({
            sources: {
                a: {
                    connector: "mock",
                    subject: { from: "identity.sub" },
                    options: { records: {} },
                },
            },
            credentials: {
                residence: { claims: [{ path: ["x"], sources: ["a"] }] },
            },
        });
        const proto = {
            ...request,
            identity: { ...request.identity, sub: "constructor" },
        };
        expect(await g.resolve(proto)).toEqual({
            kind: "failed",
            missing: ["x"],
        });
        expect(
            await g.resolve({
                ...request,
                credential_configuration_id: "toString",
            }),
        ).toEqual({ kind: "unknown_credential" });
    });

    it("rejects a configuration naming an unknown source", () => {
        expect(() =>
            GatewayConfigSchema.parse({
                sources: {},
                credentials: {
                    residence: { claims: [{ path: ["x"], sources: ["nope"] }] },
                },
            }),
        ).toThrow(/unknown source/);
    });
});
