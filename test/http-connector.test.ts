import { createServer, type Server } from "node:http";
import type { AddressInfo } from "node:net";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { pathKey } from "../src/claims.js";
import { httpConnector } from "../src/connectors/http.js";

let server: Server;
let url: string;
let answer: (path: string) => { status: number; body: string };

beforeAll(async () => {
    server = createServer((req, res) => {
        const { status, body } = answer(req.url ?? "/");
        res.writeHead(status, { "content-type": "application/json" });
        res.end(body);
    });
    await new Promise<void>((resolve) => server.listen(0, resolve));
    url = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
});

afterAll(() => new Promise<void>((resolve) => server.close(() => resolve())));

const query = {
    subject: { sub: "u-1" },
    claims: [["name"], ["age"]],
    session: "s-1",
};

describe("http connector", () => {
    it("refuses plain HTTP unless allowed", () => {
        expect(() => httpConnector("s", { url })).toThrow(/https/);
    });

    it("returns only requested claims", async () => {
        answer = () => ({
            status: 200,
            body: JSON.stringify({
                found: true,
                retrieved_at: "2026-12-01T10:00:00Z",
                values: [
                    { path: ["name"], value: "Erika" },
                    { path: ["other"], value: "x" },
                ],
            }),
        });
        const result = await httpConnector("s", {
            url,
            allowHttp: true,
        }).query(query);
        expect(result.values).toEqual({ [pathKey(["name"])]: "Erika" });
        expect(result.retrievedAt.toISOString()).toBe(
            "2026-12-01T10:00:00.000Z",
        );
    });

    it("rejects error statuses, invalid bodies and oversized answers", async () => {
        const connector = httpConnector("s", { url, allowHttp: true });
        answer = () => ({ status: 500, body: "{}" });
        await expect(connector.query(query)).rejects.toThrow(/500/);
        answer = () => ({ status: 200, body: '{"found":true}' });
        await expect(connector.query(query)).rejects.toThrow(/invalid body/);
        answer = () => ({ status: 200, body: "x".repeat(1024 * 1024 + 1) });
        await expect(connector.query(query)).rejects.toThrow(/too large/);
    });
});
