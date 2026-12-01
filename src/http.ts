/** Outbound HTTP helpers shared by connectors. */

export const MAX_RESPONSE_BYTES = 1024 * 1024;

/** Reads a response body as text, refusing more than `limit` bytes. */
export async function readCapped(
    response: Response,
    what: string,
    limit = MAX_RESPONSE_BYTES,
): Promise<string> {
    const tooLarge = () => new Error(`${what} answer too large`);
    if (Number(response.headers.get("content-length")) > limit) {
        throw tooLarge();
    }
    const chunks: Uint8Array[] = [];
    let size = 0;
    for await (const chunk of response.body ?? []) {
        size += chunk.byteLength;
        if (size > limit) throw tooLarge();
        chunks.push(chunk);
    }
    return Buffer.concat(chunks).toString("utf8");
}

/** Parses JSON, naming the source in the error. */
export function parseJson(raw: string, what: string): unknown {
    try {
        return JSON.parse(raw);
    } catch {
        throw new Error(`${what} answered a body that is not JSON`);
    }
}
