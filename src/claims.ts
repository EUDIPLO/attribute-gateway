/** Reading and writing claims by path. */

export type ClaimPath = readonly string[];

export function pathKey(path: ClaimPath): string {
    return JSON.stringify(path);
}

export function getClaim(
    values: Record<string, unknown>,
    path: ClaimPath,
): unknown {
    let current: unknown = values;
    for (const segment of path) {
        if (
            current === null ||
            typeof current !== "object" ||
            !Object.hasOwn(current, segment)
        ) {
            return undefined;
        }
        current = (current as Record<string, unknown>)[segment];
    }
    return current;
}

const FORBIDDEN = new Set(["__proto__", "prototype", "constructor"]);

export function setClaim(
    target: Record<string, unknown>,
    path: ClaimPath,
    value: unknown,
): void {
    let current = target;
    path.forEach((segment, i) => {
        if (FORBIDDEN.has(segment)) {
            throw new Error(`claim path segment "${segment}" is not allowed`);
        }
        if (i === path.length - 1) {
            current[segment] = value;
            return;
        }
        const next = current[segment];
        if (next === null || typeof next !== "object" || Array.isArray(next)) {
            current[segment] = {};
        }
        current = current[segment] as Record<string, unknown>;
    });
}
