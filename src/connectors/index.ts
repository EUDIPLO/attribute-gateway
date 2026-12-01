import { etsi119478Connector } from "../etsi119478/connector.js";
import type { ConnectorFactory } from "./connector.js";
import { httpConnector } from "./http.js";
import { mockConnector } from "./mock.js";

export type {
    Connector,
    ConnectorFactory,
    ConnectorRuntime,
    SourceQuery,
    SourceResult,
} from "./connector.js";

/** Built-in connectors by the name a source's `connector` uses. */
export const builtInConnectors: Record<string, ConnectorFactory> = {
    "etsi-119478": etsi119478Connector,
    http: httpConnector,
    mock: mockConnector,
};
