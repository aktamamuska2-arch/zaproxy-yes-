import { HttpHeaderEntry } from "./types";

export interface ImportedSurfaceTarget {
  uri: string;
  method: string;
  requestHeaders?: HttpHeaderEntry[];
  requestBody?: string;
  source: "OPENAPI" | "GRAPHQL";
  operationName?: string;
}

export function parseOpenApiSpecToTargets(
  rawJson: string,
  baseUrlOverride?: string
): ImportedSurfaceTarget[] {
  let doc: Record<string, unknown>;
  try {
    doc = JSON.parse(rawJson) as Record<string, unknown>;
  } catch {
    throw new Error("Invalid OpenAPI/Swagger JSON format.");
  }

  let baseUrl = (baseUrlOverride || "").trim();
  if (!baseUrl) {
    const servers = Array.isArray(doc.servers)
      ? (doc.servers as { url?: string }[])
      : [];
    if (servers[0]?.url && /^https?:\/\//i.test(servers[0].url)) {
      baseUrl = servers[0].url.replace(/\/$/, "");
    } else if (typeof doc.host === "string") {
      const scheme = Array.isArray(doc.schemes) && doc.schemes[0] ? String(doc.schemes[0]) : "https";
      const basePath = typeof doc.basePath === "string" ? doc.basePath : "";
      baseUrl = `${scheme}://${doc.host}${basePath}`.replace(/\/$/, "");
    }
  }

  if (!baseUrl || !/^https?:\/\//i.test(baseUrl)) {
    throw new Error(
      "Could not determine server Base URL from OpenAPI spec. Provide a Target Base URL."
    );
  }

  const paths = doc.paths as Record<string, Record<string, unknown>> | undefined;
  if (!paths || typeof paths !== "object") {
    throw new Error("OpenAPI specification contains no 'paths' object.");
  }

  const targets: ImportedSurfaceTarget[] = [];
  const httpMethods = new Set(["get", "post", "put", "patch", "delete"]);

  for (const [rawPath, pathItem] of Object.entries(paths)) {
    if (!pathItem || typeof pathItem !== "object") continue;

    // Replace {param} placeholders with benign sample values
    const concretePath = rawPath.replace(/\{([^}]+)\}/g, (_m, pName) =>
      pName.toLowerCase().includes("id") ? "1" : "sample"
    );

    for (const [methodKey, opRaw] of Object.entries(pathItem)) {
      if (!httpMethods.has(methodKey.toLowerCase())) continue;
      const op = (opRaw || {}) as Record<string, unknown>;
      const method = methodKey.toUpperCase();
      const url = new URL(concretePath, `${baseUrl}/`);

      const params = Array.isArray(op.parameters)
        ? (op.parameters as { name?: string; in?: string; example?: unknown }[])
        : [];
      for (const p of params) {
        if (p.in === "query" && p.name) {
          url.searchParams.set(
            p.name,
            p.example !== undefined ? String(p.example) : "test"
          );
        }
      }

      let requestBody = "";
      let requestHeaders: HttpHeaderEntry[] | undefined;
      if (op.requestBody && method !== "GET") {
        const rb = op.requestBody as {
          content?: Record<string, { schema?: { properties?: Record<string, unknown> } }>;
        };
        const jsonSchema = rb.content?.["application/json"]?.schema;
        if (jsonSchema?.properties) {
          const sampleObj: Record<string, unknown> = {};
          for (const [k, prop] of Object.entries(jsonSchema.properties)) {
            const propType = (prop as { type?: string })?.type;
            sampleObj[k] = propType === "number" || propType === "integer" ? 1 : "test";
          }
          requestBody = JSON.stringify(sampleObj);
          requestHeaders = [{ name: "Content-Type", value: "application/json" }];
        }
      }

      targets.push({
        uri: url.toString(),
        method,
        requestHeaders,
        requestBody: requestBody || undefined,
        source: "OPENAPI",
        operationName: typeof op.operationId === "string" ? op.operationId : rawPath,
      });
    }
  }

  return targets;
}

export function parseGraphqlIntrospectionToTargets(
  rawJson: string,
  endpointUrl: string
): ImportedSurfaceTarget[] {
  let doc: Record<string, unknown>;
  try {
    doc = JSON.parse(rawJson) as Record<string, unknown>;
  } catch {
    throw new Error("Invalid GraphQL introspection JSON.");
  }

  const data = (doc.data as Record<string, unknown>) || doc;
  const schema = data.__schema as
    | {
        queryType?: { name?: string };
        mutationType?: { name?: string };
        types?: {
          name: string;
          fields?: { name: string; args?: { name: string }[] }[];
        }[];
      }
    | undefined;

  if (!schema || !Array.isArray(schema.types)) {
    throw new Error("GraphQL JSON missing '__schema.types'.");
  }

  const queryTypeName = schema.queryType?.name || "Query";
  const mutationTypeName = schema.mutationType?.name || "Mutation";
  const targets: ImportedSurfaceTarget[] = [];

  for (const typeDef of schema.types) {
    if (
      (typeDef.name !== queryTypeName && typeDef.name !== mutationTypeName) ||
      !Array.isArray(typeDef.fields)
    ) {
      continue;
    }
    const opKind = typeDef.name === mutationTypeName ? "mutation" : "query";
    for (const field of typeDef.fields.slice(0, 20)) {
      if (field.name.startsWith("__")) continue;
      const args = Array.isArray(field.args) ? field.args : [];
      const argAssignments = args
        .map((a) => `${a.name}: "test"`)
        .join(", ");
      const gqlQuery = argAssignments
        ? `${opKind} { ${field.name}(${argAssignments}) { __typename } }`
        : `${opKind} { ${field.name} { __typename } }`;

      targets.push({
        uri: endpointUrl,
        method: "POST",
        requestHeaders: [{ name: "Content-Type", value: "application/json" }],
        requestBody: JSON.stringify({
          operationName: field.name,
          query: gqlQuery,
        }),
        source: "GRAPHQL",
        operationName: `${opKind}:${field.name}`,
      });
    }
  }

  return targets;
}
