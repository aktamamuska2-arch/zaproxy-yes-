import { NextRequest, NextResponse } from "next/server";

export async function GET(req: NextRequest) {
  const origin = req.nextUrl.origin;
  return NextResponse.json({
    openapi: "3.0.3",
    info: {
      title: "AppSec Sandbox Storefront API",
      version: "1.0.0",
    },
    servers: [{ url: origin }],
    paths: {
      "/api/demo-target/products": {
        get: {
          operationId: "listProducts",
          parameters: [
            { name: "category", in: "query", example: "electronics" },
          ],
          responses: { "200": { description: "Product catalog" } },
        },
      },
      "/api/demo-target/search": {
        get: {
          operationId: "searchCatalog",
          parameters: [
            { name: "q", in: "query", example: "laptop" },
            { name: "redirect", in: "query", example: "/api/demo-target" },
          ],
          responses: { "200": { description: "Search HTML page" } },
        },
      },
      "/api/demo-target/file": {
        get: {
          operationId: "readDocFile",
          parameters: [{ name: "name", in: "query", example: "guide.txt" }],
          responses: { "200": { description: "Document text" } },
        },
      },
      "/api/demo-target/login": {
        post: {
          operationId: "authenticateUser",
          requestBody: {
            content: {
              "application/json": {
                schema: {
                  type: "object",
                  properties: {
                    username: { type: "string" },
                    password: { type: "string" },
                  },
                },
              },
            },
          },
          responses: { "200": { description: "Auth result" } },
        },
      },
      "/api/demo-target/profile": {
        get: {
          operationId: "getProfile",
          responses: { "200": { description: "User profile" } },
        },
      },
    },
  });
}
