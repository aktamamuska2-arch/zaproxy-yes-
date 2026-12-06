import { NextRequest, NextResponse } from "next/server";

const PRODUCTS = [
  { id: 1, category: "electronics", name: "Mechanical Keyboard", price: 149 },
  { id: 2, category: "electronics", name: "USB-C Logic Analyzer", price: 229 },
  { id: 3, category: "books", name: "Web Application Security Handbook", price: 54 },
];

export async function GET(req: NextRequest) {
  const category = req.nextUrl.searchParams.get("category") || "all";

  // Simulate SQL syntax error when probed with SQL injection characters
  if (/['"]|--|;\s*SELECT|UNION\s+SELECT/i.test(category)) {
    return NextResponse.json(
      {
        status: "error",
        message:
          "You have an error in your SQL syntax; check the manual that corresponds to your MySQL server version near '" +
          category +
          "' at line 1",
      },
      {
        status: 500,
        headers: {
          "X-Powered-By": "PHP/8.1.2-sim",
        },
      }
    );
  }

  const filtered =
    category === "all"
      ? PRODUCTS
      : PRODUCTS.filter((p) => p.category.toLowerCase() === category.toLowerCase());

  return NextResponse.json(
    {
      category,
      count: filtered.length,
      items: filtered,
    },
    {
      status: 200,
      headers: {
        "X-Powered-By": "PHP/8.1.2-sim",
      },
    }
  );
}
