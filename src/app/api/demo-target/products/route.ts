import { NextRequest, NextResponse } from "next/server";

const PRODUCTS = [
  { id: 1, category: "electronics", name: "Mechanical Keyboard", price: 149 },
  { id: 2, category: "electronics", name: "USB-C Logic Analyzer", price: 229 },
  { id: 3, category: "books", name: "Web Application Security Handbook", price: 54 },
];

export async function GET(req: NextRequest) {
  const category = req.nextUrl.searchParams.get("category") || "all";

  // Boolean differential behavior for testing differential SQLi scanners
  if (/AND\s+'1'='2/i.test(category)) {
    return NextResponse.json(
      { category, count: 0, items: [] },
      { status: 200, headers: { "X-Powered-By": "PHP/8.1.2-sim" } }
    );
  }
  if (/AND\s+'1'='1/i.test(category)) {
    const baseCategory = category.split("'")[0] || "electronics";
    const filtered = PRODUCTS.filter(
      (p) => p.category.toLowerCase() === baseCategory.toLowerCase()
    );
    return NextResponse.json(
      { category: baseCategory, count: filtered.length, items: filtered },
      { status: 200, headers: { "X-Powered-By": "PHP/8.1.2-sim" } }
    );
  }

  // Error-based behavior for SQL syntax probes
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
