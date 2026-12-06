import { describe, it, expect } from "vitest";
import { extractHtmlCrawlTargets, parseRobotsPaths } from "../spider-parser";

describe("Spider HTML & robots.txt parser", () => {
  it("resolves links, scripts, iframes, and POST/GET forms honoring <base> and ignoring cross-origin URLs", () => {
    const html = `<!DOCTYPE html>
    <html>
      <head><base href="https://app.example.com/v2/" /></head>
      <body>
        <a href="products?cat=books">Books</a>
        <a href="https://external.evil.com/phish">External</a>
        <a href="javascript:void(0)">JS</a>
        <script src="/assets/app.js"></script>
        <iframe src="embed/widget"></iframe>
        <form method="POST" action="login">
          <input name="username" value="alice" />
          <input type="submit" value="Go" />
        </form>
      </body>
    </html>`;

    const targets = extractHtmlCrawlTargets(html, "https://app.example.com/home");
    const uris = targets.map((t) => `${t.method}:${t.uri}`);

    expect(uris).toContain("GET:https://app.example.com/v2/products?cat=books");
    expect(uris).toContain("GET:https://app.example.com/assets/app.js");
    expect(uris).toContain("GET:https://app.example.com/v2/embed/widget");
    expect(uris).toContain("POST:https://app.example.com/v2/login");
    expect(uris.some((u) => u.includes("external.evil.com"))).toBe(false);
    expect(uris.some((u) => u.includes("javascript:"))).toBe(false);
  });

  it("extracts concrete Allow/Disallow/Sitemap paths from robots.txt", () => {
    const robots = `User-agent: *\nDisallow: /admin/panel\nAllow: /api/docs\nDisallow: /*.json\nSitemap: https://app.example.com/sitemap.xml\n`;
    const paths = parseRobotsPaths(robots, new URL("https://app.example.com"));
    expect(paths).toEqual([
      "https://app.example.com/admin/panel",
      "https://app.example.com/api/docs",
      "https://app.example.com/sitemap.xml",
    ]);
  });
});
