import { describe, it, expect, beforeEach, afterEach } from "vitest";
import {
  isBuiltInDemoTarget,
  isPrivateOrReservedIp,
  matchesScopeRegexes,
  validateAndResolveTargetUrl,
} from "../ssrf";

describe("SSRF & scope validation", () => {
  const originalEnv = { ...process.env };

  beforeEach(() => {
    delete process.env.ALLOWED_SCAN_HOSTS;
    delete process.env.ALLOW_LOCAL_SCAN_TARGETS;
    delete process.env.PORT;
  });

  afterEach(() => {
    process.env = { ...originalEnv };
  });

  it("identifies private, loopback, link-local, and multicast IPv4 addresses", () => {
    expect(isPrivateOrReservedIp("127.0.0.1")).toBe(true);
    expect(isPrivateOrReservedIp("10.0.0.5")).toBe(true);
    expect(isPrivateOrReservedIp("172.16.4.2")).toBe(true);
    expect(isPrivateOrReservedIp("172.31.255.254")).toBe(true);
    expect(isPrivateOrReservedIp("192.168.1.10")).toBe(true);
    expect(isPrivateOrReservedIp("169.254.169.254")).toBe(true);
    expect(isPrivateOrReservedIp("0.0.0.0")).toBe(true);
    expect(isPrivateOrReservedIp("100.64.0.1")).toBe(true);

    expect(isPrivateOrReservedIp("93.184.216.34")).toBe(false);
    expect(isPrivateOrReservedIp("172.32.0.1")).toBe(false);
    expect(isPrivateOrReservedIp("8.8.8.8")).toBe(false);
  });

  it("identifies loopback, unique-local, link-local, and IPv4-mapped IPv6 addresses", () => {
    expect(isPrivateOrReservedIp("::1")).toBe(true);
    expect(isPrivateOrReservedIp("[::1]")).toBe(true);
    expect(isPrivateOrReservedIp("::")).toBe(true);
    expect(isPrivateOrReservedIp("fc00::1")).toBe(true);
    expect(isPrivateOrReservedIp("fd12:3456:789a::1")).toBe(true);
    expect(isPrivateOrReservedIp("fe80::1")).toBe(true);
    expect(isPrivateOrReservedIp("::ffff:127.0.0.1")).toBe(true);
    expect(isPrivateOrReservedIp("::ffff:7f00:1")).toBe(true);

    expect(isPrivateOrReservedIp("2606:4700:4700::1111")).toBe(false);
  });

  it("blocks private IPs, metadata endpoints, and non-HTTP schemes", async () => {
    await expect(
      validateAndResolveTargetUrl("file:///etc/passwd")
    ).rejects.toThrow(/schemes/i);

    await expect(
      validateAndResolveTargetUrl("http://169.254.169.254/latest/meta-data/")
    ).rejects.toThrow(/SSRF/i);

    await expect(
      validateAndResolveTargetUrl("http://metadata.google.internal/computeMetadata/v1/")
    ).rejects.toThrow(/SSRF/i);

    await expect(
      validateAndResolveTargetUrl("http://10.20.30.40/admin")
    ).rejects.toThrow(/SSRF/i);

    await expect(
      validateAndResolveTargetUrl("http://[::1]:8080/")
    ).rejects.toThrow(/SSRF/i);
  });

  it("blocks DNS rebinding where a public hostname resolves to a private IP", async () => {
    await expect(
      validateAndResolveTargetUrl("https://rebind.attacker.example/api", {
        resolveDns: async () => ["127.0.0.1"],
      })
    ).rejects.toThrow(/resolves to private\/reserved IP/i);

    await expect(
      validateAndResolveTargetUrl("https://public.example.com/health", {
        resolveDns: async () => ["93.184.216.34"],
      })
    ).resolves.toMatchObject({
      fetchUrl: "https://public.example.com/health",
      isDemoTarget: false,
    });
  });

  it("does NOT rewrite arbitrary localhost ports like localhost:8080 to the app port", async () => {
    await expect(
      validateAndResolveTargetUrl("http://localhost:8080/dvwa", {
        requestHost: "localhost:3000",
      })
    ).rejects.toThrow(/SSRF/i);

    expect(
      isBuiltInDemoTarget(
        new URL("http://localhost:8080/api/demo-target"),
        "localhost:3000"
      )
    ).toBe(false);

    const demo = await validateAndResolveTargetUrl(
      "http://localhost:3000/api/demo-target/products?category=electronics",
      { requestHost: "localhost:3000" }
    );
    expect(demo.isDemoTarget).toBe(true);
    expect(demo.fetchUrl).toBe(
      "http://127.0.0.1:3000/api/demo-target/products?category=electronics"
    );
  });

  it("enforces server-side include and exclude scope regexes and host allowlists", async () => {
    expect(
      matchesScopeRegexes(
        "https://app.example.com/api/users",
        ["^https://app\\.example\\.com/api/"],
        [".*/logout$"]
      )
    ).toBe(true);

    expect(
      matchesScopeRegexes(
        "https://app.example.com/api/logout",
        ["^https://app\\.example\\.com/api/"],
        [".*/logout$"]
      )
    ).toBe(false);

    await expect(
      validateAndResolveTargetUrl("https://other.example.com/test", {
        includeRegexes: ["^https://app\\.example\\.com/"],
        resolveDns: async () => ["93.184.216.34"],
      })
    ).rejects.toThrow(/outside the configured context scope/i);

    process.env.ALLOWED_SCAN_HOSTS = "approved.example.com";
    await expect(
      validateAndResolveTargetUrl("https://blocked.example.com/", {
        resolveDns: async () => ["93.184.216.34"],
      })
    ).rejects.toThrow(/ALLOWED_SCAN_HOSTS/i);
  });
});
