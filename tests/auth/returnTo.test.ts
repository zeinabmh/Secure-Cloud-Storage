import { describe, expect, it } from "vitest";
import { sanitizeReturnTo } from "../../src/lib/auth/returnTo";

describe("sanitizeReturnTo", () => {
  it("passes through a normal relative path", () => {
    expect(sanitizeReturnTo("/files")).toBe("/files");
    expect(sanitizeReturnTo("/files/sub/path")).toBe("/files/sub/path");
  });

  it("falls back to /files for null or empty input", () => {
    expect(sanitizeReturnTo(null)).toBe("/files");
    expect(sanitizeReturnTo(undefined)).toBe("/files");
    expect(sanitizeReturnTo("")).toBe("/files");
  });

  it("falls back to /files for a protocol-relative path", () => {
    expect(sanitizeReturnTo("//evil.com")).toBe("/files");
    expect(sanitizeReturnTo("//evil.com/phish")).toBe("/files");
  });

  it("falls back to /files for an absolute URL", () => {
    expect(sanitizeReturnTo("https://evil.com")).toBe("/files");
    expect(sanitizeReturnTo("http://evil.com/x")).toBe("/files");
  });

  it("falls back to /files for a non-http scheme", () => {
    expect(sanitizeReturnTo("javascript:alert(1)")).toBe("/files");
  });

  it("falls back to /files for a path containing an embedded scheme", () => {
    expect(sanitizeReturnTo("/redirect?to=https://evil.com")).toBe("/files");
  });

  it("falls back to /files for a path with no leading slash", () => {
    expect(sanitizeReturnTo("files")).toBe("/files");
  });
});
