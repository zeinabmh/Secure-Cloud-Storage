import { describe, expect, it } from "vitest";
import { deriveFakeSalt } from "../../src/lib/auth/fakeSalt";

describe("deriveFakeSalt", () => {
  it("is stable for the same email and secret", () => {
    const a = deriveFakeSalt("nobody@example.com", "server-secret");
    const b = deriveFakeSalt("nobody@example.com", "server-secret");
    expect(a).toEqual(b);
  });

  it("is 16 bytes, matching the real Argon2 salt length", () => {
    const salt = deriveFakeSalt("nobody@example.com", "server-secret");
    expect(salt.length).toBe(16);
  });

  it("differs across different emails with the same secret", () => {
    const a = deriveFakeSalt("alice@example.com", "server-secret");
    const b = deriveFakeSalt("bob@example.com", "server-secret");
    expect(a).not.toEqual(b);
  });

  it("differs across different secrets for the same email", () => {
    const a = deriveFakeSalt("nobody@example.com", "secret-one");
    const b = deriveFakeSalt("nobody@example.com", "secret-two");
    expect(a).not.toEqual(b);
  });
});
