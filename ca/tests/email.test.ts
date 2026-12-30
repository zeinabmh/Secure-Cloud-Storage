import { afterEach, expect, it, vi } from "vitest";
import { sendCode } from "../src/lib/email";

const sent = vi.hoisted(() => [] as { input: unknown }[]);
vi.mock("@aws-sdk/client-sesv2", () => ({
  SendEmailCommand: class {
    constructor(readonly input: unknown) {}
  },
  SESv2Client: class {
    send = async (command: { input: unknown }) => void sent.push(command);
  },
}));

afterEach(() => {
  vi.unstubAllEnvs();
  vi.restoreAllMocks();
});

it("prints the code only in development, and only without SES", async () => {
  const log = vi.spyOn(console, "log").mockImplementation(() => {});
  vi.stubEnv("SES_FROM", "");
  vi.stubEnv("NODE_ENV", "development");
  await sendCode("alice@example.com", "12345678");
  expect(log).toHaveBeenCalledOnce();

  vi.stubEnv("NODE_ENV", "production");
  await expect(sendCode("alice@example.com", "12345678")).rejects.toThrow("SES_FROM");
  expect(log).toHaveBeenCalledOnce();
  expect(sent).toEqual([]);
});

it("sends the code to that address only", async () => {
  for (const name of ["AWS_REGION", "AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY"]) vi.stubEnv(name, "x");
  vi.stubEnv("SES_FROM", "ca@example.com");
  await sendCode("alice@example.com", "12345678");
  expect(sent).toHaveLength(1);
  expect(sent[0].input).toMatchObject({
    FromEmailAddress: "ca@example.com",
    Destination: { ToAddresses: ["alice@example.com"] },
  });
  expect(JSON.stringify(sent[0].input)).toContain("12345678");
});
