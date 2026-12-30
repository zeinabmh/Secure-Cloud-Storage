import { SESv2Client, SendEmailCommand } from "@aws-sdk/client-sesv2";
import { requireEnv } from "./env";

let client: SESv2Client | undefined;

/** Emails the code. */
export async function sendCode(to: string, code: string): Promise<void> {
  if (process.env.NODE_ENV === "development" && !process.env.SES_FROM) {
    // Development only: `next build` and Vercel always run as "production".
    console.log(`[dev] Code for ${to}: ${code}`);
    return;
  }

  const from = requireEnv("SES_FROM");
  client ??= new SESv2Client({
    region: requireEnv("AWS_REGION"),
    credentials: {
      accessKeyId: requireEnv("AWS_ACCESS_KEY_ID"),
      secretAccessKey: requireEnv("AWS_SECRET_ACCESS_KEY"),
    },
  });
  await client.send(
    new SendEmailCommand({
      FromEmailAddress: from,
      Destination: { ToAddresses: [to] },
      Content: {
        Simple: {
          Subject: { Data: "Your Secure Cloud Storage code" },
          Body: {
            Text: {
              Data: [
                `Your code is ${code}. It expires in 10 minutes.`,
                "",
                "Enter it only on the page where you asked for it. Never share it.",
                "If you didn't ask for this, ignore this email.",
              ].join("\n"),
            },
          },
        },
      },
    }),
  );
}
