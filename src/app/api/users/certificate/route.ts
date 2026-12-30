import { NextResponse, type NextRequest } from "next/server";
import { normalizeEmail } from "@/lib/crypto/contacts";
import { caEnabled, certificateStatus, isSignedByCa } from "@/lib/crypto/certificate";
import { toBuffer } from "@/lib/auth/binary";
import { certificateToDoc, certificateToJson, parseCertificate } from "@/lib/auth/certificate";
import { getUsersCollection } from "@/lib/auth/db";
import { requireSession } from "@/lib/auth/session";

const error = (message: string, status: number) =>
  NextResponse.json({ error: message }, { status });

/** The signed-in user's own email and certificate, for Settings. */
export async function GET() {
  const session = await requireSession();
  if (!session) return error("Not signed in", 401);

  const users = await getUsersCollection();
  const user = await users.findOne(
    { _id: session.userId },
    { projection: { email: 1, certificate: 1 } },
  );
  if (!user) return error("Not signed in", 401);
  return NextResponse.json({
    email: user.email,
    certificate: certificateToJson(user.certificate),
  });
}

/**
 * Stores the signed-in user's certificate. The checks here only keep bad data
 * out: contacts' browsers check the certificate again and don't rely on them.
 */
export async function POST(request: NextRequest) {
  const session = await requireSession();
  if (!session) return error("Not signed in", 401);
  if (!caEnabled()) return error("Certificates are turned off", 404);

  const body = (await request.json().catch(() => null)) as { certificate?: unknown } | null;
  const certificate = parseCertificate(body?.certificate);
  if (!certificate || !(await isSignedByCa(certificate))) return error("Invalid certificate", 400);

  const users = await getUsersCollection();
  const user = await users.findOne(
    { _id: session.userId },
    { projection: { email: 1, encPublicKey: 1, signPublicKey: 1 } },
  );
  if (!user) return error("Not signed in", 401);

  const status = certificateStatus(
    certificate,
    {
      userId: user._id,
      email: normalizeEmail(user.email),
      encPublicKey: toBuffer(user.encPublicKey),
      signPublicKey: toBuffer(user.signPublicKey),
    },
    Date.now(),
  );
  if (status !== "valid") return error("Invalid certificate", 400);

  await users.updateOne(
    { _id: user._id },
    { $set: { certificate: certificateToDoc(certificate) } },
  );
  return NextResponse.json({ ok: true });
}
