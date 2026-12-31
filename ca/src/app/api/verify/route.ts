import { issueCertificate } from "../../../lib/certificate";
import { CODE_DIGITS, codeMatches, MAX_ATTEMPTS } from "../../../lib/codes";
import { getCollections } from "../../../lib/db";
import { requireEnv } from "../../../lib/env";
import { jsonPost, OPTIONS, PublicError } from "../../../lib/http";

export { OPTIONS };

// One message for wrong, expired, used and unknown, so it can't guide guessing.
const REJECTED = "Wrong or expired code.";
// Shown once the attempts are used up, whether or not the code was right.
const TOO_MANY_ATTEMPTS = "Too many attempts. Request a new code.";
const CODE_PATTERN = new RegExp(`^\\d{${CODE_DIGITS}}$`);

/** Exchanges a code for a certificate over the keys stored with the request. */
export const POST = jsonPost(async ({ requestId, code }) => {
  if (typeof requestId !== "string" || typeof code !== "string" || !CODE_PATTERN.test(code)) {
    throw new PublicError(400, REJECTED);
  }

  // The attempt is counted before the code is checked, in one atomic step, so
  // parallel guesses can't get more than MAX_ATTEMPTS. The expiry is checked
  // here too, because the TTL index can delete a document up to a minute late.
  const { pending } = await getCollections();
  const found = await pending.findOneAndUpdate(
    { _id: requestId, attempts: { $lt: MAX_ATTEMPTS }, expiresAt: { $gt: new Date() } },
    { $inc: { attempts: 1 } },
    { returnDocument: "after" },
  );
  if (!found) {
    const usedUp = await pending.findOne({
      _id: requestId,
      attempts: { $gte: MAX_ATTEMPTS },
      expiresAt: { $gt: new Date() },
    });
    throw usedUp ? new PublicError(429, TOO_MANY_ATTEMPTS) : new PublicError(400, REJECTED);
  }

  const stored = Buffer.isBuffer(found.codeHash) ? found.codeHash : Buffer.from(found.codeHash.buffer);
  if (!codeMatches(stored, requestId, code, requireEnv("CODE_SECRET"))) {
    // That was the last guess, so say now that this code can't be used anymore.
    if (found.attempts >= MAX_ATTEMPTS) throw new PublicError(429, TOO_MANY_ATTEMPTS);
    throw new PublicError(400, REJECTED);
  }

  // Signs what was stored when the code was sent. This request can't change it.
  const certificate = issueCertificate(found, requireEnv("CA_SIGNING_KEY"), Date.now());

  // Only the request that deletes the document gets the certificate: single use.
  const { deletedCount } = await pending.deleteOne({ _id: requestId });
  if (deletedCount !== 1) throw new PublicError(400, REJECTED);
  return { status: 200, body: { certificate } };
});
