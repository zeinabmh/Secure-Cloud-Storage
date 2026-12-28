import type { Session } from "./keystore";
import { unwrapFileKey, wrapFileKey, type WrappedFileKey } from "./wrap";

export interface ShareContext {
  fileId: string;
  version: number;
  recipientUserId: string;
}

/** One entry in a file's `access` list. */
export interface AccessEntry extends WrappedFileKey {
  userId: string;
}

/**
 * Gives a recipient access to a file key the current user already holds, by
 * unwrapping the user's own copy and wrapping it again for the recipient.
 * The file itself isn't re-encrypted.
 *
 * `recipientEncPublicKey` must be the key whose fingerprint the user just
 * confirmed. Looking it up again would let the server swap it afterwards.
 */
export async function rewrapForRecipient(
  myWrapped: WrappedFileKey,
  myKeys: Pick<Session, "userId" | "encPrivateKey" | "encPublicKey">,
  recipientEncPublicKey: CryptoKey,
  { fileId, version, recipientUserId }: ShareContext,
): Promise<AccessEntry> {
  // Extractable because wrapping has to read the raw key bytes. This handle
  // stays local to this function: it is never returned or stored.
  const fileKey = await unwrapFileKey(
    myWrapped,
    myKeys.encPrivateKey,
    myKeys.encPublicKey,
    { fileId, version, userId: myKeys.userId },
    { extractable: true },
  );

  // The recipient's ID goes into the AAD, so the server can't move this entry
  // to another user, file or version.
  const wrapped = await wrapFileKey(fileKey, recipientEncPublicKey, {
    fileId,
    version,
    userId: recipientUserId,
  });
  return { userId: recipientUserId, ...wrapped };
}
