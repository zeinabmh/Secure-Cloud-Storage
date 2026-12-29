# File protection and access revocation

## Project objective and contributions

The application lets a user store and share files while keeping readable contents and filenames in the browser. Zee implemented account access, key management, login key checks, public key lookup, fingerprints, contact pinning, the share dialog and key rewrapping. Hanan's assigned work covers file encryption, signatures, the file list, transfer routes, the sharing API and its integration on the files page, revocation and validation. The implementation uses the existing Next.js application and MongoDB driver.

## Why use two kinds of keys?

AES-GCM processes large files in small pieces. Every new version uses one randomly generated 256-bit key. Sharing reuses the ciphertext and adds a separately protected copy of that small key. The browser calls Zee's X25519 and HKDF wrapping code for each recipient. Ed25519 identifies the signer because all readers with the AES key could otherwise produce authenticated ciphertext themselves.

## A file's journey

1. Split the file into 1 MiB chunks, with one authenticated chunk even for an empty file. Generate a fresh random 96-bit IV for each chunk and the filename. Web Crypto appends a 128-bit GCM tag. The UTF-8 JSON arrays in aad.ts bind each chunk to the file ID, version, index and final position. The filename uses a separate name label.
2. Hash each IV and tagged ciphertext together with SHA-256. Hash the UTF-8 JSON array containing the file-v1 label, ordered list of base64 hashes, file ID, version, owner ID, filename IV and encrypted name. Sign that digest with the owner's Ed25519 key. The owner also signs each grant's file ID, version, recipient ID and encryption public key.
3. Stage one encrypted chunk per HTTP request. A database transaction checks the indices, count and lengths, then publishes the complete file. Abandoned uploads expire through a one-hour TTL index. Binary fields use MongoDB binary storage.
4. Check the session and membership before returning metadata or chunks. The recipient receives only their own wrapped key. The browser unwraps it, verifies the signature, checks the highest authenticated version and signer digest seen in this browser, then decrypts. Only a fully validated file can be saved. An integrity failure shows Blocked. The list shows Signature valid after the signed metadata checks, and Verified only after the downloaded content passes verification.
5. Sharing uses the recipient key checked by the contact dialog. Only the owner receives the membership list with each member's email and current public keys. Before rotating the file key, the owner’s browser checks the signed grants and compares each remaining reader’s current encryption key with the approved key. If a required account is missing or the contact keys have changed, rotation stops. Otherwise the browser decrypts the file and encrypts a new version under a fresh key. Inside one MongoDB transaction the server checks the previous version and exact retained membership, installs the replacement chunks and grants, and deletes the previous chunks. An incomplete upload or conflicting update cannot publish a partial version.

## Validation

The default Vitest run after the TOFU merge passed 136 tests and skipped the opt-in Atlas test. Coverage includes first-use trust, changed contact keys, membership privacy, revoked-reader denial, forged grant rejection, recipient downloads, post-rotation key separation, session errors and upload limits. Cases include empty and multi-chunk files, Unicode names, modified bytes, tags, IVs, signatures and filenames, file swaps, missing or reordered chunks and replay of an older signed version. Before these revisions, a separate Atlas integration test passed using three synthetic identities, mocked session and fetch boundaries, real route handlers and isolated database collections. It checked unauthorized reads, sharing, rejected incomplete membership, successful rotation, old chunk removal, denial to the removed user, and continued access for the retained user. The latest Atlas run stopped at TLS connection setup before writing fixtures. Repeat the test after connectivity is restored. This does not establish end-to-end browser coverage.

## Limits and future work

- A recipient can retain copies or keys from earlier versions. Revocation protects the new version.
- Trust on first use (TOFU) automatically saves a fingerprint of a contact’s encryption and signing keys in the current browser for the signed-in user. Known contact means the app has saved the fingerprint. Verified contact means the user also confirmed a comparison through an independent channel. That comparison is optional. A later key mismatch blocks access, but an incorrect key supplied on first use can go unnoticed without independent verification. The browser remembers a digest and version locally. Clearing browser storage or switching devices loses that history. A trusted cross-device history would improve this.
- File sizes, timestamps, membership and traffic patterns remain visible. A compromised browser or malicious application delivery can expose plaintext.
- Listing checks signed metadata without fetching file contents. A download or key rotation checks the actual chunks. Older records without a hash list require a download before showing the name. The browser accumulates file data in memory, and publication must fit the database transaction time limit. Large files would benefit from streaming. A 128 MiB quota applies separately to stored files and staged chunks. Each owner can submit 180 chunk requests per minute.
- Manual browser testing is still needed for two separate signed-in profiles, accessibility, slow networks and interrupted uploads.

## Live demonstration

Use disposable accounts and harmless sample data. Open two separate browser profiles. Upload a file larger than 1 MiB. Show Signature valid, download the file and compare its bytes with the original. Point out the change to Verified. Share with a new recipient without comparing fingerprints. In the recipient profile, refresh the list and show Known contact under the owner’s name. Download the file to demonstrate that comparison is optional. Then select Compare fingerprint, compare with the owner’s Security page over an independent channel and confirm only if the values match. Show the change to Verified contact. Then revoke from the owner profile. Refresh both lists. Explain why the recipient's earlier download remains. Show the rollback and tamper tests from the test suite without changing stored user files.

## Declaration of AI Tool Usage

OpenAI Codex generated and edited the file protection modules, file UI, routes, test code and this draft. It ran automated checks and helped explain the algorithms. AI_USAGE.md records the work by stage. Student review, independent demonstration and any subsequent modifications should be recorded by the students before submission.

## Technical references

- [Web Cryptography API](https://www.w3.org/TR/WebCryptoAPI/)
- [NIST SP 800-38D, Galois/Counter Mode](https://csrc.nist.gov/pubs/sp/800/38/d/final)
- [RFC 8032, Edwards-Curve Digital Signature Algorithm](https://www.rfc-editor.org/rfc/rfc8032)
- [MongoDB Node.js driver transactions](https://www.mongodb.com/docs/drivers/node/current/fundamentals/transactions/)
- [Project repository](https://github.com/zeinabmh/Secure-Cloud-Storage)
