// Prints a new Ed25519 key pair for the CA. Nothing is written to disk.
import { generateKeyPairSync } from "node:crypto";

const { privateKey, publicKey } = generateKeyPairSync("ed25519");
const pkcs8 = privateKey.export({ format: "der", type: "pkcs8" });
const raw = Buffer.from(publicKey.export({ format: "jwk" }).x, "base64url");

console.log("In ca/.env.local and the CA's Vercel project (secret):");
console.log(`CA_SIGNING_KEY=${pkcs8.toString("base64")}\n`);
console.log("In the main app's .env.local and Vercel project (public):");
console.log(`NEXT_PUBLIC_CA_PUBLIC_KEY=${raw.toString("base64")}`);
