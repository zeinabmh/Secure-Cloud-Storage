"use client";

import CertificateStep from "@/components/CertificateStep";
import { useMyCertificate } from "@/lib/auth/useMyCertificate";

/** Shows the user's certificate in Settings, or lets them get or renew one. */
export default function MyCertificate() {
  const { status, setStatus, hasFailed } = useMyCertificate();

  return (
    <section>
      <h2 className="mb-3 font-bold text-text">Your certificate</h2>
      {status?.certificate ? (
        <p className="break-words text-sm text-text-muted">
          <span className="font-bold text-verified">✓ Certified</span> for {status.email} until{" "}
          {new Date(status.certificate.expiresAt).toLocaleDateString("en-US", {
            dateStyle: "medium",
          })}
          .
        </p>
      ) : status ? (
        <CertificateStep
          email={status.email}
          onCertified={(certificate) => setStatus({ email: status.email, certificate })}
        />
      ) : (
        <p className="text-sm text-text-muted">
          {hasFailed ? "Couldn't load your certificate." : "Loading…"}
        </p>
      )}
    </section>
  );
}
