import type { ReactNode } from "react";
import AuthBrandPanel from "@/components/AuthBrandPanel";
import CertificateStep from "@/components/CertificateStep";

interface CertifyScreenProps {
  email: string;
  onCertified: () => void;
  /** Shown below the step, for example a way to continue without it. */
  children?: ReactNode;
}

/** Full page for getting a certificate, after registering or signing in. */
export default function CertifyScreen({ email, onCertified, children }: CertifyScreenProps) {
  return (
    <div className="grid min-h-screen md:grid-cols-2">
      <AuthBrandPanel />

      <div className="flex items-center justify-center bg-bg px-10 py-14 sm:px-16">
        <div className="w-full max-w-md">
          <h1 className="mb-8 text-4xl font-black tracking-tight text-text sm:text-5xl">
            Confirm your email
          </h1>
          <CertificateStep email={email} onCertified={onCertified} />
          {children}
        </div>
      </div>
    </div>
  );
}
