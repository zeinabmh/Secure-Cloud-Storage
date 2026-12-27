import Image from "next/image";

const LOGO_SRC = "/icon-512.png"; // file in /public

/** Left half of the login and register pages: purple panel, cat logo on top, title at the bottom. */
export default function AuthBrandPanel() {
  return (
    <div className="flex min-h-[45vh] flex-col justify-between bg-accent px-10 py-12 sm:px-16 md:min-h-screen md:py-16">
      <Image
        src={LOGO_SRC}
        alt="Secure Cloud Storage logo"
        width={512}
        height={512}
        priority
        className="h-auto w-48 sm:w-64 lg:w-80"
      />
      <h1 className="mt-12 text-5xl font-black leading-[0.95] tracking-tight text-white sm:text-6xl lg:text-8xl">
        Secure Cloud
        <br />
        Storage
      </h1>
    </div>
  );
}
