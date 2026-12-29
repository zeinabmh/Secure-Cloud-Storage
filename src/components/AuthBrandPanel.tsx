import Image from "next/image";

const LOGO_SRC = "/cat-cloud-code-transparent.png"; // file in /public

/** Left half of the login and register pages: purple panel, small logo, three-line title under it. */
export default function AuthBrandPanel() {
  return (
    <div className="flex min-h-[45vh] flex-col bg-accent px-10 py-12 sm:px-16 md:min-h-screen md:py-16">
      <Image
        src={LOGO_SRC}
        alt="Secure Cloud Storage logo"
        width={512}
        height={512}
        priority
        className="h-auto w-20 sm:w-24 lg:w-28"
      />
      <h1 className="mt-12 text-6xl font-black leading-[0.95] tracking-tight text-white sm:text-7xl lg:text-8xl">
        Secure
        <br />
        Cloud
        <br />
        Storage
      </h1>
    </div>
  );
}
