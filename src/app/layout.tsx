import type { Metadata } from "next";
import { Geist, Geist_Mono } from "next/font/google";
import SafeModeBanner from "@/components/SafeModeBanner";
import "./globals.css";

// Geist is loaded as CSS variables (not applied directly) so Tailwind's
// `font-sans`/`font-mono` utilities (wired up in globals.css's @theme block)
// can reference them, per CLAUDE.md's "use Geist unless told otherwise" rule.
const geistSans = Geist({
  variable: "--font-geist-sans",
  subsets: ["latin"],
});

const geistMono = Geist_Mono({
  variable: "--font-geist-mono",
  subsets: ["latin"],
});

export const metadata: Metadata = {
  title: "Secure Cloud Storage",
  description: "Zero-knowledge encrypted cloud storage",
};

// Shared shell for every route: sets the two font variables on <html> and
// applies the base dark-theme background/text colors from globals.css's
// design tokens.
export default function RootLayout({ children }: LayoutProps<"/">) {
  return (
    <html
      lang="en"
      className={`${geistSans.variable} ${geistMono.variable} h-full antialiased`}
    >
      <body className="min-h-full flex flex-col bg-bg text-text">
        <SafeModeBanner />
        {children}
      </body>
    </html>
  );
}
