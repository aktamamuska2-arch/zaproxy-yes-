import type { Metadata } from "next";
import "@fontsource/plus-jakarta-sans/500.css";
import "@fontsource/plus-jakarta-sans/600.css";
import "@fontsource/plus-jakarta-sans/700.css";
import "@fontsource/public-sans/400.css";
import "@fontsource/public-sans/500.css";
import "@fontsource/public-sans/600.css";
import "@fontsource/jetbrains-mono/400.css";
import "@fontsource/jetbrains-mono/500.css";
import "@fontsource/jetbrains-mono/600.css";
import "./globals.css";

export const metadata: Metadata = {
  title: "AppSec Workbench",
  description:
    "Web application security testing workbench with HTTP proxy inspector, spider crawler, passive and active vulnerability scanner, and AI remediation assistant.",
  icons: {
    icon: "/icon.svg",
  },
  openGraph: {
    title: "AppSec Workbench",
    description:
      "Web application security testing workbench with HTTP proxy inspector, spider crawler, passive and active vulnerability scanner, and AI remediation assistant.",
  },
};

export default function RootLayout({
  children,
}: Readonly<{
  children: React.ReactNode;
}>) {
  return (
    <html lang="en" suppressHydrationWarning>
      <body className="bg-slate-50 text-slate-900 dark:bg-slate-950 dark:text-slate-100 antialiased selection:bg-blue-600/20 selection:text-blue-900 dark:selection:text-blue-100">
        {children}
      </body>
    </html>
  );
}
