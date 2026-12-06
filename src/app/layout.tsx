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
  title: "ZAP Web Security Workbench",
  description:
    "Web application security scanner, HTTP proxy inspector, passive and active vulnerability analyzer, and report workbench.",
  icons: {
    icon: "/icon.svg",
  },
  openGraph: {
    title: "ZAP Web Security Workbench",
    description:
      "Web application security scanner, HTTP proxy inspector, passive and active vulnerability analyzer, and report workbench.",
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
