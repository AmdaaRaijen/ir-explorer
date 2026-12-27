import localFont from "next/font/local";
import type { ReactNode } from "react";
import AgentActivityDock from "./components/AgentActivityDock";
import TopBar from "./components/TopBar";
import "./globals.css";

// self-hosted (app/fonts, SIL OFL): builds and runs offline, no font CDN
const sans = localFont({ src: "./fonts/Geist-Variable.woff2", variable: "--font-sans", weight: "100 900", display: "swap" });
const mono = localFont({ src: "./fonts/GeistMono-Variable.woff2", variable: "--font-mono", weight: "100 900", display: "swap" });

export const metadata = { title: "IR Explorer" };

export default function RootLayout({ children }: { children: ReactNode }) {
  return (
    <html lang="en" suppressHydrationWarning className={`${sans.variable} ${mono.variable}`}>
      <head>
        <script src="/theme-init.js" />
      </head>
      <body>
        <TopBar />
        <div className="page">{children}</div>
        <AgentActivityDock />
      </body>
    </html>
  );
}
