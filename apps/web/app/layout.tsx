import type { ReactNode } from "react";
import TopBar from "./components/TopBar";
import "./globals.css";

export const metadata = { title: "IR Explorer" };

export default function RootLayout({ children }: { children: ReactNode }) {
  return (
    <html lang="en" suppressHydrationWarning>
      <head>
        <script src="/theme-init.js" />
      </head>
      <body>
        <TopBar />
        <div className="page">{children}</div>
      </body>
    </html>
  );
}
