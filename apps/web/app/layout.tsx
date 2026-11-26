import type { ReactNode } from "react";

export const metadata = { title: "IR Explorer" };

export default function RootLayout({ children }: { children: ReactNode }) {
  return (
    <html lang="en">
      <body style={{ fontFamily: "sans-serif", margin: "1rem 2rem" }}>{children}</body>
    </html>
  );
}
