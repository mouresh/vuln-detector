import type { Metadata } from "next";
import "./globals.css";

export const metadata: Metadata = {
  title: "VulnScan — AI Vulnerability Detector",
  description:
    "Scan any website for security vulnerabilities using CodeBERT AI and Semgrep static analysis.",
};

export default function RootLayout({
  children,
}: {
  children: React.ReactNode;
}) {
  return (
    <html lang="en">
      <body>{children}</body>
    </html>
  );
}
