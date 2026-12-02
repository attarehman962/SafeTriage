import type { Metadata } from "next";
import type { ReactNode } from "react";
import Link from "next/link";
import StatusBanner from "@/components/StatusBanner";
import "./globals.css";

export const metadata: Metadata = {
  title: "SafeTriage",
  description: "Risk-bounded triage of static-analysis security alerts",
};

const DOCS_URL = process.env.NEXT_PUBLIC_API_DOCS_URL || "http://localhost:8000/docs";

export default function RootLayout({ children }: { children: ReactNode }) {
  return (
    <html lang="en">
      <body>
        <header className="topbar">
          <div className="wrap topbar-inner">
            <Link href="/" className="brand">
              <span className="logo">◆</span> SafeTriage
            </Link>
            <nav>
              <Link href="/">Dashboard</Link>
              <Link href="/scans/new">New scan</Link>
              <Link href="/model">Model</Link>
              <a href={DOCS_URL} target="_blank" rel="noreferrer">API docs</a>
            </nav>
          </div>
        </header>
        <main className="wrap">
          <StatusBanner />
          {children}
        </main>
        <footer className="site">
          <div className="wrap">
            SafeTriage hides likely false positives with a statistical bound (α) on the expected share of real
            vulnerabilities it may hide. Suppressed alerts are never deleted.
          </div>
        </footer>
      </body>
    </html>
  );
}
