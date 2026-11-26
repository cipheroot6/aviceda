import type { Metadata } from "next";
import localFont from "next/font/local";
import "./globals.css";

const inter = localFont({
  src: "../public/fonts/inter.woff2",
  variable: "--font-sans",
  display: "swap",
});

const jetbrainsMono = localFont({
  src: "../public/fonts/jetbrains-mono.woff2",
  variable: "--font-mono",
  display: "swap",
});

import { Sidebar } from "@/components/Sidebar";
import { ToastProvider } from "@/components/ui/toast-context";
import { GlobalWebSocket } from "@/components/GlobalWebSocket";
import { ThemeProvider } from "@/components/ThemeProvider";

export const metadata: Metadata = {
  title: "Aviceda — IPsec VPN Traffic Analyzer",
  description: "AI-Powered IPsec VPN Protocol Analyzer & Automated Security Assessment Framework",
  icons: {
    icon: "/favicon.ico",
    apple: "/logo-square.png",
  },
  other: {
    "darkreader-lock": "true",
  },
};

export default function RootLayout({ children }: { children: React.ReactNode }) {
  return (
    <html
      lang="en"
      className={`${inter.variable} ${jetbrainsMono.variable} h-full antialiased`}
      suppressHydrationWarning
    >
      <body className="flex h-full overflow-hidden bg-background">
        <ThemeProvider attribute="class" defaultTheme="dark" enableSystem disableTransitionOnChange>
          <GlobalWebSocket />
          <ToastProvider>
            <Sidebar />
            <main className="flex-1 overflow-y-auto">
              {children}
            </main>
          </ToastProvider>
        </ThemeProvider>
      </body>
    </html>
  );
}
