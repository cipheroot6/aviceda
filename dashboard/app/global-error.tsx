"use client";

import { AlertCircle } from "lucide-react";

export default function GlobalError({
  error,
  reset,
}: {
  error: _Error & { digest?: string };
  reset: () => void;
}) {
  return (
    <html>
      <body className="bg-background text-foreground h-screen flex items-center justify-center font-sans">
        <div className="flex flex-col items-center gap-4 max-w-md text-center p-6 border rounded-lg shadow-lg bg-card">
          <AlertCircle className="h-10 w-10 text-destructive" />
          <h2 className="text-2xl font-bold tracking-tight">Critical Error</h2>
          <p className="text-muted-foreground">
            A fatal error occurred at the root of the application.
          </p>
          <button
            className="px-4 py-2 bg-primary text-primary-foreground rounded-md hover:bg-primary/90 transition-colors mt-2"
            onClick={() => reset()}
          >
            Try again
          </button>
        </div>
      </body>
    </html>
  );
}
