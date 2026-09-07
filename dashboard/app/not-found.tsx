import Link from "next/link";
import { FileQuestion, ArrowLeft } from "lucide-react";
import { Button } from "@/components/ui/button";

export default function NotFound() {
  return (
    <div className="flex h-[80vh] w-full flex-col items-center justify-center p-4">
      <div className="flex flex-col items-center text-center max-w-md gap-6">
        <div className="rounded-full bg-muted p-6">
          <FileQuestion className="h-12 w-12 text-muted-foreground" />
        </div>
        <div className="space-y-2">
          <h1 className="text-4xl font-bold tracking-tight">404</h1>
          <h2 className="text-xl font-medium text-muted-foreground">Page Not Found</h2>
        </div>
        <p className="text-sm text-muted-foreground">
          The page or resource you are looking for does not exist or has been moved.
        </p>
        <Button asChild className="mt-4 flex items-center gap-2">
          <Link href="/">
            <ArrowLeft className="h-4 w-4" />
            Back to Dashboard
          </Link>
        </Button>
      </div>
    </div>
  );
}
