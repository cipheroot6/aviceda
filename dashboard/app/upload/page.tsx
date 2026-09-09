"use client";

import React, { useState } from "react";
import { Upload as UploadIcon, File, AlertCircle, CheckCircle2 } from "lucide-react";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { cn } from "@/lib/utils";
import { useRouter } from "next/navigation";
import { API_BASE } from "@/lib/api";

export default function UploadPage() {
  const [isDragging, setIsDragging] = useState(false);
  const [file, setFile] = useState<File | null>(null);
  const [isUploading, setIsUploading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [success, setSuccess] = useState<string | null>(null);
  const router = useRouter();

  const handleDragOver = (e: React.DragEvent) => {
    e.preventDefault();
    setIsDragging(true);
  };

  const handleDragLeave = () => {
    setIsDragging(false);
  };

  const handleDrop = (e: React.DragEvent) => {
    e.preventDefault();
    setIsDragging(false);
    
    if (e.dataTransfer.files && e.dataTransfer.files[0]) {
      const droppedFile = e.dataTransfer.files[0];
      validateAndSetFile(droppedFile);
    }
  };

  const handleFileChange = (e: React.ChangeEvent<HTMLInputElement>) => {
    if (e.target.files && e.target.files[0]) {
      validateAndSetFile(e.target.files[0]);
    }
  };

  const validateAndSetFile = (selectedFile: File) => {
    setError(null);
    setSuccess(null);
    if (!selectedFile.name.endsWith(".pcap") && !selectedFile.name.endsWith(".pcapng")) {
      setError("Please upload a valid .pcap or .pcapng file.");
      setFile(null);
      return;
    }
    setFile(selectedFile);
  };

  const handleUpload = async () => {
    if (!file) return;
    
    setIsUploading(true);
    setError(null);
    
    const formData = new FormData();
    formData.append("file", file);

    try {
      const response = await fetch(`${API_BASE}/upload`, {
        method: "POST",
        body: formData,
      });

      if (!response.ok) {
        const errorData = await response.json().catch(() => null);
        throw new Error(errorData?.detail || errorData?.error || `Upload failed (${response.status})`);
      }

      const data = await response.json();
      
      if (data.session_ids && data.session_ids.length > 0) {
        sessionStorage.setItem("latest_upload_sessions", JSON.stringify(data.session_ids));
      }

      setSuccess(`Parsed ${data.sessions || 0} sessions and ${data.flows || 0} flows. Redirecting to Analytics...`);
      
      // Wait a moment and then redirect to stats view
      setTimeout(() => {
        router.push("/stats?upload=1");
      }, 2500);

    } catch (err: unknown) {
      if (err instanceof Error) {
        setError(err.message);
      } else {
        setError("An unexpected error occurred.");
      }
    } finally {
      setIsUploading(false);
    }
  };

  return (
    <div className="flex flex-col h-full bg-background p-6 space-y-6">
      <div className="flex flex-col space-y-2">
        <h1 className="text-3xl font-bold tracking-tight">Upload PCAP</h1>
        <p className="text-muted-foreground">Upload a packet capture file for static analysis.</p>
      </div>

      <div className="flex-1 flex items-center justify-center mt-8">
        <div className="w-full max-w-2xl">
          <Card className="bg-card">
          <CardHeader>
            <CardTitle>File Upload</CardTitle>
            <CardDescription>Drag and drop a .pcap file here, or click to select.</CardDescription>
          </CardHeader>
          <CardContent>
            <div
              role="button"
              tabIndex={0}
              aria-label={file ? `Selected file: ${file.name}` : "Drop zone for PCAP file upload, or click to browse"}
              className={cn(
                "relative flex flex-col items-center justify-center p-12 mt-2 border-2 border-dashed rounded-lg transition-colors duration-200",
                isDragging ? "border-primary bg-primary/5" : "border-border hover:bg-muted/30"
              )}
              onDragOver={handleDragOver}
              onDragLeave={handleDragLeave}
              onDrop={handleDrop}
              onKeyDown={(e) => {
                if (e.key === 'Enter' || e.key === ' ') {
                  e.preventDefault();
                  const input = e.currentTarget.querySelector('input[type="file"]') as HTMLInputElement;
                  input?.click();
                }
              }}
            >
              <input
                type="file"
                className="absolute inset-0 w-full h-full opacity-0 cursor-pointer"
                accept=".pcap,.pcapng"
                onChange={handleFileChange}
                disabled={isUploading}
              />
              
              {!file ? (
                <>
                  <UploadIcon className="h-10 w-10 text-muted-foreground mb-4" />
                  <p className="text-sm font-medium">Drag & drop your PCAP here</p>
                  <p className="text-xs text-muted-foreground mt-1">or click to browse</p>
                </>
              ) : (
                <>
                  <File className="h-10 w-10 text-primary mb-4" />
                  <p className="text-sm font-medium font-mono">{file.name}</p>
                  <p className="text-xs text-muted-foreground mt-1">{(file.size / (1024 * 1024)).toFixed(2)} MB</p>
                </>
              )}
            </div>

            {error && (
              <div className="flex items-center gap-2 mt-4 p-3 rounded-md bg-destructive/10 text-critical text-sm">
                <AlertCircle className="h-4 w-4" />
                {error}
              </div>
            )}

            {success && (
              <div className="flex items-center gap-2 mt-4 p-3 rounded-md bg-safe/10 text-safe text-sm">
                <CheckCircle2 className="h-4 w-4" />
                {success}
              </div>
            )}

            <div className="mt-6 flex justify-end">
              <button
                className={cn(
                  "px-6 py-2 rounded-md font-medium text-sm transition-colors",
                  !file || isUploading
                    ? "bg-muted text-muted-foreground cursor-not-allowed"
                    : "bg-primary text-primary-foreground hover:bg-primary/90"
                )}
                onClick={handleUpload}
                disabled={!file || isUploading}
              >
                {isUploading ? (
                  <span className="flex items-center gap-2">
                    <div className="h-4 w-4 rounded-full border-2 border-current border-t-transparent animate-spin" />
                    Analyzing...
                  </span>
                ) : (
                  "Analyze PCAP"
                )}
              </button>
            </div>
            </CardContent>
          </Card>
        </div>
      </div>
    </div>
  );
}
