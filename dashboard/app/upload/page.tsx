"use client";

import React, { useState, useRef } from "react";
import { Upload as UploadIcon, File, AlertCircle, CheckCircle2, FileArchive, Zap, Database, Search, ChevronRight, Activity } from "lucide-react";
import { Card, CardContent, CardHeader, CardTitle, CardDescription } from "@/components/ui/card";
import { Badge } from "@/components/ui/badge";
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
  const inputRef = useRef<HTMLInputElement>(null);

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
      validateAndSetFile(e.dataTransfer.files[0]);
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
      setError("Unsupported file format. Please provide a standard .pcap or .pcapng binary.");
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
        throw new Error(errorData?.detail || errorData?.error || `HTTP ${response.status}`);
      }

      const data = await response.json();
      
      if (data.session_ids && data.session_ids.length > 0) {
        sessionStorage.setItem("latest_upload_sessions", JSON.stringify(data.session_ids));
      }

      setSuccess(`Successfully parsed ${data.sessions || 0} sessions and ${data.flows || 0} flows. Initializing analysis...`);
      
      setTimeout(() => {
        router.push("/ai?upload=1");
      }, 1500);

    } catch (err: unknown) {
      if (err instanceof Error) {
        setError(`Processing failed: ${err.message}`);
      } else {
        setError("A fatal error occurred during packet processing.");
      }
    } finally {
      setIsUploading(false);
    }
  };

  return (
    <div className="flex flex-col bg-background p-6 lg:p-8 space-y-4 h-full">
      
      {/* Header */}
      <div className="flex flex-col space-y-1 pb-2 border-b border-border/50">
        <h1 className="text-xl font-bold tracking-tight flex items-center gap-2">
          <FileArchive className="h-6 w-6 text-primary" /> Static PCAP Analysis
        </h1>
        <p className="text-xs text-muted-foreground">
          Upload packet capture binaries for deterministic rule evaluation and machine learning inference.
        </p>
      </div>

      <div className="flex-1 flex flex-col items-center justify-center py-10">
        
        <Card className="bg-card w-full max-w-2xl flex flex-col shadow-sm border-border/50">
          <CardHeader className="p-4 pb-2 border-b border-border/50 bg-muted/20">
            <CardTitle className="text-sm font-bold flex items-center gap-2">
              <UploadIcon className="h-4 w-4 text-primary" /> File Ingestion Module
            </CardTitle>
          </CardHeader>
          <CardContent className="p-8 flex-1 flex flex-col justify-center items-center">
            
            <div
              role="button"
              tabIndex={0}
              onClick={() => inputRef.current?.click()}
              onDragOver={handleDragOver}
              onDragLeave={handleDragLeave}
              onDrop={handleDrop}
              className={cn(
                "w-full flex flex-col items-center justify-center p-12 border-2 border-dashed rounded-lg transition-all duration-200 cursor-pointer bg-muted/10",
                isDragging ? "border-primary bg-primary/5 scale-[1.02]" : "border-border/60 hover:border-primary/50 hover:bg-muted/30",
                file && !isUploading && "border-primary/50 bg-primary/5"
              )}
            >
              <input
                ref={inputRef}
                type="file"
                className="hidden"
                accept=".pcap,.pcapng"
                onChange={handleFileChange}
                disabled={isUploading}
              />
              
              {!file ? (
                <div className="flex flex-col items-center text-center space-y-2">
                  <div className="h-12 w-12 rounded-full bg-muted flex items-center justify-center mb-2 group-hover:bg-primary/20 transition-colors">
                    <UploadIcon className="h-6 w-6 text-muted-foreground" />
                  </div>
                  <p className="text-sm font-semibold">Click or drag PCAP file to this area</p>
                  <p className="text-xs text-muted-foreground max-w-xs">
                    Strictly requires standard libpcap (.pcap) or PCAP Next Generation (.pcapng) binaries.
                  </p>
                </div>
              ) : (
                <div className="flex flex-col items-center text-center space-y-3 w-full">
                  <File className={cn("h-12 w-12", isUploading ? "text-primary animate-pulse" : "text-primary")} />
                  <div>
                    <p className="text-sm font-bold font-mono break-all">{file.name}</p>
                    <Badge variant="secondary" className="mt-2 text-[10px] font-mono">
                      {(file.size / 1024 / 1024).toFixed(2)} MB
                    </Badge>
                  </div>
                </div>
              )}
            </div>

            {/* Status and Action */}
            <div className="w-full mt-6 space-y-4">
              {error && (
                <div className="flex items-center gap-2 p-3 rounded-md bg-destructive/10 border border-destructive/20 text-destructive text-xs">
                  <AlertCircle className="h-4 w-4 shrink-0" />
                  <span className="font-medium">{error}</span>
                </div>
              )}

              {success && (
                <div className="flex items-center gap-2 p-3 rounded-md bg-safe/10 border border-safe/20 text-safe text-xs">
                  <CheckCircle2 className="h-4 w-4 shrink-0" />
                  <span className="font-medium">{success}</span>
                </div>
              )}

              <button
                className={cn(
                  "w-full py-2.5 rounded-md font-semibold text-sm transition-all flex items-center justify-center gap-2",
                  !file || isUploading
                    ? "bg-muted text-muted-foreground cursor-not-allowed"
                    : "bg-primary text-primary-foreground hover:bg-primary/90 shadow-sm"
                )}
                onClick={(e) => { e.stopPropagation(); handleUpload(); }}
                disabled={!file || isUploading}
              >
                {isUploading ? (
                  <>
                    <div className="h-4 w-4 rounded-full border-2 border-current border-t-transparent animate-spin" />
                    Parsing Payload...
                  </>
                ) : (
                  <>
                    Execute Analysis <ChevronRight className="h-4 w-4" />
                  </>
                )}
              </button>
            </div>

          </CardContent>
        </Card>
      </div>
    </div>
  );
}
