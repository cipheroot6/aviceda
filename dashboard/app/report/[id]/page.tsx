"use client";

import React, { useState } from "react";
import { useParams } from "next/navigation";
import { Document, Page, pdfjs } from 'react-pdf';
import { FileText, Download, LayoutTemplate, AlertCircle, Loader2 } from "lucide-react";
import { Card, CardContent, CardHeader, CardTitle, CardDescription } from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import { API_BASE } from "@/lib/api";

import 'react-pdf/dist/Page/AnnotationLayer.css';
import 'react-pdf/dist/Page/TextLayer.css';

// Ensure the pdfjs worker is loaded locally for Next.js App Router (strictly air-gapped, no CDN)
pdfjs.GlobalWorkerOptions.workerSrc = '/pdf.worker.min.mjs';

export default function ReportPage() {
  const params = useParams();
  const sessionId = params.id as string;
  
  const [numPages, setNumPages] = useState<number>();
  const [error, setError] = useState<string | null>(null);

  const pdfUrl = `${API_BASE}/report/${sessionId}/pdf`;
  const technicalPdfUrl = `${API_BASE}/report/${sessionId}/technical/pdf`;
  const htmlUrl = `${API_BASE}/report/${sessionId}/html`;

  function onDocumentLoadSuccess({ numPages }: { numPages: number }): void {
    setNumPages(numPages);
    setError(null);
  }

  function onDocumentLoadError(error: Error) {
    console.error("PDF load error:", error);
    setError("Failed to load PDF. The session might not exist or the backend is offline.");
  }

  return (
    <div className="flex flex-col bg-background p-6 space-y-6 max-w-7xl mx-auto w-full">
      <div className="flex flex-col md:flex-row md:items-end justify-between gap-4">
        <div className="flex flex-col space-y-2">
          <h1 className="text-xl font-bold tracking-tight flex items-center gap-2">
            <FileText className="h-8 w-8 text-primary" /> Session Report
          </h1>
          <p className="text-muted-foreground font-mono text-sm">
            ID: {sessionId}
          </p>
        </div>
        
        <div className="flex gap-2">
          <Button 
            variant="outline" 
            onClick={() => window.open(htmlUrl, "_blank")}
            className="flex items-center gap-2"
          >
            <LayoutTemplate className="h-4 w-4" />
            View HTML (Jinja2)
          </Button>
          <Button 
            onClick={() => window.open(technicalPdfUrl, "_blank")}
            className="flex items-center gap-2"
          >
            <Download className="h-4 w-4" />
            Full Technical PDF
          </Button>
        </div>
      </div>

      <Card className="bg-card flex-1 min-h-[600px] flex flex-col">
        <CardHeader>
          <CardTitle className="text-sm flex items-center gap-2">
            Executive Summary PDF Preview
          </CardTitle>
          <CardDescription>
            Rendered via react-pdf. For full details, download the technical report.
          </CardDescription>
        </CardHeader>
        <CardContent className="flex-1 flex flex-col items-center justify-start overflow-y-auto bg-[#171717] rounded-md p-4 mx-6 mb-6">
          {error && (
            <div className="flex flex-col items-center justify-center h-full text-muted-foreground gap-4">
              <AlertCircle className="h-10 w-10 text-destructive" />
              <p>{error}</p>
              <div className="flex gap-2 mt-2">
                <Button variant="secondary" onClick={() => window.open(pdfUrl, "_blank")}>
                  Try Direct Download
                </Button>
              </div>
            </div>
          )}
          
          <div className="max-w-[800px] w-full shadow-2xl">
            <Document 
              file={pdfUrl} 
              onLoadSuccess={onDocumentLoadSuccess}
              onLoadError={onDocumentLoadError}
              options={{
                cMapUrl: '/cmaps/',
                cMapPacked: true,
                standardFontDataUrl: '/standard_fonts/'
              }}
              loading={
                <div className="flex items-center justify-center p-20 text-muted-foreground">
                  <Loader2 className="h-8 w-8 animate-spin" />
                </div>
              }
            >
              {Array.from(new Array(numPages || 0), (el, index) => (
                <div key={`page_${index + 1}`} className="mb-4">
                  <Page 
                    pageNumber={index + 1} 
                    renderTextLayer={true}
                    renderAnnotationLayer={true}
                    width={800}
                    className="bg-white"
                  />
                </div>
              ))}
            </Document>
          </div>
        </CardContent>
      </Card>
    </div>
  );
}
