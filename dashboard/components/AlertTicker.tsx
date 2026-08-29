"use client";

import React from "react";
import { AlertTriangle } from "lucide-react";
import { cn } from "@/lib/utils";

interface Alert {
  id: string;
  message: string;
  severity: "HIGH" | "CRITICAL";
  timestamp: string;
}

interface AlertTickerProps {
  alerts: Alert[];
  className?: string;
}

export function AlertTicker({ alerts, className }: AlertTickerProps) {
  if (!alerts || alerts.length === 0) {
    return (
      <div className={cn("flex h-10 w-full items-center px-4 bg-sidebar/50 border border-border/50 text-sm text-muted-foreground", className)}>
        No active critical alerts.
      </div>
    );
  }

  return (
    <div className={cn("flex h-10 w-full items-center overflow-hidden bg-critical/10 border border-critical/20", className)}>
      <div className="flex h-full items-center bg-critical px-3 font-semibold text-white">
        <AlertTriangle className="mr-2 h-4 w-4" />
        ALERTS
      </div>
      <div className="relative flex flex-1 items-center overflow-hidden h-full whitespace-nowrap">
        <div className="animate-marquee inline-block min-w-full">
          {alerts.map((alert) => (
            <span key={alert.id} className="mx-4 text-sm font-medium text-critical">
              <span className="opacity-70 mr-2 font-mono">[{new Date(alert.timestamp).toLocaleTimeString()}]</span>
              {alert.message}
            </span>
          ))}
          {/* Duplicate for seamless looping if alerts exist */}
          {alerts.length > 0 && alerts.map((alert) => (
            <span key={`dup-${alert.id}`} className="mx-4 text-sm font-medium text-critical">
              <span className="opacity-70 mr-2 font-mono">[{new Date(alert.timestamp).toLocaleTimeString()}]</span>
              {alert.message}
            </span>
          ))}
        </div>
      </div>
    </div>
  );
}
