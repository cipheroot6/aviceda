"use client";

import React, { useEffect, useState } from "react";
import { cn } from "@/lib/utils";

interface RiskGaugeProps {
  score: number; // 0 to 1
  className?: string;
  size?: number;
}

export function RiskGauge({ score, className, size = 200 }: RiskGaugeProps) {
  const [animatedScore, setAnimatedScore] = useState(0);

  useEffect(() => {
    const timer = setTimeout(() => setAnimatedScore(score), 50);
    return () => clearTimeout(timer);
  }, [score]);

  const strokeWidth = size * 0.1;
  const radius = (size - strokeWidth) / 2;
  const circumference = radius * 2 * Math.PI;
  const offset = circumference - animatedScore * circumference;

  let colorClass = "text-safe";
  let label = "SAFE";
  if (animatedScore >= 0.7) {
    colorClass = "text-critical";
    label = "CRITICAL";
  } else if (animatedScore >= 0.35) {
    colorClass = "text-warn";
    label = "WARN";
  }

  return (
    <div className={cn("relative flex flex-col items-center justify-center", className)} style={{ width: size, height: size }}>
      <svg width={size} height={size} className="-rotate-90 transform">
        <circle
          cx={size / 2}
          cy={size / 2}
          r={radius}
          fill="transparent"
          stroke="currentColor"
          strokeWidth={strokeWidth}
          className="text-muted/30"
        />
        <circle
          cx={size / 2}
          cy={size / 2}
          r={radius}
          fill="transparent"
          stroke="currentColor"
          strokeWidth={strokeWidth}
          strokeDasharray={circumference}
          strokeDashoffset={offset}
          className={cn("transition-all duration-1000 ease-out", colorClass)}
          strokeLinecap="round"
        />
      </svg>
      <div className="absolute inset-0 flex flex-col items-center justify-center">
        <span className="text-4xl font-bold font-mono tracking-tighter">
          {(animatedScore * 100).toFixed(0)}
        </span>
        <span className={cn("text-sm font-semibold tracking-widest", colorClass)}>
          {label}
        </span>
      </div>
    </div>
  );
}
