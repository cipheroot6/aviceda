"use client";

import React, { useEffect, useState } from "react";
import { cn } from "@/lib/utils";
import { ParticleChart } from "./ParticleChart";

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

  let colorClass = "text-safe";
  let particleColor = "#2EC4B6"; // safe
  let label = "SAFE";
  if (animatedScore >= 0.7) {
    colorClass = "text-critical";
    particleColor = "#E63946"; // critical
    label = "CRITICAL";
  } else if (animatedScore >= 0.35) {
    colorClass = "text-warn";
    particleColor = "#F4A261"; // warn
    label = "WARN";
  }

  const chartData = [
    { name: "Risk", value: animatedScore * 100 },
    { name: "Remaining", value: (1 - animatedScore) * 100 }
  ];

  const colors = (index: number, item: any) => {
    // If the slice is 'Remaining', make the particles invisible
    if (item && item.name === "Remaining") return "#00000000";
    return particleColor;
  };

  return (
    <div className={cn("relative flex flex-col items-center justify-center", className)} style={{ width: size, height: size }}>
      <div className="absolute inset-0" style={{ width: size, height: size }}>
        <ParticleChart
          className="w-full h-full"
          type="donut"
          data={chartData}
          colors={colors}
          showLegend={false}
          particleBloom={0.8}
          pie={{ center: 'none' }}
        />
      </div>
      <div className="absolute inset-0 flex flex-col items-center justify-center pointer-events-none">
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
