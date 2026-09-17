"use client";

import React, { useEffect, useState } from "react";
import { cn } from "@/lib/utils";
import { PieChart, Pie, Cell, ResponsiveContainer } from 'recharts';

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

  const chartData = {
    Risk: animatedScore * 100,
    Remaining: (1 - animatedScore) * 100
  };

  const colors = (index: number) => {
    // index 0 is Risk, index 1 is Remaining
    if (index === 1) return "transparent";
    return particleColor;
  };

  return (
    <div className={cn("relative flex flex-col items-center justify-center", className)} style={{ width: size, height: size }}>
      <div className="absolute inset-0" style={{ width: size, height: size }}>
        <ResponsiveContainer width="100%" height="100%">
          <PieChart>
            <Pie
              data={[
                { name: 'Risk', value: animatedScore * 100 },
                { name: 'Remaining', value: Math.max(0, (1 - animatedScore) * 100) }
              ]}
              cx="50%"
              cy="50%"
              innerRadius={size * 0.35}
              outerRadius={size * 0.45}
              startAngle={225}
              endAngle={-45}
              dataKey="value"
              stroke="none"
            >
              <Cell fill={particleColor} />
              <Cell fill="#27272a" />
            </Pie>
          </PieChart>
        </ResponsiveContainer>
      </div>
      <div className="absolute inset-0 flex flex-col items-center justify-center pointer-events-none">
        <span className="text-4xl font-bold font-mono tracking-tighter">
          {(animatedScore * 100).toFixed(0)}<span className="text-xl text-muted-foreground">/100</span>
        </span>
        <span className={cn("text-sm font-semibold tracking-widest", colorClass)}>
          {label}
        </span>
      </div>
    </div>
  );
}
