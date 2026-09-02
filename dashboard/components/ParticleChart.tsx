"use client";

import React, { useEffect, useRef } from "react";
import { ParticleChart as createParticleChart, ChartOptions, Chart, ChartData } from "particle-charts";

interface ParticleChartProps extends ChartOptions {
  className?: string;
  data: ChartData;
}

export function ParticleChart({ className, ...config }: ParticleChartProps) {
  const containerRef = useRef<HTMLDivElement>(null);
  const chartRef = useRef<Chart | null>(null);

  useEffect(() => {
    if (!containerRef.current) return;

    if (!chartRef.current) {
      // Create chart instance
      chartRef.current = createParticleChart(containerRef.current, {
        ...config,
        theme: 'dark', // Force dark theme to match our dashboard
      });
    } else {
      // Update data and options
      chartRef.current.update(config.data, {
        ...config,
        theme: 'dark'
      });
    }

    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [config.data, config.type]); // React on data or type changes

  useEffect(() => {
    // Cleanup on unmount
    return () => {
      if (chartRef.current) {
        chartRef.current.destroy();
        chartRef.current = null;
      }
    };
  }, []);

  return <div ref={containerRef} className={className} />;
}
