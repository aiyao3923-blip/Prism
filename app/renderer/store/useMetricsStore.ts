import { create } from 'zustand'
import type { LiveMetricItem, MetricsBatchPayload } from '../../shared/ipc-contracts'

interface MetricsStoreState {
  liveMetrics: Record<string, LiveMetricItem>
  lastBatchAt: number
  applyBatch: (batch: MetricsBatchPayload) => void
  clear: () => void
}

export const useMetricsStore = create<MetricsStoreState>((set) => ({
  liveMetrics: {},
  lastBatchAt: 0,
  applyBatch: (batch) =>
    set((prev) => ({
      lastBatchAt: batch.ts,
      liveMetrics: { ...prev.liveMetrics, ...batch.profiles },
    })),
  clear: () => set({ liveMetrics: {}, lastBatchAt: 0 }),
}))
