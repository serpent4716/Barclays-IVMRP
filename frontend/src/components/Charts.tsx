import {
  Chart as ChartJS,
  ArcElement,
  CategoryScale,
  LinearScale,
  PointElement,
  LineElement,
  BarElement,
  Tooltip,
  Legend,
  Filler,
} from 'chart.js';
import { Doughnut, Bar, Line } from 'react-chartjs-2';

ChartJS.register(
  ArcElement,
  CategoryScale,
  LinearScale,
  PointElement,
  LineElement,
  BarElement,
  Tooltip,
  Legend,
  Filler
);

export { Doughnut, Bar, Line };

export const URGENCY_COLORS: Record<string, string> = {
  EMERGENCY: '#ef4444',
  CRITICAL: '#ef4444',
  HIGH: '#f59e0b',
  MEDIUM: '#3b82f6',
  LOW: '#10b981',
};

export const PALETTE = ['#10b981', '#3b82f6', '#f59e0b', '#ef4444', '#8b5cf6', '#06b6d4', '#ec4899'];

export function countBy<T extends Record<string, unknown>>(
  rows: T[],
  key: keyof T,
  fallback = 'Unknown'
): { labels: string[]; values: number[] } {
  const counts: Record<string, number> = {};
  for (const r of rows) {
    const k = String(r[key] ?? fallback) || fallback;
    counts[k] = (counts[k] || 0) + 1;
  }
  const labels = Object.keys(counts);
  return { labels, values: labels.map((l) => counts[l]) };
}
