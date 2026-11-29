import '@testing-library/jest-dom';
import { vi } from 'vitest';

vi.mock('react-chartjs-2', () => ({
  Doughnut: () => null,
  Bar: () => null,
  Line: () => null,
}));

class ResizeObserverStub {
  observe() {}
  unobserve() {}
  disconnect() {}
}

globalThis.ResizeObserver = ResizeObserverStub as unknown as typeof ResizeObserver;
