/**
 * kit.ts — shared types/constants for the console UI primitives.
 */

export const MONO = "Consolas, 'Liberation Mono', Menlo, monospace";

export type Tone = 'green' | 'gray' | 'amber' | 'red' | 'blue';

/** environment lamp state reported by the active panel to the console header */
export interface EnvStatus {
  tone: Tone;
  title: string;
  sub: string;
}

export const TONE_FG: Record<Tone, string> = {
  green: '#4ade80',
  gray: '#94a3b8',
  amber: '#fbbf24',
  red: '#f87171',
  blue: '#60a5fa',
};
export const TONE_BG: Record<Tone, string> = {
  green: 'rgba(34,197,94,0.12)',
  gray: 'rgba(148,163,184,0.10)',
  amber: 'rgba(250,173,20,0.12)',
  red: 'rgba(239,68,68,0.12)',
  blue: 'rgba(59,130,246,0.12)',
};
export const TONE_BORDER: Record<Tone, string> = {
  green: 'rgba(34,197,94,0.35)',
  gray: 'rgba(148,163,184,0.22)',
  amber: 'rgba(250,173,20,0.35)',
  red: 'rgba(239,68,68,0.35)',
  blue: 'rgba(59,130,246,0.35)',
};

export function toneFg(t: Tone): string {
  return TONE_FG[t];
}

export interface LogEntry {
  time: string;
  level: 'info' | 'success' | 'warning' | 'error';
  message: string;
}

export function logTime(d = new Date()): string {
  const p = (n: number, w = 2) => String(n).padStart(w, '0');
  return `${p(d.getHours())}:${p(d.getMinutes())}:${p(d.getSeconds())}.${p(d.getMilliseconds(), 3)}`;
}

export function fmtDuration(s: number): string {
  return `${String(Math.floor(s / 60)).padStart(2, '0')}:${String(s % 60).padStart(2, '0')}`;
}
