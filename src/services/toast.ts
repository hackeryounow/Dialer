/**
 * toast.ts — minimal transient notifications (replaces antd `message`).
 */
import { reactive } from 'vue';

export type ToastKind = 'success' | 'error' | 'warning' | 'info';

export interface ToastItem {
  id: number;
  kind: ToastKind;
  text: string;
}

export const toasts = reactive<ToastItem[]>([]);
let seq = 0;

export function toast(kind: ToastKind, text: string, ttlMs = 3200) {
  const id = ++seq;
  toasts.push({ id, kind, text });
  setTimeout(() => {
    const i = toasts.findIndex((t) => t.id === id);
    if (i >= 0) toasts.splice(i, 1);
  }, ttlMs);
}

export const toastSuccess = (t: string) => toast('success', t);
export const toastError = (t: string) => toast('error', t, 4200);
export const toastWarning = (t: string) => toast('warning', t);
export const toastInfo = (t: string) => toast('info', t);
