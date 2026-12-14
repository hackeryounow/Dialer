/**
 * api.ts — REST client for the simulated-phone control surface.
 * Mirrors the RANtern /api/phones/* endpoints.
 */
import { apiUrl } from './backend';

export interface PhoneSimConfig {
  imsi?: string;
  ki?: string;
  opc?: string;
  msisdn?: string;
  mcc?: string;
  mnc?: string;
  core_address?: string;
  pcscf_address?: string;
  epdg_address?: string;
  upf_address?: string;
  gnb_address?: string;
  sip_password?: string;
  rat?: string; // "5g" (NGAP→AMF, VoNR) | "4g" (S1AP→MME, VoLTE) | "vowifi" (SWu→ePDG, VoWiFi)
  auto_answer?: boolean;
}

async function request<T = any>(method: string, path: string, body?: any): Promise<T> {
  const r = await fetch(await apiUrl(path), {
    method,
    headers: body !== undefined ? { 'Content-Type': 'application/json' } : undefined,
    body: body !== undefined ? JSON.stringify(body) : undefined,
  });
  if (!r.ok) {
    let detail = `${r.status} ${r.statusText}`;
    try {
      const j = await r.json();
      if (j?.detail) detail = typeof j.detail === 'string' ? j.detail : JSON.stringify(j.detail);
    } catch {
      /* keep status text */
    }
    throw new Error(detail);
  }
  return r.json();
}

export const healthCheck = () => request('GET', '/api/health');
export const listPhones = () => request('GET', '/api/phones');
export const acquirePhone = (phoneId: string) => request('POST', `/api/phones/${phoneId}/acquire`);
export const releasePhone = (phoneId: string) => request('DELETE', `/api/phones/${phoneId}`);
export const getPhoneState = (phoneId: string) => request('GET', `/api/phones/${phoneId}/state`);
export const getPhoneDefaults = (phoneId: string) => request('GET', `/api/phones/${phoneId}/defaults`);
export const setPhoneAirplane = (phoneId: string, enabled: boolean, sim?: PhoneSimConfig) =>
  request('POST', `/api/phones/${phoneId}/airplane`, { enabled, sim });
export const phoneDial = (phoneId: string, callee: string) =>
  request('POST', `/api/phones/${phoneId}/dial`, { callee });
export const phoneHangup = (phoneId: string) => request('POST', `/api/phones/${phoneId}/hangup`);
export const phoneAnswer = (phoneId: string) => request('POST', `/api/phones/${phoneId}/answer`);
export const phoneReject = (phoneId: string) => request('POST', `/api/phones/${phoneId}/reject`);
export const phoneAutoAnswer = (phoneId: string, enabled: boolean) =>
  request('POST', `/api/phones/${phoneId}/auto-answer`, { enabled });
export const phoneMute = (phoneId: string, enabled: boolean) =>
  request('POST', `/api/phones/${phoneId}/mute`, { enabled });
export const phonePing = (phoneId: string, target?: string) =>
  request('POST', `/api/phones/${phoneId}/ping`, { target });
export const phoneTraffic = (phoneId: string, burst = 20, target = '8.8.8.8', port = 33434) =>
  request('POST', `/api/phones/${phoneId}/traffic`, { burst, target, port });

// ── Backend SIP softphone (/api/sip/*) ─────────────────────────────
// Signalling (UDP/TCP/WebSocket) and audio (classic RTP + WebRTC DTLS-SRTP)
// run in the local Python sidecar via GStreamer, independent of webview RTC.

export interface SipBackendState {
  registered: boolean;
  registering: boolean;
  registration_state: 'unregistered' | 'registering' | 'registered' | 'failed';
  registration_error: string | null;
  registered_at: number | null;
  expires: number;
  extension: string;
  domain: string;
  contact_uri: string;
  connection_status: 'disconnected' | 'connecting' | 'connected';
  call_state: 'idle' | 'calling' | 'ringing' | 'incoming' | 'connected' | 'on-hold';
  call_peer: string;
  call_direction: '' | 'outbound' | 'inbound';
  call_end_reason: string;
  connected_at: number | null;
  media: SipBackendRtp | null;
}

export interface SipBackendRtp {
  codec: string;
  local_addr: string;
  remote_addr: string;
  packets_sent: number;
  bytes_sent: number;
  packets_received: number;
  bytes_received: number;
  jitter: number;
  packet_loss: number;
  rtt: number;
  audio_backend?: string;
}

export interface SipBackendLog {
  level: string;
  message: string;
  time: string;
}

export const sipGetState = () => request<SipBackendState>('GET', '/api/sip/state');
export const sipGetLogs = () => request<{ logs: SipBackendLog[] }>('GET', '/api/sip/logs');
export const sipProbe = (serverUrl: string) =>
  request('POST', '/api/sip/probe', { server_url: serverUrl });
export const sipRegister = (payload: {
  server_url: string;
  extension: string;
  password: string;
  display_name?: string;
}) => request<SipBackendState>('POST', '/api/sip/register', payload);
export const sipUnregister = () => request<SipBackendState>('POST', '/api/sip/unregister');
export const sipDial = (callee: string) =>
  request<SipBackendState>('POST', '/api/sip/dial', { callee });
export const sipHangup = () => request<SipBackendState>('POST', '/api/sip/hangup');
export const sipAnswer = () => request<SipBackendState>('POST', '/api/sip/answer');
export const sipReject = () => request<SipBackendState>('POST', '/api/sip/reject');
export const sipMute = (muted: boolean) =>
  request<SipBackendState>('POST', '/api/sip/mute', { muted });
export const sipHold = (held: boolean) =>
  request<SipBackendState>('POST', '/api/sip/hold', { held });
