/**
 * useRingback.ts — local ringback tone while a call is ringing
 * (the simulated phone's audio is not real RTP, so we synthesize the
 * 425 Hz ringback cadence locally with WebAudio).
 */
import { watch, onUnmounted, type Ref } from 'vue';

export function useRingback(active: Ref<boolean>) {
  let ctx: AudioContext | null = null;
  let osc: OscillatorNode | null = null;
  let gain: GainNode | null = null;
  let timer: ReturnType<typeof setInterval> | null = null;

  function start() {
    if (ctx) return;
    try {
      ctx = new AudioContext();
      osc = ctx.createOscillator();
      gain = ctx.createGain();
      osc.frequency.value = 425;
      gain.gain.value = 0;
      osc.connect(gain).connect(ctx.destination);
      osc.start();
      let on = true;
      gain.gain.setValueAtTime(0.08, ctx.currentTime);
      timer = setInterval(() => {
        on = !on;
        gain!.gain.setValueAtTime(on ? 0.08 : 0, ctx!.currentTime);
      }, 1000);
    } catch {
      /* audio unavailable */
    }
  }

  function stop() {
    if (timer) clearInterval(timer);
    timer = null;
    try {
      osc?.stop();
      ctx?.close();
    } catch {
      /* noop */
    }
    ctx = null;
    osc = null;
    gain = null;
  }

  watch(
    active,
    (a) => {
      if (a) start();
      else stop();
    },
    { immediate: true },
  );
  onUnmounted(stop);
}
