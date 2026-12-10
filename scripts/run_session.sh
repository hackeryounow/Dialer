#!/bin/bash
# Deterministic probe: fresh Xvfb, app, wait for window, screenshots.
cd /root/5gc/UEPhone
pkill -f "release/uephone" 2>/dev/null
pkill -f "uvicorn api.main:app --host 127.0.0.1" 2>/dev/null
pkill Xvfb 2>/dev/null
sleep 2
rm -f /tmp/.X99-lock /tmp/shot-ims.png /tmp/shot-sip.png

Xvfb :99 -screen 0 1600x950x24 > /tmp/xvfb.log 2>&1 &
XPID=$!
for i in $(seq 1 20); do
  DISPLAY=:99 xdpyinfo > /dev/null 2>&1 && break
  sleep 0.5
done
echo "xvfb ready after ${i} tries"

export DISPLAY=:99
WEBKIT_DISABLE_DMABUF_RENDERER=1 WEBKIT_DISABLE_COMPOSITING_MODE=1 LIBGL_ALWAYS_SOFTWARE=1 \
  stdbuf -oL -eL ./src-tauri/target/release/uephone > /tmp/uephone-run.log 2>&1 &
APID=$!

# wait until the main window is mapped (max 25s)
for i in $(seq 1 50); do
  GEO=$(xdotool search --name "^Dialer" getwindowgeometry 2>/dev/null | grep Geometry | tail -1)
  if [ -n "$GEO" ]; then
    echo "main window up: $GEO (after ${i} polls)"
    break
  fi
  sleep 0.5
done
sleep 4   # let the frontend mount + backend health checks run

echo "=== window tree:"
xwininfo -root -tree | grep -iE "dialer" | head -4
scrot /tmp/shot-ims.png && echo IMS_SHOT_OK

# trigger "Register to 5G IMS" and observe attach signalling
xdotool mousemove 167 560 click 1
sleep 8
scrot /tmp/shot-attach.png && echo ATTACH_SHOT_OK

xdotool mousemove 735 27 click 1
sleep 2
scrot /tmp/shot-sip.png && echo SIP_SHOT_OK

kill $APID 2>/dev/null
sleep 1
kill $XPID 2>/dev/null
echo "PROBE_DONE"
