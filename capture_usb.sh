#!/bin/sh
# Record all USB traffic on the bus a HiBy / TempoTec device is on, for protocol analysis.
#   ./capture_usb.sh [output.pcap]      (asks for your sudo password; stop with Ctrl-C)
#   BUS=3 ./capture_usb.sh              (pick the USB bus yourself; see lsusb)
# The recording holds everything on that bus. Trim it to the device before sharing:
#   python3 tools/usbmon_pcap.py summary FILE, then python3 tools/usbmon_pcap.py filter FILE OUT DEVS
# Uses the kernel's usbmon + tcpdump. Traffic passed through to a VM via SPICE/usbredir is
# still visible here, because the redirection runs on this host through libusb.
set -eu
OUT="${1:-$HOME/hiby-capture.pcap}"
BUS=${BUS:-$(lsusb | awk '/ID (32bb|0a12|4c4a|22e1|3302):/ {sub(/^0*/, "", $2); print $2; exit}')}
if [ -z "$BUS" ]; then
    echo "no HiBy, TempoTec, Qualcomm or JieLi device found; connect it, or set BUS=N" >&2
    exit 1
fi
echo "Capturing USB bus $BUS to $OUT (Ctrl-C to stop)"
sudo modprobe usbmon
sudo tcpdump -i "usbmon$BUS" -s 0 -U -Z "$(id -un)" -w "$OUT"
