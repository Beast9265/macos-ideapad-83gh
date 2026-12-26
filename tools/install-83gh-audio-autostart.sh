#!/bin/bash
set -euo pipefail
test "$(uname -s)" = Darwin
# Install an opt-in startup job for the tested Audio v2 boot.
tmp="$(mktemp -d /tmp/83gh-audio-autostart.XXXXXX)"
trap 'rm -rf "$tmp"' EXIT
cat > "$tmp/83gh-audio-start" <<'START'
#!/bin/bash
set -euo pipefail
export PATH=/usr/bin:/bin:/usr/sbin:/sbin
as() { sysctl -b debug.x1_audio_status 2>/dev/null | tr -d '\000'; }
ps() { sysctl -b debug.x1_adsp_pas_status 2>/dev/null | tr -d '\000'; }
wait_for() {
    local kind="$1" wanted="$2" attempts="$3" s
    for ((i=0;i<attempts;i++)); do
        if [ "$kind" = audio ]; then s="$(as || true)"; else s="$(ps || true)"; fi
        case "$s" in
            *"st=-"*) echo "Audio startup halted: $s"; return 1;;
            *"$wanted"*) echo "$s"; return 0;;
        esac
        sleep 1
    done
    echo "Audio startup timed out: $s"
    return 1
}
# No changes on the known-good fallback or a boot with audio disabled.
args="$(sysctl -n kern.bootargs)"
case " $args " in *" x1-audio=1 "*) ;; *) echo "Audio test boot not selected"; exit 0;; esac
for ((i=0;i<60;i++)); do
    s="$(as || true)"
    case "$s" in *"mode=1 "*) break;; esac
    sleep 1
done
case "$s" in
    *"mode=1 st=70 "*) echo "Audio already running"; exit 0;;
    *"mode=1 st=1 "*) ;;
    *) echo "Unexpected audio state; no changes: $s"; exit 1;;
esac
fw=/private/var/firmware/qcom/x1p42100/LENOVO/83GH
[ -r "$fw/qcadsp8380.mbn" ] && [ -r "$fw/adsp_dtbs.elf" ]
p="$(ps)"
case "$p" in
    *"st=12 run=0 err=0 class=OK "*) ;;
    *"st=0 "*|*"st=1 "*) sysctl -w debug.x1_adsp_pas=2;;
    *) echo "Unexpected ADSP state: $p"; exit 1;;
esac
wait_for pas "st=12 run=0 err=0 class=OK " 90
sysctl -w debug.x1_audio_ctrl=10
wait_for audio "st=15 err=0 " 30
sysctl -w debug.x1_audio_ctrl=20
wait_for audio "st=35 err=0 " 60
s="$(as)"
case "$s" in *"prm=0x79f("*) ;; *) echo "Incomplete clock votes: $s"; exit 1;; esac
sysctl -w debug.x1_audio_ctrl=30
wait_for audio "st=50 err=0 " 45
s="$(as)"
case "$s" in *"rail=0x3 "*"n=2,"*) ;; *) echo "Speaker topology mismatch: $s"; exit 1;; esac
sysctl -w debug.x1_audio_ctrl=40
wait_for audio "st=70 err=0 " 60
s="$(as)"
case "$s" in *"spk(ok=1,"*) ;; *) echo "Speaker graph failed: $s"; exit 1;; esac
killall coreaudiod || true
echo "83GH audio ready"
START
cat > "$tmp/org.83gh.audio-start.plist" <<'PLIST'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key><string>org.83gh.audio-start</string>
    <key>ProgramArguments</key>
    <array><string>/usr/local/libexec/83gh-audio-start</string></array>
    <key>RunAtLoad</key><true/>
    <key>ProcessType</key><string>Background</string>
    <key>StandardOutPath</key><string>/private/var/log/83gh-audio-start.log</string>
    <key>StandardErrorPath</key><string>/private/var/log/83gh-audio-start.log</string>
</dict>
</plist>
PLIST
plutil -lint "$tmp/org.83gh.audio-start.plist"
bash -n "$tmp/83gh-audio-start"
sudo mkdir -p /usr/local/libexec /Library/LaunchDaemons
if sudo test -e /Library/LaunchDaemons/org.83gh.audio-start.plist || sudo test -e /usr/local/libexec/83gh-audio-start; then
    echo "Audio startup job already exists; refusing to overwrite it."
    exit 1
fi
sudo install -o root -g wheel -m 0755 "$tmp/83gh-audio-start" /usr/local/libexec/83gh-audio-start
sudo install -o root -g wheel -m 0644 "$tmp/org.83gh.audio-start.plist" /Library/LaunchDaemons/org.83gh.audio-start.plist
sudo launchctl bootstrap system /Library/LaunchDaemons/org.83gh.audio-start.plist
echo "83GH AUDIO AUTOSTART INSTALLED"
