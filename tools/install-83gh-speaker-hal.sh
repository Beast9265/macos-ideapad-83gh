#!/bin/bash
set -euo pipefail
# Build upstream BSD-licensed HAL with 83GH speaker-only properties.
ref=bc2de4b749468e97e4e0ac5f9ed1394983eb52ad
base="https://raw.githubusercontent.com/FlintyLemming/snapdragon-hackintosh-x1/$ref/tools/stage1-kc/native-audio"
test "$(uname -s)" = Darwin
test "$(uname -m)" = arm64
status="$(sysctl -b debug.x1_audio_status | tr -d '\000')"
case "$status" in
    *"st=70 "*"spk(ok=1,"*) ;;
    *) echo "Speaker kernel service is not ready"; printf '%s\n' "$status"; exit 1;;
esac
work="$(mktemp -d /tmp/83gh-hal.XXXXXX)"
trap 'rm -rf "$work"' EXIT
mkdir -p "$work/hal" "$work/X1Audio.driver/Contents/MacOS"
curl -fLsS "$base/X1AudioAbi.h" -o "$work/X1AudioAbi.h"
curl -fLsS "$base/hal/X1AudioPlugIn.c" -o "$work/hal/X1AudioPlugIn.c"
curl -fLsS "$base/hal/Info.plist" -o "$work/X1Audio.driver/Contents/Info.plist"
python3 - "$work/hal/X1AudioPlugIn.c" <<'PY'
import sys
from pathlib import Path
p=Path(sys.argv[1])
s=p.read_text()
def one(a,b):
    global s
    if s.count(a)!=1: raise SystemExit("Unexpected source: "+a[:100])
    s=s.replace(a,b,1)
i=s.index("#ifdef X1_BOARD_ASUS_X1407QA")
j=s.index("#endif",i)+len("#endif")
s=s[:i]+'''#define kDeviceUID      "X1AudioDevice-Lenovo83GH"
#define kModelUID       "X1AudioModel-X1P42100-83GH"
#define kDeviceName     "IdeaPad 83GH Speakers"
#define kModelName      "IdeaPad 83GH Built-in Audio"
#define kSerialNumber   "83GH"
#define kSpeakersName   "IdeaPad 83GH Speakers"
#define kMicName        "Unavailable"'''+s[j:]
one("        if (scope != kAudioObjectPropertyScopeOutput) list[n++] = kInStream;\n","")
one("    const AudioObjectPropertySelector s = a->mSelector;\n\n    if (o <= kOutMute",
    "    const AudioObjectPropertySelector s = a->mSelector;\n    if (o == kInStream) return kAudioHardwareBadObjectError;\n\n    if (o <= kOutMute")
one("case kAudioDevicePropertyDeviceCanBeDefaultDevice:   REPLY(UInt32, 1);",
    "case kAudioDevicePropertyDeviceCanBeDefaultDevice:   REPLY(UInt32, a->mScope != kAudioObjectPropertyScopeInput);")
one("case kAudioDevicePropertyDeviceCanBeDefaultSystemDevice: REPLY(UInt32, 1);",
    "case kAudioDevicePropertyDeviceCanBeDefaultSystemDevice: REPLY(UInt32, a->mScope != kAudioObjectPropertyScopeInput);")
one("    *will    = (op == kAudioServerPlugInIOOperationWriteMix ||\n                op == kAudioServerPlugInIOOperationReadInput);",
    "    *will    = (op == kAudioServerPlugInIOOperationWriteMix);")
one("gVolume           = 0.50f", "gVolume           = 0.25f")
p.write_text(s)
PY
cd "$work"
clang -O2 -Wall -Wextra -Werror -bundle -arch arm64e -arch arm64 \
    -mmacosx-version-min=14.0 \
    -framework CoreAudio -framework CoreFoundation -framework IOKit \
    hal/X1AudioPlugIn.c -o X1Audio.driver/Contents/MacOS/X1Audio
codesign --force --sign - --timestamp=none X1Audio.driver
codesign --verify --strict X1Audio.driver
file X1Audio.driver/Contents/MacOS/X1Audio
dst=/Library/Audio/Plug-Ins/HAL/X1Audio.driver
sudo mkdir -p /Library/Audio/Plug-Ins/HAL
if sudo test -e "$dst"; then
    echo "$dst already exists; not overwriting it"; exit 1
fi
sudo ditto X1Audio.driver "$dst"
sudo chown -R root:wheel "$dst"
sudo codesign --verify --strict "$dst"
sudo killall coreaudiod || true
echo "83GH SPEAKER HAL INSTALLED"
