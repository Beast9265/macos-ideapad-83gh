#!/usr/bin/env python3
"""Add reversible 83GH graphics test entries to the existing UniXNU boot USB.
Does not write APFS, rebuild a kernel, change the default boot entry, or replace a payload.
Python 3.11+.
"""
import argparse
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import time
import tomllib

USB_UUID = "76D8-790F"
DEFAULT_ID = "apfs-83gh-ro"
HEADER = re.compile(r"(?m)^\[\[entry\]\][ \t]*$")
DEBUG_ENV = {
    "OS_ACTIVITY_DT_MODE", "VK_LOADER_DEBUG", "NM_V2_REALTIME_EXECUTORS",
    "NATIVE_METAL_SYNC_SUBMIT", "NATIVE_METAL_PRESENT_CPU_SYNC", "NATIVE_METAL_SURFACE_TRACE",
}
COMMON = {
    "ca-free-wakeup": "1",
    "ca-triple-buffer": "1",
    "x1-iomfb-hwscale": "2",
    "x1-gpu-preempt": "0",
    "x1-present-latch": "0",
    "x1-dpu-flip": "0",
    "x1-dpu-irq": "0",
    "x1-dpu-vsync": "0",
    "x1-dpu-90hz": "0",
    "x1-dpu-pcc": "0",
    "x1-dpu-10bit": "0",
    "x1-dpu-smmu-probe": "0",
}
PROBE = {
    "x1-dpu-vsync": "1", "x1-dpu-linecnt": "0",
    "x1-dpu-pll": "0", "x1-dpu-smmu-probe": "1",
}
PROFILES = (
    ("83gh-gui-pacing", "83GH - Native Metal + CA pacing (GOP)", COMMON),
    ("83gh-gui-dpu-probe", "83GH - Native Metal + DPU read-only probe", COMMON | PROBE),
)

def need(ok, message):
    if not ok:
        raise SystemExit(message)

def args_for(original, overrides):
    args = []
    for arg in original.split():
        if arg.split("=", 1)[0] in overrides or arg.startswith("iokit-log="):
            continue
        if arg.startswith("exec-env=WindowServer:"):
            prefix, values = arg.split(":", 1)
            keep = [v for v in values.split(",") if v.split("=", 1)[0] not in DEBUG_ENV]
            if keep:
                args.append(prefix + ":" + ",".join(keep))
            continue
        args.append(arg)
    args += [k + "=" + v for k, v in overrides.items()]
    need(len(" ".join(args).encode("ascii")) <= 1023, "Boot arguments exceed 1023 bytes. No changes made.")
    return " ".join(args)

def replace_field(block, key, value):
    rx = re.compile(r"(?m)^" + re.escape(key) + r"[ \t]*=.*$")
    block, count = rx.subn(lambda _: key + " = " + json.dumps(value), block)
    need(count == 1, "Expected exactly one " + key + " field")
    return block

def make_config(old, entry_id):
    old_parsed = tomllib.loads(old)
    base = [e for e in old_parsed["entry"] if e.get("id") == entry_id]
    need(len(base) == 1, "Expected exactly one original entry: " + entry_id)
    base = base[0]
    need(not base.get("initrd"), "Unexpected initrd")
    need("x1-native-metal=1" in base["args"].split(), "Select the existing native Metal entry first (--entry ID).")
    parts = HEADER.split(old)
    matches = [i for i in range(1, len(parts)) if tomllib.loads(parts[i]).get("id") == entry_id]
    need(len(matches) == 1, "Could not locate original entry block")
    existing = {e.get("id") for e in old_parsed["entry"]}
    need(not any(x[0] in existing for x in PROFILES), "Test entries already exist. No changes made.")
    idx = matches[0]
    entries = []
    for eid, title, overrides in PROFILES:
        args = args_for(base["args"], overrides)
        block = parts[idx]
        for key, value in (("id", eid), ("title", title), ("args", args)):
            block = replace_field(block, key, value)
        if re.search(r"(?m)^enabled[ \t]*=", block):
            block = replace_field(block, "enabled", True)
        else:
            block = block.rstrip() + "\nenabled = true\n"
        entries.append(block)
    # Insert directly after the source entry; preserve all original sections.
    parts[idx+1:idx+1] = entries
    new = "\n[[entry]]".join(parts)
    parsed = tomllib.loads(new)
    original_ids = {x[0] for x in PROFILES}
    need([e for e in parsed["entry"] if e.get("id") not in original_ids] == old_parsed["entry"],
         "Original entries changed unexpectedly.")
    need({k: v for k, v in parsed.items() if k != "entry"} ==
         {k: v for k, v in old_parsed.items() if k != "entry"}, "Global configuration changed unexpectedly.")
    return new, base

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("config", type=Path)
    ap.add_argument("--entry", default=DEFAULT_ID)
    ap.add_argument("--apply", action="store_true", help="write new entries; default is dry run")
    ns = ap.parse_args()
    p = ns.config.resolve()
    need(p.name == "unixnu.toml" and (p.parent / "M1-83GH.TAG").is_file(), "Not the expected 83GH boot USB.")
    uuid = subprocess.check_output(["findmnt", "-n", "-o", "UUID", "-T", str(p)], text=True).strip()
    need(uuid.upper() == USB_UUID, "Unexpected USB filesystem UUID: " + uuid)
    old = p.read_text()
    new, base = make_config(old, ns.entry)
    payload = (p.parent / base["path"]).resolve()
    need(payload.is_relative_to(p.parent / "Payloads"), "Unexpected payload path.")
    for suffix in ("", ".adt", ".trustcache"):
        f = Path(str(payload) + suffix)
        need(f.is_file() and f.stat().st_size > 0, "Missing payload: " + str(f))
    # Verify relevant kext boot argument strings exist in the deployed kernel collection.
    with payload.open("rb") as f:
        kc = f.read()
    for marker in (b"x1-iomfb-hwscale", b"x1-dpu-linecnt", b"x1-dpu-smmu-probe", b"x1-gpu-preempt"):
        need(marker in kc, "Deployed KC lacks " + marker.decode() + ". No changes made.")
    for e in tomllib.loads(new)["entry"]:
        if e.get("id") in {x[0] for x in PROFILES}:
            print(e["title"], "--", len(e["args"].encode("ascii")), "bytes")
            print(e["args"])
    if not ns.apply:
        print("Dry run passed; rerun with --apply to install.")
        return
    backup = p.with_name(p.name + ".backup-" + str(time.time_ns()))
    shutil.copyfile(p, backup)
    temp = p.with_name(p.name + ".83gh-pacing.tmp")
    with temp.open("x", encoding="utf-8") as f:
        f.write(new)
        f.flush()
        os.fsync(f.fileno())
    os.replace(temp, p)
    need(tomllib.loads(p.read_text()) == tomllib.loads(new), "Readback verification failed; backup: " + str(backup))
    os.sync()
    print("Installed two test entries. Original preserved. Backup:", backup)

if __name__ == "__main__":
    main()
