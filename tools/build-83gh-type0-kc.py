#!/usr/bin/env python3
"""Relink Type0 against an exact reproducible existing 83GH BT/AWDL fileset.
Build-only: never writes USB or APFS. Uses the existing native descriptors.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import struct
import subprocess
import tomllib

def need(ok, msg):
    if not ok:
        raise SystemExit(msg)

def sha(p):
    with p.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()

def commands(d, offset=0):
    need(d[offset:offset+4] == b"\xcf\xfa\xed\xfe", "Not a Mach-O 64-bit file")
    n, size = struct.unpack_from("<II", d, offset+16)
    pos = offset+32
    end = pos+size
    need(end <= len(d) and n <= 65536, "Invalid Mach-O command table")
    for _ in range(n):
        t, sz = struct.unpack_from("<II", d, pos)
        need(sz >= 8 and pos+sz <= end, "Invalid Mach-O command size")
        yield t, d[pos:pos+sz]
        pos += sz
    need(pos == end, "Invalid Mach-O command total")

def entries(d):
    out = {}
    for t, cmd in commands(d):
        if t == 0x80000035:
            off = struct.unpack_from("<Q", cmd, 16)[0]
            loc = struct.unpack_from("<I", cmd, 24)[0]
            key = cmd[loc:].split(b"\0",1)[0].decode()
            need(key not in out and off < len(d), "Invalid duplicate/fileset offset")
            out[key] = off
    return out

def uuid(d, off=0):
    return next((c[8:24].hex() for t,c in commands(d, off) if t == 0x1b),None)

def build(root, dvm, seg, kernel, keep, native, out, log):
    cmd = ["python3", root/"tools/stage1-kc/kc_build_x1.py",
           dvm/"out/kc/kc27.bin", kernel, out, "--keep", *keep, "--native", *native]
    with log.open("w") as f:
        proc = subprocess.Popen(list(map(str, cmd)), env=dict(os.environ,DVM_DIR=str(dvm),SEGADDRS_JSON=str(seg)),
                                stdout=subprocess.PIPE,stderr=subprocess.STDOUT,text=True)
        for line in proc.stdout:
            print(line,end="",flush=True)
            f.write(line)
        code = proc.wait()
    need(code == 0, "KC link failed; see "+str(log))
    need(not re.search(r"[1-9][0-9]* problem slots",log.read_text()), "ABI vtable mismatch")
    subprocess.run(["python3",str(root/"tools/stage1-kc/kc_fix_subtype.py"),str(out)],check=True)

def main():
    ap=argparse.ArgumentParser()
    ap.add_argument("config",type=Path)
    ap.add_argument("--base-id")
    a=ap.parse_args()
    root=Path.cwd(); dvm=root.parent/"xnulinux-dvm"; x=root/"build/xnu-x1"
    cfg=a.config.resolve(strict=True)
    need(subprocess.check_output(["findmnt","-n","-o","UUID","-T",str(cfg)],text=True).strip().upper()=="76D8-790F","Incorrect boot USB")
    menu=tomllib.loads(cfg.read_text())["entry"]
    for v in menu:
        print("Menu:",v["id"],v["title"],v["path"])
    need(len(menu)<=4,"More than four entries")
    if a.base_id:
        cand=[v for v in menu if v["id"]==a.base_id and v.get("enabled",True)]
    else:
        cand=[v for v in menu if v.get("enabled",True) and {"x1-bt=4","x1-awdl=1"}<=set(v["args"].split())]
        if not cand:
            cand=[v for v in menu if v.get("enabled",True) and "x1-bt=4" in v["args"].split()]
    need(len(cand)==1,"Choose the currently working BT/AWDL menu with --base-id ID")
    base=cand[0]
    need("x1-bt=4" in base["args"].split(),"Not the mode-4 Bluetooth entry")
    path=cfg.parent/base["path"]
    local=root/"build/efi"/path.name
    suffixes=("",".adt",".trustcache",".gpuaddon")
    for s in suffixes:
        u,l=Path(str(path)+s),Path(str(local)+s)
        need(u.is_file() and l.is_file() and sha(u)==sha(l), "Working USB/local payload mismatch: "+s)
    old=local.read_bytes(); orig=(dvm/"out/kc/kc27.bin").read_bytes()
    oe,ae=entries(orig),entries(old)
    need("com.apple.iokit.IOBluetoothFamily" in ae and "com.x1.driver.Bluetooth" in ae,"Not working BT stack")
    plan=json.loads((x/"native-83gh-input/input-plan.json").read_text())
    native=[]
    for bundle in plan["native"]:
        if bundle=="com.x1.driver.GopDisplay":
            native.append(x/"native-83gh-audio-v2/X1GopDisplay.json"); continue
        if bundle=="com.unixnu.driver.DroidVMEthernet":
            native.append(x/"native-83gh-wifi-addonfix/X1Ethernet.json"); continue
        c=[Path(p) for p in plan["candidates"][bundle]]
        if bundle=="com.x1.driver.NVMeBlock":
            c=[p for p in c if "native-83gh-isc/" in str(p)]
        need(len(c)==1,"Ambiguous descriptor "+bundle)
        native.append(c[0])
    with Path(str(local)+".gpuaddon").open("rb") as f: magic=f.read(12)
    if magic==b"NGPUADD2X1EW":
        candidates=list(x.glob("native-83gh-bt-fw-*/X1Bluetooth/X1Bluetooth.json"))
        need(len(candidates)==1,"Ambiguous firmware-fixed BT descriptor: "+str(candidates))
        bt=candidates[0]
        need('memcmp(p, "NGPUADD2X1EW", 12)' in (bt.parent.parent/"src/X1Bluetooth.cpp").read_text(),"BT source/addon mismatch")
    else:
        need(magic==b"NGPUADD2X1WF","Unknown firmware addon format")
        bt=x/"native-83gh-bt-survey/X1Bluetooth/X1Bluetooth.json"
    native.extend([Path(plan["hid"]),x/"native-83gh-usbc/driver/X1UsbXhci.json",x/"native-83gh-wifi-addonfix/X1Wifi.json",bt])
    need(all(p.is_file() for p in native),"Missing an existing native descriptor")
    need({json.loads(p.read_text())["bundle"] for p in native}==set(ae)-set(oe),"Native bundle mismatch")
    keep=[k for k in oe if k!="com.apple.kernel" and k in ae]
    for n in native: print("Existing native driver:",n)
    seg=x/"layout-83gh-jitdiag/segaddrs.json"
    if not seg.is_file(): seg=x/"layout-83gh-watchdog/segaddrs.json"
    new=x/"kernel-83gh-bt-type0-kc.macho"
    oldkernel=x/"kernel-83gh-lv-exact-kc.macho"
    need(new.is_file() and oldkernel.is_file() and seg.is_file(),"Missing kernel or segment layout")
    nd=new.read_bytes()
    need(b"[83gh-type0] overlay stage=" in nd,"Type0 overlay missing")
    need(uuid(oldkernel.read_bytes())==uuid(old,ae["com.apple.kernel"]),"Working KC uses different standalone kernel")
    work=x/"type0-kc-build"; work.mkdir(exist_ok=True)
    baseline=work/"baseline.macho"
    out=root/"build/efi/kc-83gh-owner-gui-type0-test.macho"
    need(not out.exists(),"Output exists; preserve it or move it aside")
    build(root,dvm,seg,oldkernel,keep,native,baseline,work/"baseline.log")
    need(sha(baseline)==sha(local),"Baseline not byte-exact. No experimental KC installed.")
    print("WORKING KC BASELINE REPRODUCED EXACTLY",flush=True)
    build(root,dvm,seg,new,keep,native,out,work/"type0.log")
    result=out.read_bytes(); retn=entries(result)
    need(set(retn)==set(ae),"New KC lost/added fileset members")
    need(uuid(result,retn["com.apple.kernel"])==uuid(nd),"Unexpected new kernel UUID")
    for m in (b"83GHNative1200",b"83GHWifiStage",b"[83gh-audio]",b"83GHUsbCDriver",b"[83gh-type0]",b"[x1-bt]"):
        need(m in result,"Missing working feature marker "+repr(m))
    import shutil
    for s in suffixes[1:]:
        shutil.copy2(Path(str(local)+s),Path(str(out)+s))
    (work/"receipt.json").write_text(json.dumps({"base":base,"config":str(cfg),"payload":str(out),
        "hashes":{s:sha(Path(str(out)+s)) for s in suffixes}},indent=2)+"\n")
    print("TYPE0 KC BUILT AND VERIFIED:",out)
    print("No USB changes; menu slots:",len(menu))
if __name__=="__main__": main()
