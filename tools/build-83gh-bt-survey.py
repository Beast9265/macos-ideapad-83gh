#!/usr/bin/env python3
"""Build read-only native Bluetooth survey on known-good 83GH USB-C desktop."""
import argparse
import ast
import importlib.util
import hashlib
import json
import os
from pathlib import Path
import re
import shlex
import shutil
import struct
import subprocess
import sys
import tempfile
import time
import tomllib

def need(ok, message):
    if not ok:
        raise SystemExit(message)

def run(cmd, **kw):
    return subprocess.run([str(a) for a in cmd], check=True, **kw)

def sha(path):
    with path.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


SUFFIXES = ('', '.adt', '.trustcache', '.gpuaddon')
def compile_bt(root,dvm,out,src):
    recipe=root/"build/xnu-x1/obj/DEVELOPMENT_ARM64_BCM2837/iokit/DEVELOPMENT/IOPlatformExpert.cpo.json"
    need(recipe.is_file(), "Missing compile recipe: "+str(recipe))
    record=json.JSONDecoder().raw_decode(recipe.read_text().lstrip())[0]
    sdk=dvm/"toolchains/sdks/MacOSX26.1.sdk/System/Library/Frameworks/Kernel.framework/Headers"
    incs=[src,src/"include",root/"tools/stage1-kc/native-display",root/"tools/stage1-kc/native-aes",root/"build/xnu-x1/inc-net"]
    need(sdk.is_dir() and (src/"X1Bluetooth.cpp").is_file(), "Missing SDK or local native-bt source")
    flags=["-I",str(src),"-I",str(src/"include"),"-Wno-sign-compare","-Wno-missing-field-initializers"]
    def compile_one(source,obj,is_c=False,extra=()):
        args=record["arguments"]
        cmd=[]
        i=0
        src_hits=out_hits=0
        while i<len(args):
            v=args[i]
            if v==record["file"]:
                if is_c: cmd += ["-x","c","-std=gnu11"]
                cmd.append(str(source))
                src_hits+=1
            elif v=="-o":
                cmd += ["-o",str(obj)]
                i+=1
                out_hits+=1
            elif v in ("-MF","-MJ","-MT","-MQ"):
                i+=1
            elif v=="-Xclang" and i+1<len(args) and args[i+1].startswith("-W"):
                i+=1
            elif is_c and (v.startswith("-std=") or v.startswith("-stdlib=") or v in ("-fapple-kext","-fno-exceptions","-fno-rtti","-fcheck-new","-fno-use-cxa-atexit","-faligned-allocation")):
                pass
            elif is_c and v=="-x":
                i+=1
            elif v not in ("-MD","-MMD","-MP","-g") and not v.startswith("-W"):
                cmd.append(v)
            i+=1
        need(src_hits==1 and out_hits==1, "Unexpected compiler recipe; refusing to overwrite existing object")
        for p in incs:
            cmd += ["-I",str(p)]
        cmd += ["-isystem",str(sdk),"-Wall","-Wextra","-Werror","-Wno-unused-parameter","-Wno-c99-designator","-Wno-reorder-init-list","-Wno-deprecated-enum-enum-conversion","-Wno-unnecessary-virtual-specifier","-Wno-missing-designated-field-initializers","-Wno-unused-but-set-global","-Wno-unknown-warning-option"]
        cmd += shlex.split(os.environ.get("X1_KEXT_DEFINES",""))+flags+list(extra)
        run(cmd,cwd=record["directory"],env=dict(os.environ,CCC_OVERRIDE_OPTIONS="+-Wno-error=missing-designated-field-initializers"))
        need(obj.is_file() and obj.stat().st_size>0,"Compiler did not produce "+str(obj))
        print("Compiled",source.name,flush=True)
    out.mkdir(parents=True,exist_ok=True)
    objs=[]
    for stem in ("X1Bluetooth","X1GeniUart","X1QcaBt","X1BtH4","X1BtTty"):
        cpp=stem=="X1Bluetooth"
        obj=out/(stem+".o")
        compile_one(src/(stem+(".cpp" if cpp else ".c")),obj,not cpp,[])
        objs.append(str(obj))
    symbols=run(["llvm-nm",out/"X1Bluetooth.o"],capture_output=True,text=True).stdout
    need("_x1_bt_start" in symbols and "_x1_bt_stop" in symbols,"Missing BT entry points")
    objects=out/"objects.json"
    objects.write_text(json.dumps(objs,indent=2)+"\n")
    # Use the exact Bluetooth kext descriptor from the user's native build recipe.
    matches=[]
    for p in (root/"tools/stage1-kc").glob("*.sh"):
        s=p.read_text()
        m=re.search(r'\(bt_out\s*/\s*"X1Bluetooth\.json"\)\.write_text\(\s*json\.dumps\(\s*(\{.*?\})\s*,\s*indent\s*=\s*2\s*\)',s,re.S)
        if m: matches.append((p,m.group(1)))
    need(matches,"Cannot locate the local Bluetooth descriptor recipe")
    descriptors=[ast.literal_eval(re.sub(r'str\(bt_out\s*/\s*"objects\.json"\)',lambda _:repr(str(objects)),m[1])) for m in matches]
    desc=descriptors[0]
    need(all(d==desc for d in descriptors),"Conflicting Bluetooth descriptor recipes: "+str([str(x[0]) for x in matches]))
    need(desc["bundle"]=="com.x1.driver.Bluetooth" and desc["objects"]==str(objects) and desc["start"]=="_x1_bt_start" and desc["stop"]=="_x1_bt_stop","Unexpected Bluetooth descriptor")
    p=out/"X1Bluetooth.json"
    p.write_text(json.dumps(desc,indent=2)+"\n")
    print("BLUETOOTH DRIVER COMPILED:",p)
    for name in ("hmtbtfw20.tlv","hmtnv20.b112"):
        fw=Path("/usr/lib/firmware/qca")/name
        print("Linux firmware:",fw,"->",fw.resolve(),"available:",fw.is_file())
    print("Local Bluetooth firmware and status paths:")
    for n,line in enumerate((src/"X1Bluetooth.cpp").read_text().splitlines(),1):
        if re.search(r'hmtbtfw|hmtnv|sysctl|/var/|/Library/|/dev/cu\.BLTH',line,re.I):
            print(f"{n}: {line.strip()}")
    return p

def main():
    ap=argparse.ArgumentParser()
    ap.add_argument("config",type=Path)
    ap.add_argument("--helper",type=Path,required=True)
    ap.add_argument("--apply",action="store_true")
    ap.add_argument("--replace", help="Obsolete menu entry ID (payload is retained)")
    ns=ap.parse_args()
    root=Path.cwd().resolve()
    dvm=root.parent/"xnulinux-dvm"
    x=root/"build/xnu-x1"
    efi=root/"build/efi"
    cfg=ns.config.resolve()
    need(subprocess.check_output(["findmnt","-n","-o","UUID","-T",str(cfg)],text=True).strip().upper()=="76D8-790F","Wrong boot USB")
    spec=importlib.util.spec_from_file_location("wifihelper",ns.helper)
    h=importlib.util.module_from_spec(spec); spec.loader.exec_module(h)
    old=cfg.read_text()
    parsed=tomllib.loads(old)
    current=next((e for e in parsed["entry"] if e.get("id")=="83gh-usbc-native1200" and e.get("enabled",True)),None)
    need(current,"Missing working desktop entry")
    fallback=next((e for e in parsed["entry"] if e.get("id")=="83gh-gui-lv-exact" and e.get("enabled",True)),None)
    need(fallback and (cfg.parent/fallback["path"]).is_file(),"Missing working macOS App Compatibility fallback")
    source=cfg.parent/current["path"]
    expected_name="kc-83gh-owner-gui-native1200-usbc.macho"
    baseline=efi/expected_name
    need(source.name==baseline.name,"Wrong desktop payload")
    print("Baseline:",current["id"])
    for suf in SUFFIXES:
        a,b=Path(str(source)+suf),Path(str(baseline)+suf)
        need(a.is_file() and b.is_file() and h.sha(a)==h.sha(b),"Baseline mismatch "+suf)
    name="kc-83gh-owner-gui-native1200-bt-survey.macho"
    target=efi/name
    dest=source.with_name(name)
    need(not any(Path(str(dest)+s).exists() for s in SUFFIXES),"Bluetooth payload already exists")
    need(not target.exists(),"Local BLUETOOTH SURVEY KC already exists")
    entry=dict(current,id="83gh-bt-survey-native1200",title="83GH - Native 1200 + Bluetooth Survey",path=str(Path(current["path"]).with_name(name)))
    args=shlex.split(entry["args"])
    need(args.count("x1-bt=0")==1 and not any(a.startswith("x1-bt=") and a!="x1-bt=0" for a in args),"Expected disabled Bluetooth in baseline")
    entry["args"]=entry["args"].replace("x1-bt=0","x1-bt=1")
    # Preserve the selected working desktop and LV fallback; rotate only a known older entry.
    need(len(parsed["entry"])<=4,"Existing menu exceeds four entries")
    need(not any(e.get("id")==entry["id"] for e in parsed["entry"]),"Bluetooth entry already exists")
    if len(parsed["entry"])==4 or any(e.get("id","").startswith("83gh-wacom-") for e in parsed["entry"]):
        candidates=[ns.replace] if ns.replace else ["83gh-wacom-pinmux-native1200","83gh-wacom-engine-native1200","83gh-wacom-events-native1200","83gh-wacom-busdiag-native1200","83gh-wacom-native1200"]
        retired=next((e for ident in candidates for e in parsed["entry"] if e.get("id")==ident and e!=current and e!=fallback),None)
        need(retired is not None,"Four slots full; use --replace with an obsolete entry ID. Existing IDs: "+str([e["id"] for e in parsed["entry"]]))
        print("Retiring menu entry only:",retired["id"])
        parts=re.split(r"(?m)(?=^\[\[entry\]\][ \t]*$)",old)
        for n in range(1,len(parts)):
            if tomllib.loads(parts[n])["entry"][0]==retired:
                parts[n]="[[entry]]\n"+"\n".join(k+" = "+json.dumps(v) for k,v in entry.items())+"\n\n"
        new="".join(parts)
        expected=[entry if e==retired else e for e in parsed["entry"]]
    else:
        new=h.menu_update(old,current,entry)
        expected=parsed["entry"].copy()
        expected.insert(expected.index(current)+1,entry)
    after=tomllib.loads(new)
    need(after["entry"]==expected and len(after["entry"])<=4,"Menu validation failed")
    need({k:v for k,v in after.items() if k!="entry"}=={k:v for k,v in parsed.items() if k!="entry"},"Global menu changed")
    a=baseline.read_bytes()
    orig=(dvm/"out/kc/kc27.bin").read_bytes()
    ae,oe=h.entries(a),h.entries(orig)
    present=set(ae)
    need({"com.x1.driver.UsbXhci","com.apple.iokit.IOUSBHostFamily","com.apple.driver.usb.AppleUSBXHCI"}<=present,"USB baseline missing")
    added=set()
    plan=json.loads((x/"native-83gh-input/input-plan.json").read_text())
    native=[]
    for bundle in plan["native"]:
        if bundle=="com.x1.driver.GopDisplay":
            native.append(x/"native-83gh-audio-v2/X1GopDisplay.json"); continue
        if bundle=="com.unixnu.driver.DroidVMEthernet":
            native.append(x/"native-83gh-wifi-addonfix/X1Ethernet.json"); continue
        cand=[Path(p) for p in plan["candidates"][bundle]]
        if bundle=="com.x1.driver.NVMeBlock":
            cand=[p for p in cand if "native-83gh-isc/" in str(p)]
        need(len(cand)==1,"Ambiguous native descriptor "+bundle)
        native.append(cand[0])
    work=x/"native-83gh-bt-survey"
    work.mkdir(parents=True,exist_ok=True)
    src=root/"tools/stage1-kc/native-bt"
    bt=compile_bt(root,dvm,work/"X1Bluetooth",src)
    native += [Path(plan["hid"]),x/"native-83gh-usbc/driver/X1UsbXhci.json",x/"native-83gh-wifi-addonfix/X1Wifi.json"]
    need(all(p.is_file() for p in native),"Missing native descriptor")
    native_ids={json.loads(p.read_text())["bundle"] for p in native}
    need(native_ids==present-set(oe),"Native descriptors differ from working KC: "+str(sorted(native_ids^(present-set(oe)))))
    native.append(bt)
    added={"com.x1.driver.Bluetooth"}
    # Preserve all original Apple members of the running KC, not just a fixed list.
    keep=[k for k in oe if k!="com.apple.kernel" and k in (present|added)]
    seg=x/"layout-83gh-jitdiag/segaddrs.json"
    if not seg.is_file(): seg=x/"layout-83gh-watchdog/segaddrs.json"
    kernel=x/"kernel-83gh-lv-exact-kc.macho"
    need(kernel.is_file() and seg.is_file(),"Missing original compatible kernel/layout")
    need(not target.exists(),"Local target already exists; inspect or move it aside before rebuilding")
    del orig
    need(h.build(root,dvm,seg,kernel,keep,native,target,work/"build.log"),"BLUETOOTH SURVEY KC link failed; USB unchanged")
    b=target.read_bytes()
    be=h.entries(b)
    need(set(be)==present|added,"KC members differ from expected: "+str(sorted(set(be)^(present|added))))
    need(h.uuid(a,ae["com.apple.kernel"])==h.uuid(b,be["com.apple.kernel"]),"Kernel UUID mismatch")
    need(b"83GHNative1200" in b and b"83GHWifiStage" in b and b"[83gh-audio]" in b and b"83GHUsbCDriver" in b and b"[x1-bt]" in b,"Working feature markers missing")
    for suf in SUFFIXES[1:]:
        shutil.copyfile(Path(str(baseline)+suf),Path(str(target)+suf))
    print("BLUETOOTH SURVEY KC BUILT AND VERIFIED")
    if not ns.apply:
        print("USB unchanged")
        return
    need(cfg.read_text()==old,"Boot menu changed during build")
    need(shutil.disk_usage(cfg.parent).free>=sum(Path(str(target)+s).stat().st_size for s in SUFFIXES)+1024*1024,"Insufficient USB space")
    for suf in SUFFIXES:
        a,b=Path(str(target)+suf),Path(str(dest)+suf)
        with b.open("xb") as f:
            with a.open("rb") as g: shutil.copyfileobj(g,f)
            f.flush(); os.fsync(f.fileno())
        need(h.sha(a)==h.sha(b),"USB verification failed")
    backup=cfg.with_name(cfg.name+".before-bt-survey-"+str(time.time_ns()))
    shutil.copy2(cfg,backup)
    tmp=cfg.with_name(cfg.name+".bt-survey.tmp")
    with tmp.open("x") as f:
        f.write(new); f.flush(); os.fsync(f.fileno())
    os.replace(tmp,cfg)
    os.sync()
    print("BLUETOOTH ENTRY INSTALLED; boot '83GH - Native 1200 + Bluetooth Survey'")
    print("Previous working payload retained; menu backup:",backup)
    print("Menu entries:",len(expected))

if __name__=="__main__":
    main()
