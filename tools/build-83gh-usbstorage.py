#!/usr/bin/env python3
"""Restore USB mass-storage and SCSI block drivers to the verified 83GH Audio v2 KC."""
import argparse, importlib.util, json, os, plistlib, re, shutil, struct, subprocess, time, tomllib
from pathlib import Path
from xml.etree import ElementTree as ET

REQUIRED = {"com.apple.iokit.IOUSBMassStorageDriver", "com.apple.driver.AppleUSBMassStorageInterfaceNub", "com.apple.iokit.IOSCSIBlockCommandsDevice"}
SUFFIXES = ("", ".adt", ".trustcache", ".gpuaddon")

def need(ok, msg):
    if not ok:
        raise SystemExit(msg)

def dependencies(h, data):
    # Read the original KC's actual library declarations, including XML IDREFs.
    for typ, c in h.macho_commands(data):
        if typ != 0x19 or c[8:24].rstrip(b"\0") != b"__PRELINK_INFO":
            continue
        off, size = struct.unpack_from("<QQ", c, 40)
        need(off + size <= len(data), "Invalid prelink range")
        blob = data[off:off+size]
        break
    else:
        raise SystemExit("Original KC has no __PRELINK_INFO")
    if blob.startswith(b"bplist00"):
        p = plistlib.loads(blob)
        rows = p["_PrelinkInfoDictionary"]
        return {r["CFBundleIdentifier"]: set(r.get("OSBundleLibraries", {})) for r in rows if "CFBundleIdentifier" in r}
    start = blob.find(b"<plist")
    end = blob.find(b"</plist>", start)
    if start >= 0 and end >= 0:
        tree = ET.fromstring(blob[start:end+8])
    else:
        start = blob.find(b"<dict")
        end = blob.rfind(b"</dict>")
        need(start >= 0 and end >= start, "Could not find prelink XML")
        tree = ET.fromstring(blob[start:end+7])
    ids = {e.attrib["ID"]: e for e in tree.iter() if "ID" in e.attrib}
    def resolve(e):
        if e is None:
            return None
        return ids[e.attrib["IDREF"]] if "IDREF" in e.attrib else e
    def fields(e):
        e = resolve(e)
        if e is None or e.tag != "dict":
            return {}
        children = list(e)
        need(len(children)%2 == 0, "Invalid prelink dictionary")
        return {resolve(children[i]).text: resolve(children[i+1]) for i in range(0,len(children),2)}
    top = resolve(tree[0]) if tree.tag == "plist" else resolve(tree)
    rows = fields(top).get("_PrelinkInfoDictionary")
    need(rows is not None and rows.tag == "array", "Missing prelink kext inventory")
    result = {}
    for row in rows:
        f = fields(row)
        ident = f.get("CFBundleIdentifier")
        if ident is not None and ident.text:
            result[ident.text] = set(fields(f.get("OSBundleLibraries")))
    return result

def main():
    ap=argparse.ArgumentParser()
    ap.add_argument("config",type=Path)
    ap.add_argument("--helper",type=Path,required=True)
    ap.add_argument("--apply",action="store_true")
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
    current=next((e for e in parsed["entry"] if e.get("id")=="83gh-audio-v2-native1200"),None)
    need(current and current.get("enabled",True),"Missing working Audio v2 entry")
    fallback=next((e for e in parsed["entry"] if e.get("id")=="83gh-gui-lv-exact" and e.get("enabled",True)),None)
    need(fallback and (cfg.parent/fallback["path"]).is_file(),"Missing working macOS App Compatibility fallback")
    source=cfg.parent/current["path"]
    baseline=efi/"kc-83gh-owner-gui-native1200-audio-v2.macho"
    need(source.name==baseline.name,"Wrong Audio v2 payload")
    for suf in SUFFIXES:
        a,b=Path(str(source)+suf),Path(str(baseline)+suf)
        need(a.is_file() and b.is_file() and h.sha(a)==h.sha(b),"Baseline mismatch "+suf)
    name="kc-83gh-owner-gui-native1200-usbstorage.macho"
    target=efi/name
    dest=source.with_name(name)
    need(not any(Path(str(dest)+s).exists() for s in SUFFIXES),"USB Storage payload already exists")
    entry=dict(current,id="83gh-usbstorage-native1200",title="83GH - Native 1200 + USB Storage",path=str(Path(current["path"]).with_name(name)))
    # Keep the working Audio v2 and LV fallback in the four-entry menu.
    # Rotate the older FSKit entry only; its payload and config backup remain.
    need(len(parsed["entry"])<=4,"Existing menu exceeds four entries")
    need(not any(e.get("id")==entry["id"] for e in parsed["entry"]),"USB Storage entry already exists")
    if len(parsed["entry"])==4:
        retired=next((e for e in parsed["entry"] if e.get("id")=="83gh-fskit-native1200"),None)
        need(retired is not None,"Four slots full; no obsolete FSKit entry. Existing IDs: "+str([e["id"] for e in parsed["entry"]]))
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
    need(REQUIRED<=set(oe),"Original KC lacks: "+str(sorted(REQUIRED-set(oe)))+"; storage inventory: "+str([k for k in oe if any(v in k for v in ("SCSI","MassStorage","Storage"))]))
    deps=dependencies(h,orig)
    present=set(ae)
    need({"com.apple.driver.AppleDiskImages2","com.apple.driver.DiskImages","com.apple.filesystems.hfs.kext","com.apple.filesystems.lifs","com.x1.driver.UsbXhci"}<=present,"Audio baseline lacks working storage/USB drivers")
    need(not REQUIRED<=present,"All requested mass-storage kexts already present; inspect matching instead")
    added=set()
    pending=list(REQUIRED)
    while pending:
        ident=pending.pop()
        if ident in present or ident in added:
            continue
        need(ident in oe,"Required dependency not in original KC: "+ident)
        need(ident in deps,"No library declaration for "+ident)
        added.add(ident)
        for dep in deps[ident]:
            if dep in present or dep in added:
                continue
            if dep in oe:
                pending.append(dep)
            elif dep.startswith(("com.apple.kpi.","com.apple.kernel.")) or dep=="com.apple.kernel":
                continue
            else:
                raise SystemExit("Unresolved dependency "+dep+" required by "+ident)
    print("=== Additional Apple kexts ===")
    for ident in sorted(added):
        print(ident)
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
    native += [Path(plan["hid"]),x/"native-83gh-usb/driver/X1UsbXhci.json",x/"native-83gh-wifi-addonfix/X1Wifi.json"]
    need(all(p.is_file() for p in native),"Missing native descriptor")
    native_ids={json.loads(p.read_text())["bundle"] for p in native}
    need(native_ids==present-set(oe),"Native descriptors differ from working KC: "+str(sorted(native_ids^(present-set(oe)))))
    # Preserve all original Apple members of the running KC, not just a fixed list.
    keep=[k for k in oe if k!="com.apple.kernel" and k in (present|added)]
    seg=x/"layout-83gh-jitdiag/segaddrs.json"
    if not seg.is_file(): seg=x/"layout-83gh-watchdog/segaddrs.json"
    kernel=x/"kernel-83gh-lv-exact-kc.macho"
    need(kernel.is_file() and seg.is_file(),"Missing original compatible kernel/layout")
    work=x/"native-83gh-usbstorage"
    work.mkdir(parents=True,exist_ok=True)
    need(not target.exists(),"Local target already exists; inspect or move it aside before rebuilding")
    del orig
    need(h.build(root,dvm,seg,kernel,keep,native,target,work/"build.log"),"USB Storage KC link failed; USB unchanged")
    b=target.read_bytes()
    be=h.entries(b)
    need(set(be)==present|added,"KC members differ from expected: "+str(sorted(set(be)^(present|added))))
    need(h.uuid(a,ae["com.apple.kernel"])==h.uuid(b,be["com.apple.kernel"]),"Kernel UUID mismatch")
    need(b"83GHNative1200" in b and b"83GHWifiStage" in b and b"[83gh-audio]" in b,"Working feature markers missing")
    for suf in SUFFIXES[1:]:
        shutil.copyfile(Path(str(baseline)+suf),Path(str(target)+suf))
    print("USB STORAGE KC BUILT AND VERIFIED")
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
    backup=cfg.with_name(cfg.name+".before-usbstorage-"+str(time.time_ns()))
    shutil.copy2(cfg,backup)
    tmp=cfg.with_name(cfg.name+".usbstorage.tmp")
    with tmp.open("x") as f:
        f.write(new); f.flush(); os.fsync(f.fileno())
    os.replace(tmp,cfg)
    os.sync()
    print("USB STORAGE ENTRY INSTALLED; boot '83GH - Native 1200 + USB Storage'")
    print("Previous working payload retained; menu backup:",backup)
    print("Menu entries:",len(expected))

if __name__=="__main__":
    main()
