#!/usr/bin/env python3
"""Add verified 83GH external USB-C xHCI controller addresses to current desktop KC."""
import argparse, importlib.util, json, os, re, shutil, struct, subprocess, time, tomllib, sys
from pathlib import Path


SUFFIXES = ("", ".adt", ".trustcache", ".gpuaddon")

def need(ok, msg):
    if not ok:
        raise SystemExit(msg)

def run(cmd, **kw):
    return subprocess.run([str(v) for v in cmd], check=True, **kw)

import importlib.util
import urllib.request
XHCI="com.apple.driver.usb.AppleUSBXHCI"
UPSTREAM="https://raw.githubusercontent.com/lenzhang/UniXNU-xiaomipad8pro/db63836ae7da5cd70731462f93905010d8fcd364/"

def single(s,a,b):
    need(s.count(a)==1,"Unexpected source: "+a[:90])
    return s.replace(a,b)

def prepare(root,dvm,work):
    sys.path.insert(0,str(dvm/"scripts"))
    from fileset_kc import Kernelcache
    out=work/"driver"
    out.mkdir(exist_ok=True)
    for remote,local in (("tooling/k27/xhci-abi.py","xhci-abi.py"),("data/usb-xhci/abi-26C5035r-mac17j.json","reference.json")):
        with urllib.request.urlopen(UPSTREAM+remote,timeout=60) as r:
            (out/local).write_bytes(r.read())
    spec=importlib.util.spec_from_file_location("xhciabi",out/"xhci-abi.py")
    h=importlib.util.module_from_spec(spec)
    spec.loader.exec_module(h)
    abi=h.load_abi(out/"reference.json")
    kcpath=dvm/"out/kc/kc27.bin"
    kc=Kernelcache(kcpath.read_bytes())
    v=[v for n,k,s,d,v in kc.symbols(kc.macho(XHCI)) if n=="__ZTV12AppleUSBXHCI"]
    need(len(v)==1,"Absent xHCI vtable")
    rows=h.kc_vtable(kcpath,dict(abi,vtable=hex(v[0]+16)))
    size=h.kc_instance_size(kcpath)
    need(size==int(abi["instance_size"],16),"xHCI instance size differs: "+hex(size))
    bad=[]
    for i,(r,w) in enumerate(zip(rows,abi["slots"])):
        target,auth,div,ad,key,sym=r
        if not(auth and ad and key==0) or div!=int(w[1],16) or (sym!=w[2] and i!=16):
            bad.append((i,hex(div),w[1],sym,w[2]))
    for x in bad: print("ABI DIFFERENCE:",x)
    need(not bad,"USB ABI differs; no payload installed")
    print("LOCAL XHCI ABI VERIFIED",flush=True)
    s=h.header(abi)
    for a,b in (("virtual void opaque418_122748();","virtual uint32_t regRead32(uint64_t, uint32_t);"),("virtual void opaque420_269576();","virtual void regWrite32(uint64_t, uint32_t, uint32_t);"),("virtual void opaque299_340410();","virtual IOUSBHostDevice *opaque299_226219(unsigned int, unsigned short, unsigned int);")):
        s=single(s,a,b)
    (out/"X1UsbXhciABI.h").write_text(s)
    srcdir=root/"tools/stage1-kc/native-usb"
    src=out/"X1UsbXhci.cpp"
    s=(srcdir/src.name).read_text()
    a=s.index("#ifdef X1_BOARD_ASUS_X1407QA\n// ASUS Vivobook")
    b=s.index("static constexpr uint32_t kNumControllers",a)
    s=s[:a]+'''static constexpr X1Dwc3Desc kControllers[] = {
    { "usb-host1", 0x0A400000ULL, 2, 0x1400u },
    { "usb-host2", 0x0A600000ULL, 3, 0x1420u },
    { "usb-host3", 0x0A800000ULL, 4, 0x1460u },
};
'''+s[b:]
    s=single(s,'#include "../native-display/X1PlatformShared.h"','#include "X1PlatformShared.h"')
    # Logical bus 2 is retained; hub-resume capacity is independent of active controller count.
    s=single(s,"X1HubResume::kDefaultMaxBus == kNumControllers","X1HubResume::kDefaultMaxBus >= 4 && X1HubResume::kDefaultMaxBus >= kNumControllers")
    s=single(s,"            validMask[idx] = true;","""            if (!(mmioRead32(base, capLen + 0x04u) & 1u)) {
                IOLog("[83gh-usb] controller did not halt; skipping\\n");
                map->release();
                continue;
            }
            validMask[idx] = true;""")
    s=single(s,"        (void)setupUsbSmmuCoherency(validSids, validCount);",'''        if (!setupUsbSmmuCoherency(validSids, validCount)) {
            setProperty("83GHUsbCSmmuFailed", true);
            IOLog("[83gh-usb] SMMU setup failed; refusing controller attach\\n");
            registerService();
            return true;
        }''')
    s=single(s,"                        slot = i;\n                        break;",'''                        if (mask != 0u || id != sid) {
                            slot = ~0u;
                            freeSlot = ~0u;
                            break;
                        }
                        slot = i;
                        break;''')
    # Keep the existing hub behaviour but allow logical bus 4.
    hub=(srcdir/"X1HubResume.hpp").read_text()
    hub=single(hub,"kDefaultMaxBus = 3u;","kDefaultMaxBus = 4u;")
    (out/"X1HubResume.hpp").write_text(hub)
    # Never publish controllers if only a subset received DMA routes.
    s=single(s,"return routed > 0;","return routed == numSids;")
    s=single(s,"    uint32_t enableHost = 1;",'''    setProperty("83GHUsbCDriver", "a400000/a600000/a800000");
    setProperty("83GHUsbCPublished", 0ULL, 32);
    uint32_t enableHost = 1;''')
    s=single(s,"    // Pass 2: enable Stage-1",'''    uint32_t probeMask = 0u;
    for (uint32_t i = 0; i < kNumControllers; ++i)
        if (validMask[i]) probeMask |= 1u << i;
    setProperty("83GHUsbCValidMask", (unsigned long long)probeMask, 32);
    // Pass 2: enable Stage-1''')
    s=single(s,'    IOLog("[x1-usb] X1UsbManager done:', '''    setProperty("83GHUsbCPublished", (unsigned long long)published, 32);
    IOLog("[x1-usb] X1UsbManager done:''')
    src.write_text(s)
    record=json.JSONDecoder().raw_decode((root/"build/xnu-x1/obj/DEVELOPMENT_ARM64_BCM2837/iokit/DEVELOPMENT/IOPlatformExpert.cpo.json").read_text().lstrip())[0]
    obj=out/"X1UsbXhci.o"
    args=record["arguments"]
    cmd=[]
    i=0
    hits=outputs=0
    while i<len(args):
        v=args[i]
        if v==record["file"]:
            cmd.append(str(src));hits+=1
        elif v=="-o":
            cmd+=["-o",str(obj)];i+=1;outputs+=1
        elif v in ("-MF","-MJ","-MT","-MQ"):
            i+=1
        elif v=="-Xclang" and i+1<len(args) and args[i+1].startswith("-W"):
            i+=1
        elif v not in ("-MD","-MMD","-MP","-g") and not v.startswith("-W"):
            cmd.append(v)
        i+=1
    need(hits==outputs==1,"Unexpected recipe")
    for x in (out,srcdir,root/"tools/stage1-kc/native-display",root/"tools/stage1-kc/native-aes",root/"build/xnu-x1/inc-net"):
        cmd+=["-I",str(x)]
    sdk=dvm/"toolchains/sdks/MacOSX26.1.sdk/System/Library/Frameworks/Kernel.framework/Headers"
    cmd+=["-isystem",str(sdk),"-Wno-deprecated-declarations","-Wno-unknown-warning-option","-DX1_USB4_HANDOFF=0"]
    run(cmd,cwd=record["directory"],env=dict(os.environ,CCC_OVERRIDE_OPTIONS="+-Wno-error=missing-designated-field-initializers"))
    for i,target,auth,div,ad,key in h.object_vtable(h.MachObject(bytearray(obj.read_bytes())),"__ZTV9X1UsbXhci",427):
        if i not in (0,1,7,16):
            need(auth and ad and key==0 and div==rows[i][2],"Compiled PAC mismatch at slot "+str(i))
    print("COMPILED XHCI VTABLE VERIFIED")
    svc={}
    for r in rows:
        real=r[5]
        for a,b in (("__ZN22AppleUSBHostController","__ZN12AppleUSBXHCI"),("__ZNK22AppleUSBHostController","__ZNK12AppleUSBXHCI")):
            if real.startswith(a): svc[b+real[len(a):]]=real
    remap={}
    for line in run(["llvm-nm","-u",obj],capture_output=True,text=True).stdout.splitlines():
        sym=line.split()[-1] if line.strip() else ""
        m=re.search(r"opaque(\d+)_",sym)
        if m: remap[sym]=rows[int(m.group(1))][5]
        elif sym in svc: remap[sym]=svc[sym]
    need(remap,"Missing ABI remaps")
    f=out/"redefs.txt"
    f.write_text("".join(f"{a} {b}\n" for a,b in remap.items()))
    run(["llvm-objcopy","--redefine-syms="+str(f),obj])
    (out/"objects.json").write_text(json.dumps([str(obj)]))
    bundle="com.x1.driver.UsbXhci"
    manifest={"name":"X1UsbXhci","bundle":bundle,"version":"1.0.0","objects":str(out/"objects.json"),"start":"_x1_usb_xhci_start","stop":"_x1_usb_xhci_stop",
      "libraries":{XHCI:"1.2","com.apple.iokit.IOHIDFamily":"2.0.0",**{"com.apple.kpi."+k:"18.0.0" for k in ("bsd","iokit","libkern","mach","private","unsupported")}},
      "personalities":{
       "X1UsbManager":{"CFBundleIdentifier":bundle,"IOClass":"X1UsbManager","IOProviderClass":"IOResources","IOResourceMatch":"IOBSD","IOMatchCategory":"X1UsbManager"},
       "X1UsbXhci":{"CFBundleIdentifier":bundle,"IOClass":"X1UsbXhci","IOProviderClass":"X1UsbXhciNub","IOProbeScore":1000},
       "X1GenericUSBHID":{"CFBundleIdentifier":"com.apple.driver.usb.IOUSBHostHIDDevice","IOClass":"IOUSBHostHIDDevice","IOProviderClass":"IOUSBHostInterface","bInterfaceClass":3,"IOProbeScore":10000}},
      "vtable":[{"class":a,"base":b,"base_kext":c,"slots":d,"ignore_slots":[16]} for a,b,c,d in (
        ("X1UsbXhci","AppleUSBXHCI",XHCI,427),("X1UsbTouchDevice","IOUSBHostDevice","com.apple.iokit.IOUSBHostFamily",420),("X1UsbTouchNative","IOHIDDevice","com.apple.iokit.IOHIDFamily",334))]}
    d=out/"X1UsbXhci.json"
    d.write_text(json.dumps(manifest,indent=2))
    return d
def main():
    ap=argparse.ArgumentParser()
    ap.add_argument("config",type=Path)
    ap.add_argument("--helper",type=Path,required=True)
    ap.add_argument("--apply",action="store_true")
    ap.add_argument("--replace", help="Obsolete menu entry ID (payload is retained)")
    ap.add_argument("--base", choices=["83gh-audio-v2-native1200","83gh-usbstorage-native1200"], help="Known-good desktop entry")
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
    ids=[ns.base] if ns.base else ["83gh-usbstorage-native1200","83gh-audio-v2-native1200"]
    current=next((e for ident in ids for e in parsed["entry"] if e.get("id")==ident and e.get("enabled",True)),None)
    need(current,"Missing working desktop entry")
    fallback=next((e for e in parsed["entry"] if e.get("id")=="83gh-gui-lv-exact" and e.get("enabled",True)),None)
    need(fallback and (cfg.parent/fallback["path"]).is_file(),"Missing working macOS App Compatibility fallback")
    source=cfg.parent/current["path"]
    expected_name={"83gh-usbstorage-native1200":"kc-83gh-owner-gui-native1200-usbstorage.macho","83gh-audio-v2-native1200":"kc-83gh-owner-gui-native1200-audio-v2.macho"}[current["id"]]
    baseline=efi/expected_name
    need(source.name==baseline.name,"Wrong desktop payload")
    print("Baseline:",current["id"])
    for suf in SUFFIXES:
        a,b=Path(str(source)+suf),Path(str(baseline)+suf)
        need(a.is_file() and b.is_file() and h.sha(a)==h.sha(b),"Baseline mismatch "+suf)
    name="kc-83gh-owner-gui-native1200-usbc.macho"
    target=efi/name
    dest=source.with_name(name)
    need(not any(Path(str(dest)+s).exists() for s in SUFFIXES),"USB-C payload already exists")
    need(not target.exists(),"Local USB-C KC already exists")
    entry=dict(current,id="83gh-usbc-native1200",title="83GH - Native 1200 + USB-C",path=str(Path(current["path"]).with_name(name)))
    # Preserve the selected working desktop and LV fallback; rotate only a known older entry.
    need(len(parsed["entry"])<=4,"Existing menu exceeds four entries")
    need(not any(e.get("id")==entry["id"] for e in parsed["entry"]),"USB-C entry already exists")
    if len(parsed["entry"])==4:
        candidates=[ns.replace] if ns.replace else ["83gh-fskit-native1200","83gh-audio-native1200","83gh-audio-v2-native1200"]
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
    work=x/"native-83gh-usbc"
    work.mkdir(parents=True,exist_ok=True)
    descriptor=prepare(root,dvm,work)
    native += [Path(plan["hid"]),descriptor,x/"native-83gh-wifi-addonfix/X1Wifi.json"]
    need(all(p.is_file() for p in native),"Missing native descriptor")
    native_ids={json.loads(p.read_text())["bundle"] for p in native}
    need(native_ids==present-set(oe),"Native descriptors differ from working KC: "+str(sorted(native_ids^(present-set(oe)))))
    # Preserve all original Apple members of the running KC, not just a fixed list.
    keep=[k for k in oe if k!="com.apple.kernel" and k in (present|added)]
    seg=x/"layout-83gh-jitdiag/segaddrs.json"
    if not seg.is_file(): seg=x/"layout-83gh-watchdog/segaddrs.json"
    kernel=x/"kernel-83gh-lv-exact-kc.macho"
    need(kernel.is_file() and seg.is_file(),"Missing original compatible kernel/layout")
    need(not target.exists(),"Local target already exists; inspect or move it aside before rebuilding")
    del orig
    need(h.build(root,dvm,seg,kernel,keep,native,target,work/"build.log"),"USB-C KC link failed; USB unchanged")
    b=target.read_bytes()
    be=h.entries(b)
    need(set(be)==present|added,"KC members differ from expected: "+str(sorted(set(be)^(present|added))))
    need(h.uuid(a,ae["com.apple.kernel"])==h.uuid(b,be["com.apple.kernel"]),"Kernel UUID mismatch")
    need(b"83GHNative1200" in b and b"83GHWifiStage" in b and b"[83gh-audio]" in b and b"83GHUsbCDriver" in b,"Working feature markers missing")
    for suf in SUFFIXES[1:]:
        shutil.copyfile(Path(str(baseline)+suf),Path(str(target)+suf))
    print("USB-C KC BUILT AND VERIFIED")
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
    backup=cfg.with_name(cfg.name+".before-usbc-"+str(time.time_ns()))
    shutil.copy2(cfg,backup)
    tmp=cfg.with_name(cfg.name+".usbc.tmp")
    with tmp.open("x") as f:
        f.write(new); f.flush(); os.fsync(f.fileno())
    os.replace(tmp,cfg)
    os.sync()
    print("USB-C ENTRY INSTALLED; boot '83GH - Native 1200 + USB-C'")
    print("Previous working payload retained; menu backup:",backup)
    print("Menu entries:",len(expected))

if __name__=="__main__":
    main()
