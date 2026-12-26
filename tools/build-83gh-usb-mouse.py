#!/usr/bin/env python3
"""83GH isolated USB mouse bring-up."""
import argparse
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

def macho_commands(data, start=0):
    need(data[start:start+4]==b"\xcf\xfa\xed\xfe","Not a Mach-O 64-bit file")
    n, size=struct.unpack_from("<II",data,start+16)
    p=start+32
    end=p+size
    need(end<=len(data) and n<=65536,"Invalid Mach-O commands")
    for _ in range(n):
        need(p+8<=end,"Invalid Mach-O command")
        typ,sz=struct.unpack_from("<II",data,p)
        need(sz>=8 and p+sz<=end,"Invalid Mach-O command size")
        yield typ,data[p:p+sz]
        p+=sz
    need(p==end,"Invalid Mach-O command totals")

def entries(data):
    result={}
    for typ, cmd in macho_commands(data):
        if typ==0x80000035:
            off=struct.unpack_from("<Q",cmd,16)[0]
            string=struct.unpack_from("<I",cmd,24)[0]
            need(string<len(cmd),"Invalid fileset name")
            key=cmd[string:].split(b"\0",1)[0].decode()
            need(key not in result,"Duplicate fileset entry")
            result[key]=off
    return result

def uuid(data,start=0):
    return next((c[8:24].hex() for t,c in macho_commands(data,start) if t==0x1b),None)

def build(root,dvm,seg,kernel,keep,native,out,log):
    cmd=["python3",root/"tools/stage1-kc/kc_build_x1.py",dvm/"out/kc/kc27.bin",kernel,out,"--keep",*keep,"--native",*native]
    with log.open("w") as f:
        proc=subprocess.Popen([str(v) for v in cmd],env=dict(os.environ,DVM_DIR=str(dvm),SEGADDRS_JSON=str(seg)),stdout=subprocess.PIPE,stderr=subprocess.STDOUT,text=True)
        for line in proc.stdout:
            print(line,end="",flush=True)
            f.write(line)
        code=proc.wait()
    if code:
        print("Link failed. See",log,flush=True)
        return False
    if re.search(r"[1-9][0-9]* problem slots",log.read_text()):
        print("Incompatible vtable. See",log,flush=True)
        return False
    run(["python3",root/"tools/stage1-kc/kc_fix_subtype.py",out])
    need(out.is_file(),"KC output missing")
    return True


def menu_update(old,base,entry):
    p=tomllib.loads(old)
    need(base in p["entry"],"Working input menu entry changed")
    need(not any(e.get("id")==entry["id"] for e in p["entry"]),"USB test entry exists")
    parts=re.split(r"(?m)^\[\[entry\]\][ \t]*$",old)
    match=[i for i in range(1,len(parts)) if tomllib.loads(parts[i]).get("id")==base["id"]]
    need(len(match)==1,"Could not match input entry")
    block=parts[match[0]]
    for key in ("id","title","args","path"):
        block,n=re.subn(r"(?m)^"+key+r"[ \t]*=.*$",lambda _:key+" = "+json.dumps(entry[key]),block)
        need(n==1,"Unexpected entry format "+key)
    parts.insert(match[0]+1,block)
    new="\n[[entry]]".join(parts)
    parsed=tomllib.loads(new)
    need([e for e in parsed["entry"] if e.get("id")!=entry["id"]]==p["entry"],"Existing entries changed")
    need([e for e in parsed["entry"] if e.get("id")==entry["id"]]==[entry],"New entry mismatch")
    need({k:v for k,v in parsed.items() if k!="entry"}=={k:v for k,v in p.items() if k!="entry"},"Global config changed")
    return new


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
};
'''+s[b:]
    s=single(s,'#include "../native-display/X1PlatformShared.h"','#include "X1PlatformShared.h"')
    # Logical bus 2 is retained; hub-resume capacity is independent of active controller count.
    s=single(s,"X1HubResume::kDefaultMaxBus == kNumControllers","X1HubResume::kDefaultMaxBus >= 2 && X1HubResume::kDefaultMaxBus >= kNumControllers")
    s=single(s,"            validMask[idx] = true;","""            if (!(mmioRead32(base, capLen + 0x04u) & 1u)) {
                IOLog("[83gh-usb] controller did not halt; skipping\\n");
                map->release();
                continue;
            }
            validMask[idx] = true;""")
    s=single(s,"        (void)setupUsbSmmuCoherency(validSids, validCount);",'''        if (!setupUsbSmmuCoherency(validSids, validCount)) {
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
    ap.add_argument("--config",required=True,type=Path)
    ap.add_argument("--apply",action="store_true")
    ap.add_argument("--install-only",action="store_true")
    ns=ap.parse_args()
    root=Path.cwd().resolve()
    dvm=root.parent/"xnulinux-dvm"
    original=root/"build/xnu-x1/native-83gh-input"
    work=root/"build/xnu-x1/native-83gh-usb"
    work.mkdir(parents=True,exist_ok=True)
    plan=json.loads((original/"input-plan.json").read_text())
    receipt=json.loads((original/"input-build-verified.json").read_text())
    cfg=ns.config.resolve()
    source=cfg.parent/"Payloads/kc-83gh-owner-gui-input.macho"
    need((cfg.parent/"M1-83GH.TAG").is_file(),"Wrong boot USB")
    need(run(["findmnt","-n","-o","UUID","-T",cfg],capture_output=True,text=True).stdout.strip().upper()=="76D8-790F","Wrong USB UUID")
    for suf,hashval in receipt["files"].items():
        need(sha(Path(str(source)+suf))==hashval,"Working input payload changed")
    old=cfg.read_text()
    matches=[e for e in tomllib.loads(old)["entry"] if e.get("id")=="83gh-gui-input"]
    need(len(matches)==1,"Missing working input entry")
    base=matches[0]
    need(base["path"]=="Payloads/"+source.name,"Working input path mismatch")
    args=[x for x in base["args"].split() if not x.startswith(("x1-usb-host=","x1-usb-smmu=","x1-usb-probe="))]+["x1-usb-host=1","x1-usb-smmu=1","x1-usb-probe=0"]
    need(len(" ".join(args).encode("ascii"))<=1023,"Boot arguments too long")
    nameout="kc-83gh-owner-gui-usb.macho"
    entry=dict(base,id="83gh-gui-usb",title="83GH - Native Metal + Input + USB Mouse",path="Payloads/"+nameout,args=" ".join(args))
    new=menu_update(old,base,entry)
    final=root/"build/efi"/nameout
    verified=work/"verified.json"
    if not ns.install_only:
        need(not final.exists() and not verified.exists(),"USB output exists; use --install-only")
        descriptor=prepare(root,dvm,work)
        seg=root/"build/xnu-x1/layout-83gh-jitdiag/segaddrs.json"
        if not seg.is_file():
            seg=root/"build/xnu-x1/layout-83gh-watchdog/segaddrs.json"
        need(seg.is_file(),"Missing known segment layout")
        need(len(plan["kernels"])==1,"Ambiguous kernel")
        kernel=Path(plan["kernels"][0])
        preferred={"com.x1.driver.NVMeBlock":"native-83gh-isc/","com.x1.driver.GopDisplay":"native-83gh-regdiag/"}
        natives=[]
        for bundle in plan["native"]:
            candidates=[Path(p) for p in plan["candidates"][bundle]]
            if bundle in preferred:
                candidates=[p for p in candidates if preferred[bundle] in str(p)]
            need(len(candidates)==1 and candidates[0].is_file(),"Ambiguous native descriptor "+bundle)
            natives.append(candidates[0])
        with tempfile.TemporaryDirectory(prefix="usb-link-",dir=work) as tmp:
            tmp=Path(tmp)
            baseline=tmp/"baseline.macho"
            need(build(root,dvm,seg,kernel,plan["keep"],natives+[Path(plan["hid"])],baseline,work/"baseline.log"),"Input baseline link failed")
            need(sha(baseline)==receipt["files"][""],"Input baseline not exact; refusing deployment")
            print("WORKING INPUT BASELINE EXACT")
            target=tmp/nameout
            keep=list(dict.fromkeys(plan["keep"]+[XHCI,"com.apple.driver.usb.AppleUSBHub","com.apple.driver.usb.AppleUSBHostCompositeDevice","com.apple.driver.usb.IOUSBHostHIDDevice","com.apple.driver.AppleUSBHIDMouse"]))
            need(build(root,dvm,seg,kernel,keep,natives+[Path(plan["hid"]),descriptor],target,work/"usb.log"),"USB link failed")
            a=source.read_bytes()
            b=target.read_bytes()
            ae,be=entries(a),entries(b)
            need(set(ae)<=set(be) and set(keep)<=set(be) and "com.x1.driver.UsbXhci" in be and uuid(a,ae["com.apple.kernel"])==uuid(b,be["com.apple.kernel"]),"KC composition changed")
            need(b"[83gh-usb]" in b,"USB safety marker missing")
            shutil.copyfile(target,final)
            shutil.copyfile(target.with_suffix(".natives.json"),final.with_suffix(".natives.json"))
        shutil.copyfile(Path(str(source)+".adt"),Path(str(final)+".adt"))
        for suf in receipt["files"]:
            if suf not in ("",".adt"):
                shutil.copyfile(Path(str(source)+suf),Path(str(final)+suf))
        hashes={suf:sha(Path(str(final)+suf)) for suf in receipt["files"]}
        verified.write_text(json.dumps({"base":receipt["files"][""],"hashes":hashes},indent=2)+"\n")
        print("USB KC VERIFIED:",final)
    rec=json.loads(verified.read_text())
    need(rec["base"]==receipt["files"][""],"USB output not made against current base")
    for suf,h in rec["hashes"].items():
        need(suf in receipt["files"] and sha(Path(str(final)+suf))==h,"USB output verification failed")
    if not ns.apply:
        print("Run --install-only --apply to install.")
        return
    need(os.access(cfg.parent,os.W_OK) and os.access(source.parent,os.W_OK),"USB not writable. Use sudo --install-only --apply")
    dst=source.parent/nameout
    need(not any(Path(str(dst)+suf).exists() for suf in rec["hashes"]),"Existing USB payload")
    need(cfg.read_text()==old,"Menu changed during build")
    for suf,h in rec["hashes"].items():
        dest=Path(str(dst)+suf)
        with dest.open("xb") as f, Path(str(final)+suf).open("rb") as inp:
            shutil.copyfileobj(inp,f)
            f.flush()
            os.fsync(f.fileno())
        need(sha(dest)==h,"USB verification failed")
    backup=cfg.with_name(cfg.name+".backup-usb-"+str(time.time_ns()))
    shutil.copyfile(cfg,backup)
    tmp=cfg.with_name(cfg.name+".usb.tmp")
    with tmp.open("x") as f:
        f.write(new)
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp,cfg)
    os.sync()
    print("USB BOOT ENTRY INSTALLED:",entry["title"])
    print("Working desktop and keyboard/trackpad entry preserved:",backup)

if __name__=="__main__":
    main()
