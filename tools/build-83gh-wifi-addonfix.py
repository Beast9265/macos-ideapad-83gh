#!/usr/bin/env python3
"""83GH isolated WCN7850 Wi-Fi bring-up."""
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


def read_adt(data, pos=0, depth=0):
    need(depth < 64 and pos + 8 <= len(data), "Invalid ADT node")
    np, nc = struct.unpack_from("<II", data, pos)
    need(np <= 4096 and nc <= 4096, "Invalid ADT node counts")
    pos += 8
    props = []
    for _ in range(np):
        start = pos
        need(pos + 36 <= len(data), "Truncated ADT property")
        key, length = struct.unpack_from("<32sI", data, pos)
        length &= 0x7fffffff
        pos += 36
        end = pos + ((length + 3) & ~3)
        need(end <= len(data), "Truncated ADT property value")
        props.append((key.split(b"\0", 1)[0], data[pos:pos+length], data[start:end]))
        pos = end
    children = []
    for _ in range(nc):
        child, pos = read_adt(data, pos, depth+1)
        children.append(child)
    return (props, children), pos

def name(n):
    return next((v.split(b"\0", 1)[0] for k,v,_ in n[0] if k == b"name"), b"")

def emit(n):
    return struct.pack("<II", len(n[0]),len(n[1])) + b"".join(p[2] for p in n[0]) + b"".join(emit(c) for c in n[1])


XHCI="com.apple.driver.usb.AppleUSBXHCI"
WIFI="com.x1.driver.Wifi"
ETH="com.x1.driver.Ethernet"
OLD_ETH="com.unixnu.driver.DroidVMEthernet"

def write_json(path, obj):
    path.write_text(json.dumps(obj,indent=2)+"\n")

def instrument_wifi(s):
    def once(a,b):
        nonlocal s
        need(s.count(a)==1,"Unexpected Wi-Fi source: "+a[:100])
        s=s.replace(a,b)
    once("bool addonInit()\n", '''static IOService *g83ghWifiService = nullptr;
static void wifiStage83(const char *stage)
{
    if (g83ghWifiService)
        g83ghWifiService->setProperty("83GHWifiStage", stage);
}
static void wifiValue83(const char *key, uint64_t value)
{
    if (g83ghWifiService)
        g83ghWifiService->setProperty(key, value, 64);
}
bool addonInit()
''')
    once("    registerService();\n    if (!enable)\n        return true;\n    if (!addonInit() || !poolInit(mib) || !hwSetup()) {\n        xlog(\"setup failed\\n\");\n        return true;\n    }", '''    g83ghWifiService = this;
    wifiValue83("83GHWifiEnabled", enable);
    wifiStage83("registered");
    registerService();
    if (!enable) {
        wifiStage83("disabled by boot argument");
        return true;
    }
    wifiStage83("firmware addon mapping");
    if (!addonInit()) {
        wifiStage83("FAILED addonInit");
        return true;
    }
    wifiStage83("DMA pool allocation");
    if (!poolInit(mib)) {
        wifiStage83("FAILED poolInit");
        return true;
    }
    wifiValue83("83GHWifiDmaAddress", gPoolPa);
    wifiValue83("83GHWifiDmaSize", gPoolLen);
    wifiStage83("PCI hardware setup");
    if (!hwSetup()) {
        wifiStage83("FAILED hwSetup");
        return true;
    }
    wifiStage83("PCI hardware ready");''')
    # Observe the driver's existing PCI reads/allocations; do not add hardware accesses.
    if '    uint32_t id = gCfg.r32(0x0);' in s and 'uint32_t lnk = gDbi.r32(0x80)' in s:
        once('    uint32_t id = gCfg.r32(0x0);', '''    uint32_t id = gCfg.r32(0x0);
    wifiValue83("83GHWifiPCILink", lnk);
    wifiValue83("83GHWifiPCIID", id);''')
    bar='    uint64_t bar = (uint64_t(gCfg.r32(0x14)) << 32 | gCfg.r32(0x10)) & ~0xfULL;'
    if bar in s:
        once(bar,bar+'\n    wifiValue83("83GHWifiBAR", bar);')
    if '    gMsiAddr = uint32_t(msiPa);' in s:
        once('    gMsiAddr = uint32_t(msiPa);','    gMsiAddr = uint32_t(msiPa);\n    wifiValue83("83GHWifiMSIAddress", msiPa);')
    once('    int r = nw_wifi_start(&gPlat, &gBoard);', '''    wifiStage83("Ath12k firmware startup");
    int r = nw_wifi_start(&gPlat, &gBoard);
    wifiValue83("83GHWifiAthResult", static_cast<uint64_t>(static_cast<int64_t>(r)));
    wifiValue83("83GHWifiAthStage", nw_wifi_stats.stage);
    wifiValue83("83GHWifiAthError", static_cast<uint64_t>(static_cast<int64_t>(nw_wifi_stats.last_err)));
    wifiStage83(r ? "FAILED nw_wifi_start" : "Ath12k firmware started");''')
    once('    ethAttach();', '''    ethAttach();
    wifiValue83("83GHWifiEthernetAttached", gEthAttached ? 1 : 0);
    wifiStage83(gEthAttached ? "Ath12k and en0 ready" : "FAILED Ethernet attach");''')
    # Keep the Yoga package validation, expose the exact failure, and use
    # a bounded IOMemoryDescriptor read as an alternative to a read-only mapping.
    a=s.index("bool addonInit()\n{")
    b=s.index("\nint pFwGet(",a)
    s=s[:a]+'''static uint8_t *g83ghAddonCopy = nullptr;

static bool wifiAddonHeader83(const uint8_t *buf, uint64_t length)
{
    uint64_t total = 0;
    uint32_t count = 0;
    memcpy(&total, buf + 16, 8);
    memcpy(&count, buf + 12, 4);
    const bool magic = memcmp(buf, "NGPUADD2", 8) == 0;
    const bool tag = memcmp(buf + 8, "X1EW", 4) == 0;
    wifiValue83("83GHWifiAddonMagicOK", magic);
    wifiValue83("83GHWifiAddonTagOK", tag);
    wifiValue83("83GHWifiAddonHeaderTotal", total);
    wifiValue83("83GHWifiAddonHeaderCount", count);
    if (!magic || !tag || total != length || count > 16 ||
        24 + count * sizeof(AddonEntry) > total)
        return false;
    for (uint32_t i = 0; i < count; ++i) {
        AddonEntry e;
        memcpy(&e, buf + 24 + i * sizeof(e), sizeof(e));
        if (e.off < 24 + count * sizeof(e) || e.off > total ||
            e.size > total - e.off)
            return false;
    }
    gAddonCount = count;
    gAddonLen = total;
    return true;
}

bool addonInit()
{
    IORegistryEntry *mm = IORegistryEntry::fromPath("/chosen/memory-map", gIODTPlane);
    if (!mm)
        mm = IORegistryEntry::fromPath("IODeviceTree:/chosen/memory-map", gIODTPlane);
    if (!mm) {
        g83ghWifiService->setProperty("83GHWifiAddonResult", "memory-map lookup failed");
        return false;
    }
    OSData *d = OSDynamicCast(OSData, mm->getProperty("GpuAddon"));
    uint64_t r[2] = {};
    wifiValue83("83GHWifiAddonPropertyBytes", d ? d->getLength() : 0);
    if (d && d->getLength() == 16)
        memcpy(r, d->getBytesNoCopy(), 16);
    mm->release();
    wifiValue83("83GHWifiAddonPA", r[0]);
    wifiValue83("83GHWifiAddonLength", r[1]);
    if (!r[0] || r[1] < 24 || r[1] > (64ULL << 20) ||
        r[0] + r[1] < r[0]) {
        g83ghWifiService->setProperty("83GHWifiAddonResult", "invalid physical range");
        return false;
    }
    IOMemoryDescriptor *md = IOMemoryDescriptor::withPhysicalAddress(r[0], r[1], kIODirectionIn);
    if (!md) {
        g83ghWifiService->setProperty("83GHWifiAddonResult", "physical descriptor failed");
        return false;
    }
    gAddonMap = md->createMappingInTask(kernel_task, 0, kIOMapAnywhere | kIOMapReadOnly);
    if (gAddonMap && gAddonMap->getVirtualAddress()) {
        const uint8_t *p = reinterpret_cast<const uint8_t *>(gAddonMap->getVirtualAddress());
        if (wifiAddonHeader83(p, r[1])) {
            gAddon = p;
            md->release();
            g83ghWifiService->setProperty("83GHWifiAddonResult", "Yoga read-only mapping OK");
            return true;
        }
        g83ghWifiService->setProperty("83GHWifiAddonMapping", "invalid mapped header");
    } else {
        g83ghWifiService->setProperty("83GHWifiAddonMapping", "mapping failed");
    }
    if (gAddonMap) {
        gAddonMap->release();
        gAddonMap = nullptr;
    }
    uint8_t header[24] = {};
    IOByteCount got = md->readBytes(0, header, sizeof(header));
    wifiValue83("83GHWifiAddonHeaderReadBytes", got);
    if (got != sizeof(header) || memcmp(header, "NGPUADD2X1EW", 12) != 0) {
        md->release();
        g83ghWifiService->setProperty("83GHWifiAddonResult", "descriptor header read failed");
        return false;
    }
    uint64_t total = 0;
    memcpy(&total, header + 16, 8);
    if (total != r[1]) {
        md->release();
        g83ghWifiService->setProperty("83GHWifiAddonResult", "descriptor header size mismatch");
        return false;
    }
    g83ghAddonCopy = static_cast<uint8_t *>(IOMallocData(static_cast<size_t>(r[1])));
    if (!g83ghAddonCopy) {
        md->release();
        g83ghWifiService->setProperty("83GHWifiAddonResult", "firmware copy allocation failed");
        return false;
    }
    got = md->readBytes(0, g83ghAddonCopy, r[1]);
    md->release();
    wifiValue83("83GHWifiAddonCopyBytes", got);
    if (got != r[1] || !wifiAddonHeader83(g83ghAddonCopy, r[1])) {
        IOFreeData(g83ghAddonCopy, static_cast<size_t>(r[1]));
        g83ghAddonCopy = nullptr;
        g83ghWifiService->setProperty("83GHWifiAddonResult", "firmware copy validation failed");
        return false;
    }
    gAddon = g83ghAddonCopy;
    g83ghWifiService->setProperty("83GHWifiAddonResult", "validated firmware copy OK");
    return true;
}
'''+s[b:]
    return s

def prepare_wifi(root,dvm,work):
    src=root/"tools/stage1-kc/native-wifi"
    backend=root/"build/ath12k"
    ath=json.loads((backend/"obj/objects.json").read_text())
    ath=[Path(p) if Path(p).is_absolute() else root/p for p in ath]
    need(ath and all(p.is_file() for p in ath),"Ath12k objects missing")
    record=json.JSONDecoder().raw_decode((root/"build/xnu-x1/obj/DEVELOPMENT_ARM64_BCM2837/iokit/DEVELOPMENT/IOPlatformExpert.cpo.json").read_text().lstrip())[0]
    sdk=dvm/"toolchains/sdks/MacOSX26.1.sdk/System/Library/Frameworks/Kernel.framework/Headers"
    objs=[]
    for filename in ("X1Wifi.cpp","X1Apple80211.cpp","X1WifiAwdl.cpp"):
        source=src/filename
        if filename=="X1Wifi.cpp":
            patched=work/filename
            patched.write_text(instrument_wifi(source.read_text()))
            source=patched
        out=work/(source.stem+".o")
        args=record["arguments"]
        cmd=[]
        i=hits=outputs=0
        while i<len(args):
            v=args[i]
            if v==record["file"]:
                cmd.append(str(source));hits+=1
            elif v=="-o":
                cmd+=["-o",str(out)];i+=1;outputs+=1
            elif v in ("-MF","-MJ","-MT","-MQ"):
                i+=1
            elif v=="-Xclang" and i+1<len(args) and args[i+1].startswith("-W"):
                i+=1
            elif v not in ("-MD","-MMD","-MP","-g") and not v.startswith("-W"):
                cmd.append(v)
            i+=1
        need(hits==outputs==1,"Unexpected compiler recipe")
        for inc in (src,root/"tools/stage1-kc/native-display",root/"tools/stage1-kc/native-aes",root/"build/xnu-x1/inc-net",backend/"src/include"):
            cmd+=["-I",str(inc)]
        cmd+=["-isystem",str(sdk),"-Wno-deprecated-declarations","-Wno-unknown-warning-option","-Wno-missing-designated-field-initializers"]
        run(cmd,cwd=record["directory"],env=dict(os.environ,CCC_OVERRIDE_OPTIONS="+-Wno-error=missing-designated-field-initializers"))
        objs.append(out)
        print("Compiled",filename,flush=True)
    write_json(work/"objects.json",[str(p) for p in objs+ath])
    desc=work/"X1Wifi.json"
    write_json(desc,{"name":"X1Wifi","bundle":WIFI,"version":"1.0.0","objects":str(work/"objects.json"),
        "start":"_x1_wifi_start","stop":"_x1_wifi_stop","libraries":{"com.apple.kpi."+k:"18.0.0" for k in ("iokit","libkern","mach","bsd","private","unsupported")},
        "personalities":{"X1Wifi":{"CFBundleIdentifier":WIFI,"IOClass":"X1Wifi","IOProviderClass":"IOResources","IOResourceMatch":"IOKit","IOMatchCategory":"X1Wifi"}}})
    return desc

def prepare_ethernet(root,work):
    src=root/"build/xnu-x1/native-83gh-ethernet/X1Ethernet/X1Ethernet.json"
    m=json.loads(src.read_text())
    need(m["bundle"]==ETH and m["personalities"]["X1Ethernet"]["IOResourceMatch"]=="IOBSD","Wrong Ethernet bridge")
    objects=json.loads(Path(m["objects"]).read_text())
    need(objects and all(Path(p).is_file() for p in objects),"Missing Ethernet objects")
    obj=Path(objects[0])
    need(b"X1Ethernet" in obj.read_bytes() and b"cannot attach IOEthernetInterface" in obj.read_bytes(),"Wrong Ethernet object")
    m.setdefault("patch_personalities",{}).setdefault("com.apple.iokit.IOTimeSyncFamily",{}).setdefault("IOTimeSyncRootService",{})["IOResourceMatch"]="X1Ethernet"
    dst=work/"X1Ethernet.json"
    write_json(dst,m)
    return dst

def addon(root,source,target):
    import runpy
    blobs={}
    if source.is_file():
        data=source.read_bytes()
        need(data[:12]==b"NGPUADD2X1EW","Existing addon has different format; cannot merge")
        count,total=struct.unpack_from("<IQ",data,12)
        need(count<=16 and total==len(data),"Invalid existing addon")
        for i in range(count):
            n,off,size=struct.unpack_from("<48sQQ",data,24+64*i)
            n=n.split(b"\0",1)[0].decode()
            need(n not in blobs and off+size<=total,"Invalid addon item")
            if n!="join.txt":
                blobs[n]=data[off:off+size]
    fw=Path("/usr/lib/firmware/ath12k/WCN7850/hw2.0")
    for n in ("amss.bin","m3.bin","board-2.bin"):
        p=fw/n
        need(p.is_file() and p.stat().st_size>0,"Missing "+str(p))
        blobs[n]=p.read_bytes()
    helper=runpy.run_path(str(root/"tools/stage5-wifi/make-wifi-addon.py"))
    names=helper.get("BUNDLE",())
    bundle=root/"build/stage5-wifi/bundle"
    if names and all((bundle/n).is_file() for n in names):
        for n in names: blobs[n]=(bundle/n).read_bytes()
        print("Existing supplicant bundle included")
    else:
        print("No local supplicant bundle: this first test is firmware and scanning.")
    need(len(blobs)<=16,"Too many addon items")
    at=(24+64*len(blobs)+4095)&~4095
    tab=[]; body=bytearray()
    for n,data in blobs.items():
        need(0<len(n.encode())<48,"Invalid addon name")
        tab.append(struct.pack("<48sQQ",n.encode(),at+len(body),len(data)))
        body+=data
        body+=bytes((-len(body))%4096)
    h=b"NGPUADD2X1EW"+struct.pack("<IQ",len(blobs),at+len(body))+b"".join(tab)
    need(at+len(body)<=64<<20,"Addon too large")
    target.write_bytes(h+bytes(at-len(h))+body)
    print("Local firmware addon:",target.stat().st_size,"bytes")

def addon_adt(data):
    tree,end=read_adt(data)
    need(emit(tree)==data[:end] and not any(data[end:]),"ADT roundtrip failed")
    chosen=[c for c in tree[1] if name(c)==b"chosen"]
    need(len(chosen)==1,"No chosen node")
    mm=[c for c in chosen[0][1] if name(c)==b"memory-map"]
    need(len(mm)==1,"No memory-map node")
    props=mm[0][0]
    old=[p for p in props if p[0]==b"GpuAddon"]
    need(len(old)<=1 and (not old or old[0][1]==bytes(16)),"Unexpected existing GpuAddon range")
    if not old:
        props.append((b"GpuAddon",bytes(16),struct.pack("<32sI",b"GpuAddon",16)+bytes(16)))
    result=emit(tree)+data[end:]
    t,s=read_adt(result)
    need(emit(t)==result[:s] and not any(result[s:]),"Modified ADT verification failed")
    return result

def main():
    ap=argparse.ArgumentParser(description="Build separate experimental 83GH Wi-Fi KC")
    ap.add_argument("--config",required=True,type=Path)
    ap.add_argument("--apply",action="store_true")
    ap.add_argument("--install-only",action="store_true")
    ns=ap.parse_args()
    root=Path.cwd().resolve()
    dvm=root.parent/"xnulinux-dvm"
    x=root/"build/xnu-x1"
    work=x/"native-83gh-wifi-addonfix"
    work.mkdir(parents=True,exist_ok=True)
    plan=json.loads((x/"native-83gh-input/input-plan.json").read_text())
    usb=x/"native-83gh-usb"
    receipt=json.loads((usb/"verified.json").read_text())
    cfg=ns.config.resolve()
    need((cfg.parent/"M1-83GH.TAG").is_file(),"Wrong boot USB")
    need(run(["findmnt","-n","-o","UUID","-T",cfg],capture_output=True,text=True).stdout.strip().upper()=="76D8-790F","Wrong USB UUID")
    old=cfg.read_text()
    base=[e for e in tomllib.loads(old)["entry"] if e.get("id")=="83gh-gui-usb"]
    need(len(base)==1,"Missing working USB entry")
    base=base[0]
    source=cfg.parent/base["path"]
    need(source.name=="kc-83gh-owner-gui-usb.macho","Unexpected USB payload path")
    hashes=receipt["hashes"]
    for suf,h in hashes.items():
        need(sha(Path(str(source)+suf))==h,"USB baseline changed: "+suf)
    nameout="kc-83gh-owner-gui-wifi-addonfix.macho"
    final=root/"build/efi"/nameout
    verification=work/"verified.json"
    args=[a for a in base["args"].split() if not a.startswith(("x1-wifi=","x1-wifi-irq=","x1-wifi-selfscan=","x1-awdl="))]
    args+=["x1-wifi-irq=0","x1-awdl=0"]
    bridge=dict(base,id="83gh-gui-wifi-bridge",title="83GH - WiFi bridge only (radio off)",path="Payloads/"+nameout,args=" ".join(args+["x1-wifi=0"]))
    test=dict(base,id="83gh-gui-wifi-addonfix",title="83GH - WiFi firmware mapping fix",path="Payloads/"+nameout,args=" ".join(args+["x1-wifi=1","x1-wifi-selfscan=1"]))
    need(all(len(e["args"].encode("ascii"))<=1023 for e in (bridge,test)),"Boot args exceed loader limit")
    new=menu_update(old,base,test)
    if not ns.install_only:
        need(not final.exists() and not verification.exists(),"Output exists; use --install-only if verified")
        pci=Path("/sys/bus/pci/devices/0004:01:00.0")
        need(all((pci/k).read_text().strip().lower()==v for k,v in {"vendor":"0x17cb","device":"0x1107","subsystem_vendor":"0x17aa","subsystem_device":"0xe0e9"}.items()),"Unexpected PCI Wi-Fi device")
        bar0=int((pci/"resource").read_text().split()[0],16)
        need(0x7c300000<=bar0<=0x7dffffff-0x1fffff,"Linux BAR0 outside driver MEM aperture: "+hex(bar0))
        print("Linux Wi-Fi identity and BAR0 verified:",hex(bar0))
        seg=x/"layout-83gh-jitdiag/segaddrs.json"
        if not seg.is_file(): seg=x/"layout-83gh-watchdog/segaddrs.json"
        need(seg.is_file() and len(plan["kernels"])==1,"Missing known kernel or segment layout")
        kernel=Path(plan["kernels"][0])
        preferred={"com.x1.driver.NVMeBlock":"native-83gh-isc/","com.x1.driver.GopDisplay":"native-83gh-regdiag/"}
        native=[]
        for bundle in plan["native"]:
            cand=[Path(p) for p in plan["candidates"][bundle]]
            if bundle in preferred: cand=[p for p in cand if preferred[bundle] in str(p)]
            need(len(cand)==1 and cand[0].is_file(),"Ambiguous descriptor: "+bundle)
            native.append(cand[0])
        native += [Path(plan["hid"]),usb/"driver/X1UsbXhci.json"]
        keep=list(dict.fromkeys(plan["keep"]+[XHCI,"com.apple.driver.usb.AppleUSBHub","com.apple.driver.usb.AppleUSBHostCompositeDevice","com.apple.driver.usb.IOUSBHostHIDDevice","com.apple.driver.AppleUSBHIDMouse"]))
        with tempfile.TemporaryDirectory(prefix="wifi-link-",dir=work) as t:
            t=Path(t)
            baseline=t/"baseline.macho"
            need(build(root,dvm,seg,kernel,keep,native,baseline,work/"baseline.log"),"USB baseline link failed")
            need(sha(baseline)==hashes[""],"USB baseline not byte-exact; refusing to deploy")
            print("WORKING USB BASELINE EXACT")
            wifi=prepare_wifi(root,dvm,work)
            eth=prepare_ethernet(root,work)
            bundles=[json.loads(p.read_text())["bundle"] for p in native]
            need(bundles.count(OLD_ETH)==1 and ETH not in bundles,"Unexpected current Ethernet bridge")
            native[bundles.index(OLD_ETH)]=eth
            native.append(wifi)
            target=t/nameout
            need(build(root,dvm,seg,kernel,keep,native,target,work/"wifi.log"),"Wi-Fi KC link failed")
            a,b=source.read_bytes(),target.read_bytes()
            ae,be=entries(a),entries(b)
            need((set(ae)-{OLD_ETH})|{ETH,WIFI}==set(be),"Unexpected KC membership change")
            need(uuid(a,ae["com.apple.kernel"])==uuid(b,be["com.apple.kernel"]),"Kernel UUID changed")
            need(b"83GHWifiStage" in b and b"[83gh-usb]" in b,"Required driver markers missing")
            adt=addon_adt(Path(str(source)+".adt").read_bytes())
            addon(root,Path(str(source)+".gpuaddon"),t/"wifi.gpuaddon")
            shutil.copyfile(target,final)
            shutil.copyfile(target.with_suffix(".natives.json"),final.with_suffix(".natives.json"))
            Path(str(final)+".adt").write_bytes(adt)
            shutil.copyfile(t/"wifi.gpuaddon",Path(str(final)+".gpuaddon"))
        for suf in hashes:
            if suf not in ("",".adt",".gpuaddon"):
                shutil.copyfile(Path(str(source)+suf),Path(str(final)+suf))
        out_hashes={suf:sha(Path(str(final)+suf)) for suf in set(hashes)|{".gpuaddon"}}
        write_json(verification,{"base":hashes,"hashes":out_hashes})
        print("WIFI KC VERIFIED:",final)
    saved=json.loads(verification.read_text())
    need(saved["base"]==hashes,"Not built from current USB baseline")
    for suf,h in saved["hashes"].items():
        need(sha(Path(str(final)+suf))==h,"Output hash mismatch")
    if not ns.apply:
        print("Run --install-only --apply to install the experimental diagnostic entry.")
        return
    need(os.access(cfg.parent,os.W_OK) and os.access(source.parent,os.W_OK),"USB not writable; rerun with sudo --install-only --apply")
    dst=source.parent/nameout
    need(not any(Path(str(dst)+suf).exists() for suf in saved["hashes"]),"Destination payload exists")
    need(cfg.read_text()==old,"Menu changed during build")
    for suf,h in saved["hashes"].items():
        p=Path(str(dst)+suf)
        with p.open("xb") as f,Path(str(final)+suf).open("rb") as inp:
            shutil.copyfileobj(inp,f);f.flush();os.fsync(f.fileno())
        need(sha(p)==h,"USB copy hash mismatch")
    backup=cfg.with_name(cfg.name+".backup-wifi-"+str(time.time_ns()))
    shutil.copyfile(cfg,backup)
    tmp=cfg.with_name(cfg.name+".wifi.tmp")
    with tmp.open("x") as f:
        f.write(new);f.flush();os.fsync(f.fileno())
    os.replace(tmp,cfg);os.sync()
    print("WIFI DIAGNOSTIC ENTRY INSTALLED. Original USB entry retained:",backup)

if __name__=="__main__":
    main()
