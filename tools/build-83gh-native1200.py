#!/usr/bin/env python3
"""83GH experimental native 1920x1200 copy scanout using the verified DPU SMMU mode 1."""
import argparse, hashlib, importlib.util, json, os, re, shutil, subprocess, time, tomllib
from pathlib import Path

def need(ok, msg):
    if not ok:
        raise SystemExit(msg)

def replace_once(s, old, new):
    need(s.count(old) == 1, "Unexpected source: " + old[:100])
    return s.replace(old, new, 1)

CPP = r'''
// 83GH: dedicated high-memory linear framebuffer, mapped into SMMU slot 0.
// Mode 1 keeps direct IOSurface flips and hardware cursor disabled.
static constexpr uint32_t k83ghNativeRegs[] = {
    0x4000u, 0x4014u, 0x4a04u,
    0x4100u, 0x4104u, 0x4108u,
    0x4110u, 0x4114u, 0x4118u,
    0x4120u, 0x4124u, 0x4128u
};

void XnuDisplay::restore83ghNative1200()
{
    if (!f83ghNativeBuffer || !fDpuMdp)
        return;
    for (unsigned i = 0; i < 12u; ++i)
        fDpuMdp[k83ghNativeRegs[i] / 4u] = f83ghNativeSaved[i];
    __asm__ volatile("dsb sy" ::: "memory");
    fDpuMdp[0x15018u / 4u] = 1u;
    __asm__ volatile("dsb sy" ::: "memory");
    const uint32_t before = fDpuMdp[(fDpuIntfOff + kIntfFrameCount) / 4u];
    IOSleep(60);
    const uint32_t after = fDpuMdp[(fDpuIntfOff + kIntfFrameCount) / 4u];
    const bool restored = (after - before >= 2u) &&
        fDpuMdp[0x4014u / 4u] == f83ghNativeSaved[1] &&
        fDpuMdp[0x4000u / 4u] == f83ghNativeSaved[0] &&
        !(fDpuMdp[0x15018u / 4u] & 1u);
    // Never unpin a buffer if the old fetch address has not latched.
    if (restored) {
        f83ghNativeBuffer->complete(kIODirectionInOut);
        f83ghNativeBuffer->release();
    } else {
        IOLog("[83gh-1200] restore not confirmed; retaining wired buffer until reboot\n");
    }
    f83ghNativeBuffer = nullptr;
    setProperty("83GHNative1200", restored ? "restored GOP" : "restore unconfirmed; reboot");
}

bool XnuDisplay::prepare83ghNative1200()
{
    constexpr uint32_t oldSize = (1080u << 16) | 1920u;
    constexpr uint32_t newSize = (1200u << 16) | 1920u;
    constexpr size_t bytes = 1920u * 1200u * 4u;
    constexpr size_t allocBytes = (bytes + 0x3fffu) & ~size_t(0x3fffu);
    const auto fail = [&](const char *why) -> bool {
        setProperty("83GHNative1200", why);
        IOLog("[83gh-1200] %s\n", why);
        return false;
    };
    if (fVideo.v_width != 1920u || fVideo.v_height != 1080u ||
        fVideo.v_rowBytes != 7680u || fVideo.v_depth != 32u ||
        !fDpuVsyncActive || !fDpuSmmuReady || fDpuFlipMode != 1u ||
        !fDpuMdp || !fDpuCb || !fDpuPtVa || fDpuDualLm)
        return fail("precondition: expected 1080p GOP, single VIG, SMMU mode 1");
    auto rd = [&](uint32_t off) -> uint32_t { return fDpuMdp[off / 4u]; };
    if (rd(0x4000u) != oldSize || rd(0x400cu) != newSize ||
        rd(0x4008u) || rd(0x4010u) || rd(0x4014u) != fVideo.v_baseAddr ||
        rd(0x4024u) != 7680u || rd(0x4030u) != 0x237ffu ||
        rd(0x4038u) != 0x80000000u ||
        !(rd(0x150fcu) & (1u << 16)) || !rd(0x150f4u) ||
        !(rd(0x4a04u) & 1u) || (fDpuCb[0x58u / 4u] & kDpuSmmuFaultMask)) {
        char status[180];
        snprintf(status, sizeof(status),
                 "precondition: pipe/CTL/scaler src=%#x out=%#x fetch=%#x intf=%#x qseed=%#x fsr=%#x",
                 rd(0x4000u), rd(0x400cu), rd(0x150fcu), rd(0x150f4u),
                 rd(0x4a04u), fDpuCb[0x58u / 4u]);
        return fail(status);
    }
    IOBufferMemoryDescriptor *buf = IOBufferMemoryDescriptor::inTaskWithOptions(
        kernel_task, static_cast<IOOptionBits>(kIODirectionInOut) |
        static_cast<IOOptionBits>(kIOMemoryMapperNone) |
        static_cast<IOOptionBits>(kIOMapWriteCombineCache), allocBytes, 0x4000u);
    if (!buf)
        return fail("buffer allocation failed");
    if (buf->prepare(kIODirectionInOut) != kIOReturnSuccess) {
        buf->release();
        return fail("buffer wire failed");
    }
    IOMemoryMap *map = buf->createMappingInTask(kernel_task, 0,
        kIOMapAnywhere | kIOMapWriteCombineCache);
    const uint32_t pages = kDpuSmmuSlotBytes >> 12;
    const size_t tableBytes = pages * sizeof(uint64_t);
    auto *staged = static_cast<uint64_t *>(IOMalloc(tableBytes));
    bool mapped = map && staged && x1_display::buildSlotMap(
        staged, pages, buf->getLength(), 0, bytes,
        [buf](uint64_t off, uint64_t &span) -> uint64_t {
            IOByteCount available = 0;
            const auto pa = buf->getPhysicalSegment(off, &available, kIOMemoryMapperNone);
            span = available;
            return pa;
        });
    if (mapped) {
        auto *pixels = reinterpret_cast<volatile uint32_t *>(map->getVirtualAddress());
        for (size_t i = 0; i < bytes / 4u; ++i)
            pixels[i] = 0xff203050u;
        __asm__ volatile("dsb sy" ::: "memory");
        uint64_t *l3 = fDpuPtVa + 2u * 512u;
        memcpy(l3, staged, tableBytes);
        dpuCacheClean(l3, tableBytes);
        mapped = dpuCbTlbFlush(fDpuCb);
    }
    if (staged)
        IOFree(staged, tableBytes);
    if (!mapped) {
        if (map) map->release();
        buf->complete(kIODirectionInOut);
        buf->release();
        return fail("SMMU slot mapping failed");
    }

    for (unsigned i = 0; i < 12u; ++i)
        f83ghNativeSaved[i] = rd(k83ghNativeRegs[i]);
    f83ghNativeBuffer = buf;
    // RGB8888 1:1 scanout. Keep firmware format, stride, mixer, link,
    // destination rectangle and all panel timing registers unchanged.
    fDpuMdp[0x4000u / 4u] = newSize;
    fDpuMdp[0x4014u / 4u] = kDpuSmmuWindow;
    fDpuMdp[0x4a04u / 4u] = (1u << 14) | (1u << 10);
    for (uint32_t off = 0x4100u; off <= 0x4120u; off += 0x10u) {
        fDpuMdp[off / 4u] = 0u;
        fDpuMdp[(off + 4u) / 4u] = 0u;
        fDpuMdp[(off + 8u) / 4u] = newSize;
    }
    __asm__ volatile("dsb sy" ::: "memory");
    fDpuMdp[0x15018u / 4u] = 1u;
    __asm__ volatile("dsb sy" ::: "memory");
    const uint32_t before = rd(fDpuIntfOff + kIntfFrameCount);
    IOSleep(60);
    const uint32_t after = rd(fDpuIntfOff + kIntfFrameCount);
    if ((fDpuCb[0x58u / 4u] & kDpuSmmuFaultMask) ||
        rd(0x4138u) || after - before < 2u ||
        rd(0x4000u) != newSize || rd(0x4014u) != kDpuSmmuWindow ||
        (rd(0x4a04u) & 1u)) {
        restore83ghNative1200();
        map->release();
        return fail("native flip verification failed; GOP restored if latch confirmed");
    }

    fScanoutMap = map;
    fVideo.v_height = 1200u;
    setProperty("83GHNative1200", "active: 1920x1200 linear SMMU slot 0");
    setProperty("83GHNativeScanoutIOVA", static_cast<unsigned long long>(kDpuSmmuWindow), 32);
    IOLog("[83gh-1200] native scanout active\n");
    return true;
}

'''

def patch(s):
    s = replace_once(s, "    IOMemoryMap *fScanoutMap;", """    IOMemoryMap *fScanoutMap;
    IOBufferMemoryDescriptor *f83ghNativeBuffer = nullptr;
    uint32_t f83ghNativeSaved[12] = {};
    bool prepare83ghNative1200();
    void restore83ghNative1200();""")
    a = s.index("    IOMemoryDescriptor *memory = IOMemoryDescriptor::withPhysicalAddress(fVideo.v_baseAddr")
    b = s.index("    if (!fScanoutMap) {", a)
    old = s[a:b]
    s = s[:a] + """    uint32_t native1200 = 0, flip1200 = 0, irq1200 = 0, scale1200 = 1;
    PE_parse_boot_argn("x1-native-1200", &native1200, sizeof(native1200));
    PE_parse_boot_argn("x1-dpu-flip", &flip1200, sizeof(flip1200));
    PE_parse_boot_argn("x1-dpu-irq", &irq1200, sizeof(irq1200));
    PE_parse_boot_argn("x1-scale", &scale1200, sizeof(scale1200));
    if (native1200 == 1u && flip1200 == 1u && !irq1200 && scale1200 == 1u &&
        !fDpu90HzMode && !gX1SecondPort) {
        initDpuVsync();
        (void)prepare83ghNative1200();
    }
    if (!f83ghNativeBuffer) {
""" + "".join("    "+line+"\n" for line in old.splitlines()) + "    }\n" + s[b:]
    s = replace_once(s, '    initDpuVsync();\n    {\n        int model', '    if (!fDpuVsyncActive) initDpuVsync();\n    {\n        int model')
    # Restore scanout before the existing cleanup releases the DPU register mapping.
    s,n = re.subn(r'(?m)^(\s*)(OSSafeReleaseNULL\(fDpuMap\);\s*fDpuMdp = nullptr;\s*fDpuVsyncActive = false;\s*OSSafeReleaseNULL\(fScanoutMap\);)', r'\1restore83ghNative1200();\n\1\2', s)
    need(n == 3, "Unexpected display cleanup sites: " + str(n))
    s = replace_once(s, "void XnuDisplay::revertDpuSmmuToBypass(const char *reason, uint32_t fsr)", CPP + "void XnuDisplay::revertDpuSmmuToBypass(const char *reason, uint32_t fsr)")
    return s

def main():
    ap=argparse.ArgumentParser()
    ap.add_argument("config", type=Path)
    ap.add_argument("--helper", type=Path, required=True)
    ap.add_argument("--apply", action="store_true")
    ns=ap.parse_args()
    root=Path.cwd().resolve()
    dvm=root.parent/"xnulinux-dvm"
    x=root/"build/xnu-x1"
    efi=root/"build/efi"
    cfg=ns.config.resolve()
    need(subprocess.check_output(["findmnt","-n","-o","UUID","-T",str(cfg)],text=True).strip().upper()=="76D8-790F","Wrong USB")
    spec=importlib.util.spec_from_file_location("wifihelper",ns.helper)
    h=importlib.util.module_from_spec(spec); spec.loader.exec_module(h)
    old=cfg.read_text()
    parsed=tomllib.loads(old)
    current=next((v for v in parsed["entry"] if v.get("id")=="83gh-display-smmu"),None)
    need(current is not None,"Missing tested SMMU entry")
    fallback=next((v for v in parsed["entry"] if v.get("id")=="83gh-gui-lv-exact"),None)
    need(fallback is not None and (cfg.parent/fallback["path"]).is_file(),"Keep a known-good 83gh-gui-lv-exact entry first")
    source=cfg.parent/current["path"]
    baseline=efi/"kc-83gh-owner-gui-display1200-diag.macho"
    need(source.name==baseline.name and h.sha(source)==h.sha(baseline),"SMMU baseline mismatch")
    suffixes=("",".adt",".trustcache",".gpuaddon")
    for suf in suffixes:
        need(Path(str(source)+suf).is_file() and Path(str(baseline)+suf).is_file() and h.sha(Path(str(source)+suf))==h.sha(Path(str(baseline)+suf)),"Baseline sidecar mismatch "+suf)
    name="kc-83gh-owner-gui-native1200.macho"
    target=efi/name
    dest=source.with_name(name)
    need(not any(Path(str(dest)+s).exists() for s in suffixes),"New USB payload already exists")
    opts={"x1-native-1200":"1","x1-dpu-flip":"1","x1-dpu-vsync":"1","x1-dpu-linecnt":"0","x1-dpu-pll":"0","x1-dpu-irq":"0","x1-dpu-cursor":"0","x1-dpu-ubwc":"0","x1-dpu-90hz":"0","x1-scale":"1","x1-ext":"0"}
    args=[a for a in current["args"].split() if a.split("=")[0] not in opts]
    args += [k+"="+v for k,v in opts.items()]
    entry=dict(current,id="83gh-display-native1200",title="83GH - Native 1920x1200 (experimental)",path=str(Path(current["path"]).with_name(name)),args=" ".join(args))
    need(len(entry["args"].encode("ascii"))<=1023,"Boot args too long")
    obsolete={"83gh-edp-diagnostic","83gh-display1200-pipe","83gh-display-smmu"}
    parts=re.split(r"(?m)(?=^\[\[entry\]\][ \t]*$)",old)
    rebuilt=[parts[0]]
    for part in parts[1:]:
        e=tomllib.loads(part)["entry"][0]
        if e["id"]==current["id"]:
            rebuilt.append("[[entry]]\n"+"\n".join(k+" = "+json.dumps(v) for k,v in entry.items())+"\n\n")
        elif e["id"] not in obsolete:
            rebuilt.append(part)
    new="".join(rebuilt)
    expected=[entry if e["id"]==current["id"] else e for e in parsed["entry"] if e["id"] not in obsolete or e["id"]==current["id"]]
    after=tomllib.loads(new)
    need(after["entry"]==expected and {k:v for k,v in after.items() if k!="entry"}=={k:v for k,v in parsed.items() if k!="entry"},"Menu validation failed")
    need(sum(e.get("enabled",True) for e in expected)<=4,"More than four enabled entries remain; remove an unrelated obsolete entry manually")
    work=x/"native-83gh-native1200"
    work.mkdir(parents=True,exist_ok=True)
    src=x/"native-83gh-display1200/X1GopDisplay.cpp"
    cpp=work/"X1GopDisplay.cpp"
    obj=work/"X1GopDisplay.o"
    cpp.write_text(patch(src.read_text()))
    record=json.JSONDecoder().raw_decode((x/"obj/DEVELOPMENT_ARM64_BCM2837/iokit/DEVELOPMENT/IOPlatformExpert.cpo.json").read_text().lstrip())[0]
    args=record["arguments"]
    cmd=[]; i=hits=outputs=0
    while i<len(args):
        v=args[i]
        if v==record["file"]:
            cmd.append(str(cpp)); hits+=1
        elif v=="-o":
            cmd+=["-o",str(obj)]; i+=1; outputs+=1
        elif v in ("-MF","-MJ","-MT","-MQ"):
            i+=1
        elif v=="-Xclang" and i+1<len(args) and args[i+1].startswith("-W"):
            i+=1
        elif v not in ("-MD","-MMD","-MP","-g") and not v.startswith("-W"):
            cmd.append(v)
        i+=1
    need(hits==outputs==1,"Unexpected compiler recipe")
    for inc in (root/"tools/stage1-kc/native-display",root/"tools/stage1-kc/native-aes",x/"inc-net"):
        cmd+=["-I",str(inc)]
    sdk=dvm/"toolchains/sdks/MacOSX26.1.sdk/System/Library/Frameworks/Kernel.framework/Headers"
    cmd+=["-isystem",str(sdk),"-Wno-deprecated-declarations","-Wno-unknown-warning-option","-Wno-missing-designated-field-initializers"]
    h.run(cmd,cwd=record["directory"],env=dict(os.environ,CCC_OVERRIDE_OPTIONS="+-Wno-error=missing-designated-field-initializers"))
    need(b"83GHNative1200" in obj.read_bytes(),"Missing marker")
    olddesc=x/"native-83gh-display1200/X1GopDisplay.json"
    desc=json.loads(olddesc.read_text())
    objects=json.loads(Path(desc["objects"]).read_text())
    need(sum(Path(v).name=="X1GopDisplay.o" for v in objects)==1,"Unexpected display objects")
    objects=[str(obj) if Path(v).name=="X1GopDisplay.o" else v for v in objects]
    (work/"objects.json").write_text(json.dumps(objects,indent=2)+"\n")
    desc["objects"]=str(work/"objects.json")
    newdesc=work/"X1GopDisplay.json"
    newdesc.write_text(json.dumps(desc,indent=2)+"\n")
    plan=json.loads((x/"native-83gh-input/input-plan.json").read_text())
    native=[]
    for bundle in plan["native"]:
        if bundle=="com.x1.driver.GopDisplay":
            native.append(newdesc); continue
        if bundle=="com.unixnu.driver.DroidVMEthernet":
            native.append(x/"native-83gh-wifi-addonfix/X1Ethernet.json"); continue
        cand=[Path(p) for p in plan["candidates"][bundle]]
        if bundle=="com.x1.driver.NVMeBlock":
            cand=[p for p in cand if "native-83gh-isc/" in str(p)]
        need(len(cand)==1,"Ambiguous native descriptor "+bundle)
        native.append(cand[0])
    native += [Path(plan["hid"]),x/"native-83gh-usb/driver/X1UsbXhci.json",x/"native-83gh-wifi-addonfix/X1Wifi.json"]
    need(all(p.is_file() for p in native),"Missing native descriptor")
    keep=list(dict.fromkeys(plan["keep"]+["com.apple.driver.usb.AppleUSBXHCI","com.apple.driver.usb.AppleUSBHub","com.apple.driver.usb.AppleUSBHostCompositeDevice","com.apple.driver.usb.IOUSBHostHIDDevice","com.apple.driver.AppleUSBHIDMouse"]))
    seg=x/"layout-83gh-jitdiag/segaddrs.json"
    if not seg.is_file(): seg=x/"layout-83gh-watchdog/segaddrs.json"
    kernel=x/"kernel-83gh-lv-exact-kc.macho"
    need(not target.exists(),"Target KC already exists; move it aside before rebuilding")
    need(h.build(root,dvm,seg,kernel,keep,native,target,work/"build.log"),"Native KC build failed")
    a,b=baseline.read_bytes(),target.read_bytes()
    ae,be=h.entries(a),h.entries(b)
    need(set(ae)==set(be),"Unexpected KC members")
    need(h.uuid(a,ae["com.apple.kernel"])==h.uuid(b,be["com.apple.kernel"]),"Kernel UUID mismatch")
    need(b"83GHNative1200" in b and b"83GHWifiStage" in b,"Missing required KC marker")
    for suf in suffixes[1:]:
        shutil.copyfile(Path(str(baseline)+suf),Path(str(target)+suf))
    print("NATIVE 1920x1200 KC BUILT AND VERIFIED")
    if not ns.apply:
        print("USB unchanged")
        return
    need(cfg.read_text()==old,"Boot menu changed during build")
    for suf in suffixes:
        a=Path(str(target)+suf); b=Path(str(dest)+suf)
        need(not b.exists(),"USB payload already exists")
        with b.open("xb") as f:
            with a.open("rb") as g: shutil.copyfileobj(g,f)
            f.flush(); os.fsync(f.fileno())
        need(h.sha(a)==h.sha(b),"USB verification failed")
    backup=cfg.with_name(cfg.name+".before-native1200-"+str(time.time_ns()))
    shutil.copy2(cfg,backup)
    tmp=cfg.with_name(cfg.name+".native1200.tmp")
    with tmp.open("x") as f:
        f.write(new); f.flush(); os.fsync(f.fileno())
    os.replace(tmp,cfg)
    os.sync()
    print("NATIVE 1920x1200 ENTRY INSTALLED; old diagnostic entries removed from menu only")
    print("Backup:",backup)

if __name__=="__main__":
    main()
