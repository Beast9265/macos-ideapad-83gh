#!/usr/bin/env python3
"""83GH Wacom touch: configure verified Linux pinmux and reset on the known-good USB-C desktop."""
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

def hid_node(node, addr, gpio, vendor, product, label):
    u32 = lambda v: struct.pack("<I", v)
    u64 = lambda v: struct.pack("<Q", v)
    entries = [
        (b"name", node.encode()+b"\0"),
        (b"compatible", b"snapintosh,geni-i2c-hid\0"),
        (b"snapintosh,geni-phys", u64(0x00B88000)),
        (b"snapintosh,gpio-phys", u64(0x0F100000 + gpio*0x1000)),
        (b"snapintosh,hid-address", u32(addr)),
        (b"snapintosh,hid-descriptor-reg", u32(1)),
        (b"snapintosh,hid-vendor-product", struct.pack("<II",vendor,product)),
        (b"snapintosh,bus-hz",u32(400000)),
        (b"snapintosh,poll-us",u32(8000)),
        (b"snapintosh,irq-policy",u32(1)),
        (b"snapintosh,attention",struct.pack("<II",4,1)),
        (b"snapintosh,hid-product",label.encode()+b"\0"),
    ]
    return ([(k,v,struct.pack("<32sI",k,len(v))+v+bytes((-len(v))%4)) for k,v in entries],[])

def patch_adt(data):
    tree, end = read_adt(data)
    need(emit(tree) == data[:end], "ADT round-trip mismatch")
    need(not any(data[end:]), "Non-padding data after ADT")
    arm = [c for c in tree[1] if name(c) == b"arm-io"]
    need(len(arm)==1, "Expected one /arm-io node")
    # Remove only existing I2C-HID nodes, not any other devices.
    children = arm[0][1]
    children[:] = [c for c in children if not any(k==b"compatible" and b"snapintosh,geni-i2c-hid" in v for k,v,_ in c[0])]
    need(not any(name(c) in (b"i2c-hid-kbd",b"i2c-hid-tpd") for c in children), "Conflicting ADT names")
    children.extend([
        hid_node("i2c-hid-kbd",0x3a,67,0x048d,0x8987,"Lenovo 83GH Keyboard"),
        hid_node("i2c-hid-tpd",0x38,3,0x2808,0x0106,"Lenovo 83GH Touchpad"),
    ])
    result = emit(tree) + data[end:]
    reread, stop = read_adt(result)
    need(emit(reread)==result[:stop] and not any(result[stop:]), "Patched ADT verification failed")
    return result


import importlib.util
SUFFIXES = ('', '.adt', '.trustcache', '.gpuaddon')
def compile_hid(root,dvm,out,src):
    recipe=root/"build/xnu-x1/obj/DEVELOPMENT_ARM64_BCM2837/iokit/DEVELOPMENT/IOPlatformExpert.cpo.json"
    need(recipe.is_file(), "Missing compile recipe: "+str(recipe))
    record=json.JSONDecoder().raw_decode(recipe.read_text().lstrip())[0]
    sdk=dvm/"toolchains/sdks/MacOSX26.1.sdk/System/Library/Frameworks/Kernel.framework/Headers"
    incs=[src,src/"include",root/"tools/stage1-kc/native-display",root/"tools/stage1-kc/native-aes",root/"build/xnu-x1/inc-net"]
    need(sdk.is_dir() and (src/"SnapI2CHID.cpp").is_file(), "Missing SDK or local native-input source")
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
    for stem in ("SnapI2CHID","geni-i2c","hid-rdesc","i2c-hid","hid-keyboard","hid-pointer","hid-ptp","hid-mt2"):
        cpp=stem=="SnapI2CHID"
        obj=out/(stem+".o")
        compile_one(src/(stem+(".cpp" if cpp else ".c")),obj,not cpp,["-DSNAP_I2C_HID_LATENCY=1"] if cpp else [])
        objs.append(str(obj))
    symbols=run(["llvm-nm",out/"SnapI2CHID.o"],capture_output=True,text=True).stdout
    need("_x1_i2c_hid_start" in symbols and "_x1_i2c_hid_stop" in symbols,"Missing driver entry points")
    (out/"objects.json").write_text(json.dumps(objs,indent=2)+"\n")
    desc={"name":"X1I2CHID","bundle":"com.x1.driver.I2CHID","version":"1.0.0","objects":str(out/"objects.json"),"start":"_x1_i2c_hid_start","stop":"_x1_i2c_hid_stop",
          "libraries":{"com.apple.iokit.IOHIDFamily":"2.0.0",**{"com.apple.kpi."+k:"18.0.0" for k in ("bsd","iokit","libkern","mach","unsupported")}},
          "personalities":{"SnapI2CHIDBus":{"CFBundleIdentifier":"com.x1.driver.I2CHID","IOClass":"SnapI2CHIDBus","IOProviderClass":"IOPlatformDevice","IONameMatch":"snapintosh,geni-i2c-hid"}}}
    p=out/"X1I2CHID.json"
    p.write_text(json.dumps(desc,indent=2)+"\n")
    print("INPUT DRIVER COMPILED:",p)

def touch_adt(data):
    tree,end=read_adt(data)
    need(emit(tree)==data[:end] and not any(data[end:]),"Unexpected source ADT")
    arm=[n for n in tree[1] if name(n)==b"arm-io"]
    need(len(arm)==1,"Missing arm-io")
    existing=arm[0][1]
    need(all(any(name(c)==n for c in existing) for n in (b"i2c-hid-kbd",b"i2c-hid-tpd")),"Keyboard/trackpad nodes missing")
    need(not any(name(c)==b"i2c-hid-ts" for c in existing),"Touch node already present")
    node=hid_node("i2c-hid-ts",0x0a,51,0x056a,0x53db,"Lenovo 83GH Wacom Touchscreen")
    for i,(k,v,_raw) in enumerate(node[0]):
        if k==b"snapintosh,geni-phys":
            v=struct.pack("<Q",0x00A80000)
            node[0][i]=(k,v,struct.pack("<32sI",k,len(v))+v)
    existing.append(node)
    out=emit(tree)+data[end:]
    verify,stop=read_adt(out)
    need(emit(verify)==out[:stop],"Touch ADT verification failed")
    return out

def single(s,a,b):
    need(s.count(a)==1,"Unexpected source: "+a[:100])
    return s.replace(a,b)

def patch_source(src):
    (src/"83GHWacomPointer.h").write_text("// SPDX-License-Identifier: MIT\n#pragma once\n#include <stdint.h>\n\n// Wacom 056a:53db report 0x1c, verified against 83GH's Linux HID descriptor.\n// [report ID][padding][contact count][2 x (flags,id LE16,X LE32,Y LE32)][scan LE16].\nnamespace x1wacom {\nstruct Point { uint32_t x=0, y=0; uint16_t id=0; bool tip=false; };\nstruct State {\n    Point current{}, first{}, match{};\n    unsigned remaining=0;\n    bool foundFirst=false, foundMatch=false;\n};\ninline uint32_t le(const uint8_t *p, unsigned n) {\n    uint32_t result=0;\n    for (unsigned i=0;i<n;++i) result |= uint32_t(p[i]) << (8u*i);\n    return result;\n}\ninline bool feed(State &s, const uint8_t *p, uint32_t n, Point &out) {\n    if (!p || n!=27u || p[0]!=0x1cu) return false;\n    unsigned count=p[2];\n    if (count>32u) { s.remaining=0; return false; }\n    if (count) {\n        s.remaining=count;\n        s.foundFirst=s.foundMatch=false;\n    } else if (!s.remaining) {\n        if (!s.current.tip) return false;\n        s.current.tip=false; out=s.current; return true;\n    }\n    unsigned slots=s.remaining>2u?2u:s.remaining;\n    for (unsigned i=0;i<slots;++i) {\n        const uint8_t *q=p+3+11*i;\n        if (!(q[0]&1u)) continue;\n        Point c{};\n        c.tip=true; c.id=uint16_t(le(q+1,2));\n        c.x=le(q+3,4); c.y=le(q+7,4);\n        if (!s.foundFirst) { s.first=c; s.foundFirst=true; }\n        if (s.current.tip && c.id==s.current.id) { s.match=c; s.foundMatch=true; }\n    }\n    s.remaining-=slots;\n    if (s.remaining) return false;\n    if (s.current.tip) {\n        if (s.foundMatch) s.current=s.match;\n        else s.current.tip=false;\n    } else if (s.foundFirst) s.current=s.first;\n    else return false;\n    out=s.current; return true;\n}\n}\n")
    cpp=src/"SnapI2CHID.cpp"
    s=cpp.read_text()
    s=single(s,'#include "X1TlmmHidIrq.h"','#include "X1TlmmHidIrq.h"\n#include "83GHWacomPointer.h"')
    s=single(s,"    uint32_t fMaxX = 29440u, fMaxY = 18400u;","    uint32_t fMaxX = 29440u, fMaxY = 18400u;\n    x1wacom::State fWacom;")
    cpp.write_text(s)

    pub=src/"SnapI2CHID/publish.cpp"
    s=pub.read_text()
    s=single(s,"    ptp = enablePrecisionTouchpad();\n    {",'''    const bool wacom83gh = fDev->desc.vendor_id == 0x056au && fDev->desc.product_id == 0x53dbu;
    ptp = !wacom83gh && enablePrecisionTouchpad();
    if (!wacom83gh) {''')
    s=single(s,"    if (!hid_kbd_detect_layout(","    if (wacom83gh || !hid_kbd_detect_layout(")
    s=single(s,"    if (isTouchscreen && touchNative) {","    if (isTouchscreen && touchNative && !wacom83gh) {")
    s=single(s,"ts->initWithBus(this, 29440u, 18400u)","ts->initWithBus(this, wacom83gh ? 30158u : 29440u, wacom83gh ? 18849u : 18400u)")
    s=single(s,"            fTouchscreenStarted = ts;",'''            if (wacom83gh) {
                setProperty("83GHTouchDecoder", "Wacom 056a:53db report 0x1c");
                ts->setProperty("83GHTouchReports", 0ULL, 32);
            }
            fTouchscreenStarted = ts;''')
    pub.write_text(s)

    touch=src/"SnapI2CHID/touchscreen.cpp"
    s=touch.read_text()
    s=single(s,'OSString *SnapI2CHIDTouchscreen::getManufacturer() { return OSString::withCString("Goodix"); }','OSString *SnapI2CHIDTouchscreen::getManufacturer() { return OSString::withCString(getVendorID() == 0x056au ? "Wacom" : "Goodix"); }')
    a=s.index("    if (!report || len < 7")
    b=s.index("    if (rawX > fMaxX)",a)
    s=s[:a]+'''    bool tip;
    uint32_t rawX, rawY;
    const bool wacom83gh = getVendorID() == 0x056au && getProductID() == 0x53dbu;
    if (wacom83gh) {
        x1wacom::Point p;
        if (!x1wacom::feed(fWacom, report, len, p)) return;
        tip=p.tip; rawX=p.x; rawY=p.y;
    } else {
        if (!report || len < 7 || report[0] != 0x01u) return;
        tip = (report[1] & 0x01u) != 0;
        rawX = (uint32_t)report[3] | ((uint32_t)report[4] << 8);
        rawY = (uint32_t)report[5] | ((uint32_t)report[6] << 8);
    }
'''+s[b:]
    s=single(s,"    fReports++;",'''    fReports++;
    if (wacom83gh && (fReports == 1 || (fReports & 15u) == 0))
        setProperty("83GHTouchReports", (unsigned long long)fReports, 32);''')
    touch.write_text(s)

    bus=src/"SnapI2CHID/bus.cpp"
    s=bus.read_text()
    s=single(s,"    fLastState = fDev->state;",'''    fLastState = fDev->state;
    if (fCfg.address == 0x0au) {
        setProperty("83GHTouchTransport", i2c_hid_state_name(fDev->state));
        setProperty("83GHTouchFailure", (unsigned long long)fDev->failure, 32);
        setProperty("83GHTouchFailedIn", i2c_hid_state_name(fDev->failed_in));
        setProperty("83GHTouchBusResult", geni_i2c_result_name(fDev->last_result));
        char details[384];
        snprintf(details, sizeof(details),
                 "stage=%s previous=%s reason=%s bus=%s (%d) status=%#x tx=%#x rx=%#x clock=%#x scl=%#x ok=%u writes=%u reads=%u nacks=%u errors=%u desc=%u maxin=%u reportlen=%u wedged=%u",
                 i2c_hid_state_name(fDev->state), i2c_hid_state_name(previous),
                 i2c_hid_failure_name(fDev->failure), geni_i2c_result_name(fDev->last_result),
                 (int)fDev->last_result, fBus.last_status, fBus.last_tx_fifo, fBus.last_rx_fifo,
                 fBus.clock_cfg, fBus.scl_counters, fBus.stats.ok, fBus.stats.writes, fBus.stats.reads,
                 fDev->stats.nacks, fDev->stats.transfer_errors, (unsigned)fDev->desc.rdesc_length,
                 (unsigned)fDev->desc.max_input, fDev->rdesc_len, (unsigned)fBus.wedged);
        setProperty("83GHTouchBusDiagnostic", details);
        if (fBus.io.read32 && fBus.io.ctx) {
            auto rd83 = [&](uint32_t off) { return fBus.io.read32(fBus.io.ctx, off); };
            char engineState[256];
            snprintf(engineState,sizeof(engineState),
                "status=%#x ios=%#x cmd=%#x irq=%#x cmd_err=%#x fw_err=%#x out=%#x cgc=%#x route=%#x gsi=%#x",
                rd83(0x40),rd83(0x908),rd83(0x600),rd83(0x610),rd83(0x624),rd83(0x628),
                rd83(0x24),rd83(0x28),rd83(0xe1c),rd83(0xe18));
            setProperty("83GHTouchEngineState",engineState);
        }
    }''')
    s=single(s,"    if (s->reports > fLoggedReports && fLoggedReports < 4) {",'''    if (fCfg.address == 0x0au && (s->reports > fLoggedReports && fLoggedReports < 4)) {
        setProperty("83GHTouchFirstReportID", (unsigned long long)(fDev->last_report_len ? fDev->last_report[0] : 0u), 32);
        setProperty("83GHTouchFirstReportBytes", (unsigned long long)fDev->last_report_len, 32);
    }
    if (s->reports > fLoggedReports && fLoggedReports < 4) {''')

    # Match the one existing call without assuming its assignment/return syntax.
    matches=list(re.finditer(r"\bgeni_i2c_start\s*\(",s))
    need(len(matches)==1,"Expected exactly one GENI start call in bus.cpp")
    m=matches[0]
    j=m.end(); depth=1
    while depth and j<len(s):
        if s[j]=="(": depth+=1
        elif s[j]==")": depth-=1
        j+=1
    need(depth==0,"Unbalanced GENI start call")
    call=s[m.start():j]
    owner=re.match(r"geni_i2c_start\s*\(\s*&\s*([A-Za-z_]\w*)\s*->\s*fBus\b",call)
    need(owner is not None,"Cannot resolve bus instance in GENI start call: "+call)
    instance=owner.group(1)
    print("GENI startup owner:",instance,flush=True)
    # Board-specific preflight using ADT identity, independently of fCfg initialization order.
    init=r'''([&]() {
        IOService *p = getProvider();
        if (!p) return;
        OSData *id = OSDynamicCast(OSData, p->getProperty("snapintosh,hid-vendor-product"));
        OSData *se = OSDynamicCast(OSData, p->getProperty("snapintosh,geni-phys"));
        OSData *addr = OSDynamicCast(OSData, p->getProperty("snapintosh,hid-address"));
        const uint32_t expectedID[2] = {0x056a, 0x53db};
        const uint64_t expectedSE = 0x00a80000;
        const uint32_t expectedAddr = 0x0a;
        if (!id || id->getLength()!=sizeof(expectedID) ||
            memcmp(id->getBytesNoCopy(), expectedID, sizeof(expectedID)) ||
            !se || se->getLength()!=sizeof(expectedSE) ||
            memcmp(se->getBytesNoCopy(), &expectedSE, sizeof(expectedSE)) ||
            !addr || addr->getLength()!=sizeof(expectedAddr) ||
            memcmp(addr->getBytesNoCopy(), &expectedAddr, sizeof(expectedAddr)))
            return;
        const unsigned pins[4] = {32,33,48,51};
        IOMemoryDescriptor *md[4] = {};
        IOMemoryMap *maps[4] = {};
        volatile uint32_t *regs[4] = {};
        uint32_t before[4] = {}, after[4] = {}, io[4] = {};
        bool valid = true;
        for (unsigned i=0;i<4;i++) {
            md[i]=IOMemoryDescriptor::withPhysicalAddress(
                kX1TlmmPhysBase + uint64_t(pins[i])*kX1TlmmPinStride,
                kX1TlmmPinStride, kIODirectionInOut);
            if (md[i]) maps[i]=md[i]->map(kIOMapAnywhere | kIOMapInhibitCache);
            if (maps[i]) regs[i]=reinterpret_cast<volatile uint32_t *>(maps[i]->getVirtualAddress());
            if (!regs[i]) { valid=false; break; }
            before[i]=regs[i][0];
            if (before[i]==0xffffffffu) { valid=false; break; }
        }
        if (valid) {
            // Linux x1e80100 TLMM: mux bits 5:2, pull bits 1:0,
            // drive bits 8:6, OE bit 9, strong I2C pull bit 13.
            const uint32_t mux=0x3cu, pull=3u, drive=0x1c0u, oe=0x200u, strong=0x2000u;
            for (unsigned i=0;i<2;i++) {
                regs[i][0]=(before[i]&~(mux|pull|drive|oe|strong)) | 4u | 3u | strong;
                x1_tlmm_barrier();
            }
            // Assert the deasserted reset level before switching GPIO48 to output.
            regs[2][1]=regs[2][1]|2u;
            x1_tlmm_barrier();
            regs[2][0]=(before[2]&~(mux|drive|oe)) | drive | oe;
            x1_tlmm_barrier();
            // GPIO51: attention input, no pull, GPIO function.
            regs[3][0]=before[3]&~(mux|pull|oe|strong);
            x1_tlmm_barrier();
            IOSleep(20);
            for (unsigned i=0;i<4;i++) { after[i]=regs[i][0]; io[i]=regs[i][1]; }
            char report[256];
            snprintf(report,sizeof(report),
                "gpio32=%#x->%#x io=%#x gpio33=%#x->%#x io=%#x gpio48=%#x->%#x io=%#x gpio51=%#x->%#x io=%#x",
                before[0],after[0],io[0],before[1],after[1],io[1],
                before[2],after[2],io[2],before[3],after[3],io[3]);
            setProperty("83GHTouchPinmux",report);
            const bool ok=(after[0]&(mux|pull|drive|oe|strong))==(4u|3u|strong) &&
                (after[1]&(mux|pull|drive|oe|strong))==(4u|3u|strong) &&
                (after[2]&(mux|drive|oe))==(drive|oe) && (io[2]&2u) &&
                !(after[3]&(mux|pull|oe|strong));
            setProperty("83GHTouchPinmuxResult",ok?"applied":"readback mismatch");
            IOSleep(100);
        } else {
            setProperty("83GHTouchPinmuxResult","mapping failed; no writes");
        }
        for (unsigned i=0;i<4;i++) {
            if (maps[i]) maps[i]->release();
            if (md[i]) md[i]->release();
        }

        if (!valid) return;
        IOMemoryDescriptor *engine=IOMemoryDescriptor::withPhysicalAddress(expectedSE,0x4000,kIODirectionInOut);
        IOMemoryMap *engineMap=engine?engine->map(kIOMapAnywhere|kIOMapInhibitCache):nullptr;
        volatile uint32_t *r=engineMap?reinterpret_cast<volatile uint32_t *>(engineMap->getVirtualAddress()):nullptr;
        if (r) {
            const uint32_t status=r[0x40/4], fw=r[0x68/4], disabled=r[0x64/4];
            const uint32_t tx=r[0x800/4], rx=r[0x804/4];
            const uint32_t out=r[0x24/4], cgc=r[0x28/4], dmacfg=r[0xe30/4],
                route=r[0xe1c/4], gsi=r[0xe18/4], dma=r[0x258/4], irq=r[0x614/4];
            char diag[384];
            if (((fw>>8)&0xffu)==3u && !(disabled&1u) &&
                !(status&0x1001u) && !(tx&0x0fffffffu) && !(rx&0x01ffffffu)) {
                // Linux GENI IO init; leave primary interrupt masked for polling.
                r[0x614/4]=0;
                r[0x28/4]=cgc|0x7fu;
                r[0xe30/4]=dmacfg|0x0fu;
                r[0x24/4]=0x7fu;
                x1_tlmm_barrier();
                r[0x20/4]=1u;
                x1_tlmm_barrier();
                r[0xe18/4]=0u;
                r[0x258/4]=dma&~1u;
                r[0xe1c/4]=route|4u;
                const uint32_t depth=(r[0xe24/4]>>16)&63u;
                if (depth>=8u) {
                    r[0x810/4]=depth-1u;
                    r[0x814/4]=depth;
                }
                x1_tlmm_barrier();
                snprintf(diag,sizeof(diag),
                    "fw=%#x status=%#x out=%#x->%#x cgc=%#x->%#x dma_cfg=%#x->%#x route=%#x->%#x gsi=%#x->%#x dma=%#x->%#x irq=%#x->%#x ios=%#x depth=%u",
                    fw,status,out,r[0x24/4],cgc,r[0x28/4],dmacfg,r[0xe30/4],
                    route,r[0xe1c/4],gsi,r[0xe18/4],dma,r[0x258/4],
                    irq,r[0x614/4],r[0x908/4],depth);
                setProperty("83GHTouchEngineInitResult","initialized");
            } else {
                snprintf(diag,sizeof(diag),"refused: fw=%#x status=%#x disabled=%#x tx=%#x rx=%#x",fw,status,disabled,tx,rx);
                setProperty("83GHTouchEngineInitResult","not idle or invalid I2C engine");
            }
            setProperty("83GHTouchEngineInit",diag);
        } else {
            setProperty("83GHTouchEngineInitResult","mapping failed");
        }
        if (engineMap) engineMap->release();
        if (engine) engine->release();
    }(), '''
    init=init.replace("getProvider()",instance+"->getProvider()").replace('setProperty("83GHTouch',instance+'->setProperty("83GHTouch')
    s=s[:m.start()]+init+call+")"+s[j:]
    bus.write_text(s)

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
    name="kc-83gh-owner-gui-native1200-wacom-engine.macho"
    target=efi/name
    dest=source.with_name(name)
    need(not any(Path(str(dest)+s).exists() for s in SUFFIXES),"Wacom payload already exists")
    need(not target.exists(),"Local WACOM TOUCH KC already exists")
    entry=dict(current,id="83gh-wacom-engine-native1200",title="83GH - Native 1200 + Wacom Engine",path=str(Path(current["path"]).with_name(name)))
    # Preserve the selected working desktop and LV fallback; rotate only a known older entry.
    need(len(parsed["entry"])<=4,"Existing menu exceeds four entries")
    need(not any(e.get("id")==entry["id"] for e in parsed["entry"]),"Wacom entry already exists")
    if len(parsed["entry"])==4 or any(e.get("id") in ("83gh-wacom-pinmux-native1200","83gh-wacom-events-native1200","83gh-wacom-busdiag-native1200","83gh-wacom-native1200") for e in parsed["entry"]):
        candidates=[ns.replace] if ns.replace else ["83gh-wacom-pinmux-native1200","83gh-wacom-events-native1200","83gh-wacom-busdiag-native1200","83gh-wacom-native1200"]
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
    work=x/"native-83gh-wacom-engine-v2"
    work.mkdir(parents=True,exist_ok=True)
    src=work/"source"
    need(not src.exists(),"Staged source exists; move "+str(src)+" aside before rebuilding")
    shutil.copytree(root/"tools/stage1-kc/native-input",src)
    patch_source(src)
    hid=work/"X1I2CHID"
    compile_hid(root,dvm,hid,src)
    native += [hid/"X1I2CHID.json",x/"native-83gh-usbc/driver/X1UsbXhci.json",x/"native-83gh-wifi-addonfix/X1Wifi.json"]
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
    need(h.build(root,dvm,seg,kernel,keep,native,target,work/"build.log"),"WACOM TOUCH KC link failed; USB unchanged")
    b=target.read_bytes()
    be=h.entries(b)
    need(set(be)==present|added,"KC members differ from expected: "+str(sorted(set(be)^(present|added))))
    need(h.uuid(a,ae["com.apple.kernel"])==h.uuid(b,be["com.apple.kernel"]),"Kernel UUID mismatch")
    need(b"83GHNative1200" in b and b"83GHWifiStage" in b and b"[83gh-audio]" in b and b"83GHUsbCDriver" in b and b"83GHTouchDecoder" in b and b"83GHTouchBusDiagnostic" in b and b"83GHTouchPinmux" in b and b"83GHTouchEngineInit" in b,"Working feature markers missing")
    Path(str(target)+".adt").write_bytes(touch_adt(Path(str(baseline)+".adt").read_bytes()))
    for suf in SUFFIXES[2:]:
        shutil.copyfile(Path(str(baseline)+suf),Path(str(target)+suf))
    print("WACOM TOUCH KC BUILT AND VERIFIED")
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
    backup=cfg.with_name(cfg.name+".before-wacom-engine-"+str(time.time_ns()))
    shutil.copy2(cfg,backup)
    tmp=cfg.with_name(cfg.name+".wacom.tmp")
    with tmp.open("x") as f:
        f.write(new); f.flush(); os.fsync(f.fileno())
    os.replace(tmp,cfg)
    os.sync()
    print("TOUCH ENTRY INSTALLED; boot '83GH - Native 1200 + Wacom Engine'")
    print("Previous working payload retained; menu backup:",backup)
    print("Menu entries:",len(expected))

if __name__=="__main__":
    main()
