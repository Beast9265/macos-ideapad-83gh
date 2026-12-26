#!/usr/bin/env python3
"""Compile Lenovo 83GH native I2C HID only; prepare a copy of the live GUI ADT.
No APFS writes, no USB writes and no rebuild of the working graphics drivers.
Run as normal user from the local platform project root.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shlex
import struct
import subprocess
import sys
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

def compile_hid(root,dvm,out):
    src=root/"tools/stage1-kc/native-input"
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

def main():
    ap=argparse.ArgumentParser()
    ap.add_argument("--config",type=Path,required=True)
    ap.add_argument("--entry",default="83gh-gui-pacing")
    ap.add_argument("--dvm",type=Path,default=Path.home()/"macos/xnulinux-dvm")
    ns=ap.parse_args()
    root=Path.cwd().resolve()
    dvm=ns.dvm.resolve()
    cfg=ns.config.resolve()
    need((cfg.parent/"M1-83GH.TAG").is_file(),"Wrong boot USB")
    mounted=run(["findmnt","-n","-o","UUID","-T",cfg],capture_output=True,text=True).stdout.strip()
    need(mounted.upper()=="76D8-790F","Wrong USB filesystem UUID")
    menu=tomllib.loads(cfg.read_text())
    match=[e for e in menu["entry"] if e.get("id")==ns.entry]
    need(len(match)==1,"Boot entry not found: "+ns.entry)
    base=match[0]
    need("x1-native-metal=1" in base["args"].split(),"Expected native Metal boot entry")
    payload=(cfg.parent/base["path"]).resolve()
    need(payload.is_relative_to(cfg.parent/"Payloads"),"Unexpected payload location")
    work=root/"build/xnu-x1/native-83gh-input"
    out=work/"X1I2CHID"
    compile_hid(root,dvm,out)
    print("=== Working desktop entry ===")
    print(json.dumps(base,indent=2))
    data=payload.read_bytes()
    files=entries(data)
    need("com.apple.kernel" in files,"Missing kernel fileset entry")
    uid=uuid(data,files["com.apple.kernel"])
    print("Kernel UUID:",uid)
    print("=== Matching standalone kernels ===")
    kernels=[]
    for p in (root/"build/xnu-x1").glob("kernel*.macho"):
        try:
            if uid and uuid(p.read_bytes())==uid:
                kernels.append(str(p))
                print(p)
        except (OSError,ValueError,SystemExit,struct.error):
            pass
    print("=== Exact local KC copies ===")
    digest=hashlib.sha256(data).hexdigest()
    local=[]
    for p in (root/"build/efi").glob("*.macho"):
        if p.stat().st_size==len(data) and sha(p)==digest:
            local.append(str(p))
            print(p)
    print("=== Native descriptors for current fileset ===")
    candidates={}
    for p in (root/"build/xnu-x1").glob("native*/**/*.json"):
        if p.name in ("objects.json","segaddrs.json") or p.stat().st_size > 1024*1024: continue
        try: desc=json.loads(p.read_text())
        except (ValueError,OSError,UnicodeError): continue
        if isinstance(desc,dict) and desc.get("bundle") in files and desc.get("objects"):
            candidates.setdefault(desc["bundle"],[]).append(str(p))
    original=entries((dvm/"out/kc/kc27.bin").read_bytes())
    keep=[b for b in files if b!="com.apple.kernel" and b in original]
    native=[b for b in files if b!="com.apple.kernel" and b not in original]
    for b in native:
        print(b)
        for p in candidates.get(b,[]): print(" ",p)
    print("Apple kext count:",len(keep))
    adt=Path(str(payload)+".adt")
    newadt=work/"83gh-input.adt"
    newadt.write_bytes(patch_adt(adt.read_bytes()))
    print("INPUT ADT PREPARED:",newadt)
    plan={"base":str(payload),"entry":base,"sha256":digest,"kernels":kernels,"local_copies":local,"keep":keep,"native":native,"candidates":candidates,"hid":str(out/"X1I2CHID.json"),"adt":str(newadt)}
    (work/"input-plan.json").write_text(json.dumps(plan,indent=2)+"\n")
    print("INPUT PLAN PREPARED:",work/"input-plan.json")
    print("No boot payloads or APFS files modified.")

if __name__=="__main__":
    main()
