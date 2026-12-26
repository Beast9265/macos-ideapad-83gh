#!/usr/bin/env python3
"""83GH Wacom touch bring-up: separate KC, raw HID descriptor, dynamic display UUID.
Leave the proven keyboard/trackpad entry intact. Run from the local project root.
"""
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

def patch_source(src):
    pub=src/"SnapI2CHID/publish.cpp"
    cpp=src/"SnapI2CHID.cpp"
    s=pub.read_text()
    old='IOService::serviceMatching("XnuDisplay")'
    need(s.count(old)==1,"Unexpected display matching source")
    s=s.replace(old,'IOService::serviceMatching("AppleParavirtDisplay")')
    old='snprintf(uuid, sizeof(uuid), "44726F69-6456-4D00-0000-%012x", (2944u << 16) | 1840u);'
    need(s.count(old)==1,"Unexpected display UUID fallback")
    s=s.replace(old,'''PE_Video video = {};
            uint32_t scale = 1;
            PE_parse_boot_argn("x1-scale", &scale, sizeof(scale));
            if (getPlatform()->getConsoleInfo(&video) == kIOReturnSuccess &&
                video.v_width && video.v_height) {
                if (scale != 2 || video.v_width < 1600 ||
                    (video.v_width & 1) || (video.v_height & 1))
                    scale = 1;
                uint32_t w = (uint32_t)video.v_width / scale;
                uint32_t h = (uint32_t)video.v_height / scale;
                uint32_t serial = (w == 1280 && h == 800) ? 1u : (w << 16) | h;
                snprintf(uuid, sizeof(uuid), "44726F69-6456-4D00-0000-%012x", serial);
            }''')
    s=s.replace('"panel-size fallback"','"boot framebuffer fallback"').replace('"Goodix pass-through"','"descriptor pass-through"')
    pub.write_text(s)
    s=cpp.read_text()
    if "#include <IOKit/IOPlatformExpert.h>" not in s:
        s="#include <IOKit/IOPlatformExpert.h>\n"+s
    cpp.write_text(s)

def menu_update(old,base,entry):
    p=tomllib.loads(old)
    need(base in p["entry"],"Working input menu entry changed")
    need(not any(e.get("id")==entry["id"] for e in p["entry"]),"Touch test entry exists")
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

def main():
    ap=argparse.ArgumentParser()
    ap.add_argument("--apply",action="store_true")
    ap.add_argument("--install-only",action="store_true")
    ns=ap.parse_args()
    root=Path.cwd().resolve()
    dvm=root.parent/"xnulinux-dvm"
    original=root/"build/xnu-x1/native-83gh-input"
    work=root/"build/xnu-x1/native-83gh-touch"
    work.mkdir(parents=True,exist_ok=True)
    plan=json.loads((original/"input-plan.json").read_text())
    receipt=json.loads((original/"input-build-verified.json").read_text())
    source=Path(plan["base"]).parent/"kc-83gh-owner-gui-input.macho"
    cfg=source.parent.parent/"unixnu.toml"
    need((cfg.parent/"M1-83GH.TAG").is_file(),"Wrong boot USB")
    need(run(["findmnt","-n","-o","UUID","-T",cfg],capture_output=True,text=True).stdout.strip().upper()=="76D8-790F","Wrong USB UUID")
    for suf,hashval in receipt["files"].items():
        need(sha(Path(str(source)+suf))==hashval,"Working input payload changed")
    old=cfg.read_text()
    matches=[e for e in tomllib.loads(old)["entry"] if e.get("id")=="83gh-gui-input"]
    need(len(matches)==1,"Missing working input entry")
    base=matches[0]
    need(base["path"]=="Payloads/"+source.name,"Working input path mismatch")
    args=[x for x in base["args"].split() if not x.startswith("x1-touch-native=")]+["x1-touch-native=1"]
    need(len(" ".join(args).encode("ascii"))<=1023,"Boot arguments too long")
    nameout="kc-83gh-owner-gui-touch.macho"
    entry=dict(base,id="83gh-gui-touch",title="83GH - Native Metal + Wacom Touch",path="Payloads/"+nameout,args=" ".join(args))
    new=menu_update(old,base,entry)
    final=root/"build/efi"/nameout
    verified=work/"verified.json"
    if not ns.install_only:
        need(not final.exists() and not verified.exists(),"Touch output exists; use --install-only")
        src=work/"source"
        need(not src.exists(),"Staged source exists; move "+str(src)+" aside before rebuilding")
        shutil.copytree(root/"tools/stage1-kc/native-input",src)
        patch_source(src)
        # Build to temporary native object directory; keep the keyboard/trackpad build untouched.
        out=work/"X1I2CHID"
        compile_hid(root,dvm,out,src)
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
        with tempfile.TemporaryDirectory(prefix="touch-link-",dir=work) as tmp:
            tmp=Path(tmp)
            baseline=tmp/"baseline.macho"
            need(build(root,dvm,seg,kernel,plan["keep"],natives+[Path(plan["hid"])],baseline,work/"baseline.log"),"Input baseline link failed")
            need(sha(baseline)==receipt["files"][""],"Input baseline not exact; refusing deployment")
            print("WORKING INPUT BASELINE EXACT")
            target=tmp/nameout
            need(build(root,dvm,seg,kernel,plan["keep"],natives+[out/"X1I2CHID.json"],target,work/"touch.log"),"Touch link failed")
            a=source.read_bytes()
            b=target.read_bytes()
            ae,be=entries(a),entries(b)
            need(set(ae)==set(be) and uuid(a,ae["com.apple.kernel"])==uuid(b,be["com.apple.kernel"]),"KC composition changed")
            need(b"boot framebuffer fallback" in b,"Touch fallback marker missing")
            shutil.copyfile(target,final)
            shutil.copyfile(target.with_suffix(".natives.json"),final.with_suffix(".natives.json"))
        Path(str(final)+".adt").write_bytes(touch_adt(Path(str(source)+".adt").read_bytes()))
        for suf in receipt["files"]:
            if suf not in ("",".adt"):
                shutil.copyfile(Path(str(source)+suf),Path(str(final)+suf))
        hashes={suf:sha(Path(str(final)+suf)) for suf in receipt["files"]}
        verified.write_text(json.dumps({"base":receipt["files"][""],"hashes":hashes},indent=2)+"\n")
        print("TOUCH KC VERIFIED:",final)
    rec=json.loads(verified.read_text())
    need(rec["base"]==receipt["files"][""],"Touch output not made against current base")
    for suf,h in rec["hashes"].items():
        need(suf in receipt["files"] and sha(Path(str(final)+suf))==h,"Touch output verification failed")
    if not ns.apply:
        print("Run --install-only --apply to install.")
        return
    need(os.access(cfg.parent,os.W_OK) and os.access(source.parent,os.W_OK),"USB not writable. Use sudo --install-only --apply")
    dst=source.parent/nameout
    need(not any(Path(str(dst)+suf).exists() for suf in rec["hashes"]),"Existing touch payload")
    need(cfg.read_text()==old,"Menu changed during build")
    for suf,h in rec["hashes"].items():
        dest=Path(str(dst)+suf)
        with dest.open("xb") as f, Path(str(final)+suf).open("rb") as inp:
            shutil.copyfileobj(inp,f)
            f.flush()
            os.fsync(f.fileno())
        need(sha(dest)==h,"USB verification failed")
    backup=cfg.with_name(cfg.name+".backup-touch-"+str(time.time_ns()))
    shutil.copyfile(cfg,backup)
    tmp=cfg.with_name(cfg.name+".touch.tmp")
    with tmp.open("x") as f:
        f.write(new)
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp,cfg)
    os.sync()
    print("TOUCH BOOT ENTRY INSTALLED:",entry["title"])
    print("Working desktop and keyboard/trackpad entry preserved:",backup)

if __name__=="__main__":
    main()
