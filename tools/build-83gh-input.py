#!/usr/bin/env python3
"""Build and install a separate 83GH native input test KC, preserving the proven desktop.
Requires the output of prepare-83gh-input.py. Never writes APFS.
"""
import argparse
import hashlib
import itertools
import json
import os
from pathlib import Path
import re
import shutil
import struct
import subprocess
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


TEST_ID="83gh-gui-input"
TEST_TITLE="83GH - Native Metal + Keyboard + Trackpad"
TEST_NAME="kc-83gh-owner-gui-input.macho"
HEADER=re.compile(r"(?m)^\[\[entry\]\][ \t]*$")

def schedule_config(old, base, path):
    parsed=tomllib.loads(old)
    need(base in parsed["entry"],"Current GUI entry changed; prepare again")
    need(not any(e.get("id")==TEST_ID for e in parsed["entry"]),"Input test entry already exists")
    parts=HEADER.split(old)
    matches=[i for i in range(1,len(parts)) if tomllib.loads(parts[i]).get("id")==base["id"]]
    need(len(matches)==1,"Could not find source entry block")
    index=matches[0]
    block=parts[index]
    for k,v in {"id":TEST_ID,"title":TEST_TITLE,"path":path}.items():
        block,count=re.subn(r"(?m)^"+k+r"[ \t]*=.*$",lambda _: k+" = "+json.dumps(v),block)
        need(count==1,"Unexpected boot entry field "+k)
    parts.insert(index+1,block)
    updated="\n[[entry]]".join(parts)
    after=tomllib.loads(updated)
    new=[e for e in after["entry"] if e.get("id")==TEST_ID]
    need(len(new)==1 and new[0]==dict(base,id=TEST_ID,title=TEST_TITLE,path=path),"New boot entry does not match source")
    need([e for e in after["entry"] if e.get("id")!=TEST_ID]==parsed["entry"],"Original menu changed")
    need({k:v for k,v in parsed.items() if k!="entry"}=={k:v for k,v in after.items() if k!="entry"},"Global menu changed")
    return updated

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

def main():
    ap=argparse.ArgumentParser()
    ap.add_argument("--apply",action="store_true",help="copy tested KC and add new USB menu entry")
    ap.add_argument("--install-only",action="store_true",help="install already verified output without rebuilding")
    ns=ap.parse_args()
    root=Path.cwd().resolve()
    dvm=root.parent/"xnulinux-dvm"
    work=root/"build/xnu-x1/native-83gh-input"
    plan=json.loads((work/"input-plan.json").read_text())
    source=Path(plan["base"])
    cfg=source.parent.parent/"unixnu.toml"
    need((cfg.parent/"M1-83GH.TAG").is_file(),"Wrong USB")
    volume=run(["findmnt","-n","-o","UUID","-T",cfg],capture_output=True,text=True).stdout.strip()
    need(volume.upper()=="76D8-790F","Wrong USB UUID")
    need(source.is_file() and sha(source)==plan["sha256"],"Working desktop payload changed")
    base=plan["entry"]
    old=cfg.read_text()
    new=schedule_config(old,base,"Payloads/"+TEST_NAME)
    need("x1-hid-irq=0" in base["args"].split(),"Expected polling-mode input test")
    kernels=[Path(p) for p in plan["kernels"]]
    need(len(kernels)==1 and kernels[0].is_file(),"No unique original standalone kernel")
    kernel=kernels[0]
    base_data=source.read_bytes()
    original_entries=entries(base_data)
    uid=uuid(base_data,original_entries["com.apple.kernel"])
    need(uid and uuid(kernel.read_bytes())==uid,"Kernel UUID mismatch")
    keep=plan["keep"]
    order=plan["native"]
    need(len(keep)==46 and set(order)=={"com.x1.driver.NVMeBlock","com.unixnu.driver.DroidVMEthernet","com.x1.driver.GopDisplay","com.x1.driver.CpuMetal","com.x1.driver.AdrenoProbe"},"Unexpected base KC composition")
    # The known GUI build used NVMe ISC + registry-diagnostic GOP; verify a baseline
    # with the exact byte content, not just matching bundle names.
    preferred={
       "com.x1.driver.NVMeBlock":"native-83gh-isc/",
       "com.x1.driver.GopDisplay":"native-83gh-regdiag/",
    }
    choices=[]
    for b in order:
        paths=[Path(p) for p in plan["candidates"][b]]
        paths=[p for p in paths if p.is_file() and "-usbdep.json" not in p.name]
        needle=preferred.get(b,"")
        paths.sort(key=lambda p:(needle not in str(p),str(p)))
        need(paths,"No descriptors for "+b)
        choices.append(paths)
    segments=[root/"build/xnu-x1"/p/"segaddrs.json" for p in ("layout-83gh-jitdiag","layout-83gh-watchdog")]
    seg=next((p for p in segments if p.is_file()),None)
    need(seg,"Missing known KC segment layout")
    if all(p.is_file() for p in segments):
        need(json.loads(segments[0].read_text())==json.loads(segments[1].read_text()),"Segment layouts differ")
    final=root/"build/efi"/TEST_NAME
    receipt=work/"input-build-verified.json"
    hid=Path(plan["hid"])
    adt=Path(plan["adt"])
    need(hid.is_file() and adt.is_file(),"Missing HID build output")
    if not ns.install_only:
        need(not final.exists() and not receipt.exists(),"Test output already exists; use --install-only or move it aside")
        # Usually the first combination matches. Limit retry count to avoid repeated
        # expensive or unrelated builds if local graphics objects changed.
        matched=False
        with tempfile.TemporaryDirectory(prefix="input-link-",dir=work) as temp:
            tmp=Path(temp)
            for n,descs in enumerate(itertools.product(*choices),1):
                if n>6: break
                print("=== Baseline verification attempt",n,"===")
                for p in descs: print(p)
                baseline=tmp/f"baseline-{n}.macho"
                if not build(root,dvm,seg,kernel,keep,descs,baseline,work/f"baseline-{n}.log"):
                    continue
                if sha(baseline)!=plan["sha256"]:
                    print("Baseline differs from known-good KC; trying next descriptor set.")
                    print("Baseline SHA256:",sha(baseline))
                    continue
                matched=True
                print("EXACT WORKING DESKTOP KC REPRODUCED")
                target=tmp/TEST_NAME
                need(build(root,dvm,seg,kernel,keep,[*descs,hid],target,work/"input-link.log"),"Input KC link failed")
                new_data=target.read_bytes()
                files=entries(new_data)
                need(set(files)==set(original_entries)|{"com.x1.driver.I2CHID"},"Unexpected kext changes")
                need(uuid(new_data,files["com.apple.kernel"])==uid,"New KC kernel UUID mismatch")
                syms=json.loads(target.with_suffix(".natives.json").read_text())
                need("_x1_i2c_hid_start" in syms and "_x1_i2c_hid_stop" in syms,"HID native symbols missing")
                shutil.copyfile(target,final)
                shutil.copyfile(target.with_suffix(".natives.json"),final.with_suffix(".natives.json"))
                shutil.copyfile(adt,Path(str(final)+".adt"))
                shutil.copyfile(Path(str(source)+".trustcache"),Path(str(final)+".trustcache"))
                if Path(str(source)+".gpuaddon").is_file():
                    shutil.copyfile(Path(str(source)+".gpuaddon"),Path(str(final)+".gpuaddon"))
                records={s:sha(Path(str(final)+s)) for s in ("",".adt",".trustcache",".gpuaddon") if Path(str(final)+s).is_file()}
                receipt.write_text(json.dumps({"source":plan["sha256"],"files":records},indent=2)+"\n")
                print("INPUT KC VERIFIED:",final,flush=True)
                break
        need(matched,"No exact baseline reproduced. Send baseline log output; USB unchanged.")
    verified=json.loads(receipt.read_text())
    need(verified["source"]==plan["sha256"],"Receipt does not match working KC")
    records=verified["files"]
    need(set(records)>={"",".adt",".trustcache"},"Incomplete verified output")
    for suf, digest in records.items():
        need(suf in ("",".adt",".trustcache",".gpuaddon"),"Invalid suffix")
        need(sha(Path(str(final)+suf))==digest,"Build output changed: "+suf)
    if not ns.apply:
        print("Verified build prepared. Rerun with --install-only --apply to deploy.")
        return
    need(os.access(cfg.parent,os.W_OK) and os.access(source.parent,os.W_OK),"USB is not writable by this user; use sudo for --install-only --apply")
    dst=source.parent/TEST_NAME
    need(not any(Path(str(dst)+s).exists() for s in records),"Test payload files already exist")
    need(cfg.read_text()==old,"Boot menu changed during build")
    for suf,digest in records.items():
        dest=Path(str(dst)+suf)
        with dest.open("xb") as out, Path(str(final)+suf).open("rb") as inp:
            shutil.copyfileobj(inp,out)
            out.flush()
            os.fsync(out.fileno())
        need(sha(dest)==digest,"USB copy verification failed")
    backup=cfg.with_name(cfg.name+".backup-input-"+str(time.time_ns()))
    shutil.copyfile(cfg,backup)
    temp=cfg.with_name(cfg.name+".input.tmp")
    with temp.open("x") as f:
        f.write(new)
        f.flush()
        os.fsync(f.fileno())
    os.replace(temp,cfg)
    need(tomllib.loads(cfg.read_text())==tomllib.loads(new),"Boot menu readback failed")
    os.sync()
    print("INPUT BOOT ENTRY INSTALLED:",TEST_TITLE)
    print("Original desktop entry unchanged. Backup:",backup)

if __name__=="__main__":
    main()
