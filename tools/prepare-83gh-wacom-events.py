#!/usr/bin/env python3
"""Wacom GENI event-latch A/B test: change only touchscreen ADT irq-policy."""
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


SUFFIXES=("",".adt",".trustcache",".gpuaddon")

def patch(data):
    tree,end=read_adt(data)
    need(emit(tree)==data[:end] and not any(data[end:]),"ADT round trip failed")
    arm=[c for c in tree[1] if name(c)==b"arm-io"]
    need(len(arm)==1,"Missing arm-io")
    ts=[c for c in arm[0][1] if name(c)==b"i2c-hid-ts"]
    need(len(ts)==1,"Missing Wacom node")
    props=ts[0][0]
    fields={k:v for k,v,_ in props}
    need(fields.get(b"snapintosh,hid-vendor-product")==struct.pack("<II",0x056a,0x53db),"Unexpected touchscreen")
    need(fields.get(b"snapintosh,geni-phys")==struct.pack("<Q",0x00a80000),"Unexpected controller")
    key=b"snapintosh,irq-policy"
    hits=[i for i,(k,v,raw) in enumerate(props) if k==key]
    need(len(hits)==1,"Unexpected irq-policy count")
    i=hits[0]
    k,v,raw=props[i]
    need(v==struct.pack("<I",1) and len(raw)==40,"Unexpected original irq-policy")
    props[i]=(k,bytes(4),raw[:36]+bytes(4))
    out=emit(tree)+data[end:]
    need(len(out)==len(data) and sum(a!=b for a,b in zip(out,data))==1,"Expected exactly one changed byte")
    return out

def main():
    p=argparse.ArgumentParser()
    p.add_argument("config",type=Path)
    p.add_argument("--apply",action="store_true")
    ns=p.parse_args()
    cfg=ns.config.resolve()
    need(run(["findmnt","-n","-o","UUID","-T",cfg],capture_output=True,text=True).stdout.strip().upper()=="76D8-790F","Wrong USB UUID")
    old=cfg.read_text()
    parsed=tomllib.loads(old)
    entries=parsed["entry"]
    need(len(entries)<=4,"Too many entries")
    base=[e for e in entries if e.get("id")=="83gh-wacom-busdiag-native1200"]
    fallback=[e for e in entries if e.get("id")=="83gh-usbc-native1200" and e.get("enabled",True)]
    need(len(base)==len(fallback)==1 and (cfg.parent/fallback[0]["path"]).is_file(),"Missing diagnostic or working fallback")
    base=base[0]
    need(base.get("path")=="Payloads/kc-83gh-owner-gui-native1200-wacom-busdiag.macho","Unexpected diagnostic path")
    args=base["args"].split()
    need("x1-hid-irq=0" in args,"Expected GPIO polling mode")
    source=cfg.parent/base["path"]
    local=Path.cwd()/"build/efi"/source.name
    dest=source.with_name("kc-83gh-owner-gui-native1200-wacom-events.macho")
    localdest=local.with_name(dest.name)
    need(all(Path(str(source)+s).is_file() and Path(str(local)+s).is_file() and sha(Path(str(source)+s))==sha(Path(str(local)+s)) for s in SUFFIXES),"Diagnostic local/USB payload mismatch")
    need(not any(Path(str(d)+s).exists() for d in (dest,localdest) for s in SUFFIXES),"Target already exists")
    adt=patch(Path(str(source)+".adt").read_bytes())
    entry=dict(base,id="83gh-wacom-events-native1200",title="83GH - Native 1200 + Wacom Events",path=str(Path(base["path"]).with_name(dest.name)))
    need(not any(e.get("id")==entry["id"] for e in entries),"Entry exists")
    parts=re.split(r"(?m)(?=^\[\[entry\]\][ \t]*$)",old)
    for i in range(1,len(parts)):
        if tomllib.loads(parts[i])["entry"][0]==base:
            parts[i]="[[entry]]\n"+"\n".join(k+" = "+json.dumps(v) for k,v in entry.items())+"\n\n"
    new="".join(parts)
    after=tomllib.loads(new)
    need(after["entry"]==[entry if e==base else e for e in entries],"Menu mismatch")
    need({k:v for k,v in parsed.items() if k!="entry"}=={k:v for k,v in after.items() if k!="entry"},"Global settings changed")
    print("VERIFIED: only Wacom irq-policy changes 1 -> 0; kernel and boot args identical")
    if not ns.apply:
        print("Dry run; use --apply")
        return
    need(cfg.read_text()==old,"Menu changed")
    for root in (localdest,dest):
        for suf in SUFFIXES:
            out=Path(str(root)+suf)
            with out.open("xb") as f:
                if suf==".adt":
                    f.write(adt)
                else:
                    with Path(str(source)+suf).open("rb") as inp:
                        shutil.copyfileobj(inp,f)
                f.flush()
                os.fsync(f.fileno())
            if suf==".adt":
                need(out.read_bytes()==adt,"ADT verification failed")
            else:
                need(sha(out)==sha(Path(str(source)+suf)),"Copy verification failed")
    need(cfg.read_text()==old,"Menu changed")
    backup=cfg.with_name(cfg.name+".before-wacom-events-"+str(time.time_ns()))
    shutil.copy2(cfg,backup)
    temp=cfg.with_name(cfg.name+".wacom-events.tmp")
    with temp.open("x") as f:
        f.write(new)
        f.flush(); os.fsync(f.fileno())
    os.replace(temp,cfg)
    os.sync()
    print("WACOM EVENTS TEST INSTALLED:",entry["title"])
    print("Menu backup:",backup)
    print("Working USB-C entry and previous diagnostic payload retained.")

if __name__=="__main__":
    main()
