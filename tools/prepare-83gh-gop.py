#!/usr/bin/env python3
"""Build a standalone, opt-in firmware GOP mode selector and add a separate EFI menu entry."""
import argparse, hashlib, json, os, re, shutil, subprocess, tempfile, time, tomllib
from pathlib import Path

SOURCE="/* SPDX-License-Identifier: MIT\n * 83GH GOP inspection tool. Only sets a mode advertised by firmware, on Y.\n * AArch64 EFI application; no filesystem writes.\n */\ntypedef unsigned long long U64;\ntypedef unsigned int U32;\ntypedef unsigned short U16;\ntypedef unsigned char U8;\ntypedef U64 STATUS;\ntypedef U64 UINTN;\ntypedef void *HANDLE;\ntypedef struct { U32 a; U16 b,c; U8 d[8]; } GUID;\ntypedef struct { U64 sig; U32 revision, size, crc, reserved; } HDR;\ntypedef struct { U16 scan, unicode; } KEY;\ntypedef struct In In;\nstruct In { void *reset; STATUS (*read)(In *,KEY *); void *event; };\ntypedef struct Out Out;\nstruct Out { void *reset; STATUS (*write)(Out *,const U16 *); };\ntypedef struct { HDR hdr; void *f[44]; } BS;\ntypedef struct {\n    HDR hdr; U16 *vendor; U32 revision; HANDLE cin; In *in;\n    HANDLE cout; Out *out; HANDLE cerr; Out *err; void *runtime; BS *boot;\n} ST;\ntypedef struct { U32 version,w,h,format; U32 masks[4]; U32 stride; } INFO;\ntypedef struct { U32 max, current; INFO *info; UINTN info_size; U64 base; UINTN size; } MODE;\ntypedef struct GOP GOP;\nstruct GOP {\n    STATUS (*query)(GOP *,U32,UINTN *,INFO **);\n    STATUS (*set)(GOP *,U32);\n    void *blt;\n    MODE *mode;\n};\n_Static_assert(__builtin_offsetof(ST,boot)==96,\"EFI system table ABI\");\n_Static_assert(__builtin_offsetof(BS,f)==24,\"EFI BS ABI\");\n_Static_assert(__builtin_offsetof(MODE,base)==24,\"EFI GOP mode ABI\");\nstatic GUID gopguid={0x9042a9de,0x23dc,0x4a38,{0x96,0xfb,0x7a,0xde,0xd0,0x80,0x51,0x6a}};\nstatic void put(ST *s,const U16 *p) { if(s->out) s->out->write(s->out,p); }\n#define P(s,x) put(s,(const U16 *)L##x)\nstatic void num(ST*s,U32 v) {\n    U16 b[12]; U32 p=11; b[p]=0;\n    do { b[--p]=(U16)('0'+v%10); v/=10; } while(v);\n    put(s,b+p);\n}\nstatic U16 key(ST *s) {\n    KEY k; UINTN idx;\n    if(!s->in||!s->in->event) return 0;\n    for (;;) {\n        STATUS r=((STATUS (*)(UINTN,void **,UINTN *))s->boot->f[9])(1,&s->in->event,&idx);\n        if(r) return 0;\n        if(!s->in->read(s->in,&k))return k.unicode;\n    }\n}\nSTATUS efi_main(HANDLE image,ST*s) {\n    (void)image;\n    GOP *g=0;\n    STATUS r=((STATUS (*)(HANDLE,GUID*,void**))s->boot->f[16])(s->cout,&gopguid,(void **)&g);\n    if(r||!g) r=((STATUS (*)(GUID*,void*,void**))s->boot->f[37])(&gopguid,0,(void **)&g);\n    P(s,\"\\r\\n83GH GOP firmware modes\\r\\n\");\n    if(r||!g||!g->mode||!g->mode->info) { P(s,\"No GOP. Press any key.\\r\\n\");key(s);return 0; }\n    P(s,\"Current: \");num(s,g->mode->info->w);P(s,\" x \");num(s,g->mode->info->h);P(s,\"\\r\\n\");\n    U32 pick=0xffffffffu;\n    U32 count=g->mode->max;\n    if(count>256u) count=256u;\n    for(U32 i=0;i<count;i++) {\n        INFO *inf=0;UINTN bytes=0;\n        if(g->query(g,i,&bytes,&inf)||!inf)continue;\n        if(bytes>=sizeof(INFO)) {\n            P(s,\"Mode \");num(s,i);P(s,\": \");num(s,inf->w);P(s,\" x \");num(s,inf->h);\n            P(s,\" stride \");num(s,inf->stride);P(s,\" format \");num(s,inf->format);P(s,\"\\r\\n\");\n            if(inf->w==1920&&inf->h==1200&&inf->format<=2&&inf->stride>=inf->w)pick=i;\n        }\n        ((STATUS (*)(void*))s->boot->f[6])(inf);\n    }\n    if(pick==0xffffffffu) { P(s,\"No linear 1920x1200 mode advertised. Photograph this list; press any key.\\r\\n\");key(s);return 0; }\n    P(s,\"1920x1200 exists. Press Y to select it, or any other key to cancel.\\r\\n\");\n    U16 k=key(s);\n    if(k=='Y'||k=='y') {\n        if(g->set(g,pick)) { P(s,\"SetMode failed. Press any key.\\r\\n\");key(s); }\n    }\n    return 0;\n}\n"
def need(ok,msg):
    if not ok: raise SystemExit(msg)
def main():
    ap=argparse.ArgumentParser()
    ap.add_argument("config",type=Path)
    ns=ap.parse_args()
    cfg=ns.config.resolve()
    need((cfg.parent/"M1-83GH.TAG").is_file(),"Not the 83GH USB")
    need(subprocess.check_output(["findmnt","-n","-o","UUID","-T",str(cfg)],text=True).strip().upper()=="76D8-790F","Wrong USB")
    need(os.access(cfg.parent,os.W_OK) and os.access(cfg.parent/"Payloads",os.W_OK),"USB not writable")
    old=cfg.read_text()
    parsed=tomllib.loads(old)
    entry={"id":"83gh-gop-modes","title":"83GH - Check / select 1920x1200 firmware mode","type":"efi","path":"Payloads/Gop83gh.efi","args":"","enabled":True}
    need(not any(e.get("id")==entry["id"] for e in parsed["entry"]),"GOP entry already exists")
    payload=cfg.parent/entry["path"]
    need(not payload.exists(),"GOP payload already exists")
    new=old.rstrip()+"\n\n[[entry]]\n"+"\n".join(k+" = "+json.dumps(v) for k,v in entry.items())+"\n"
    after=tomllib.loads(new)
    need(after["entry"]==parsed["entry"]+[entry],"Existing entries changed")
    need({k:v for k,v in after.items() if k!="entry"}=={k:v for k,v in parsed.items() if k!="entry"},"Global config changed")
    clang=shutil.which("clang")
    lld=shutil.which("lld-link")
    need(clang and lld,"clang or lld-link is missing")
    with tempfile.TemporaryDirectory() as tmp:
        p=Path(tmp)
        (p/"gop.c").write_text(SOURCE)
        subprocess.run([clang,"--target=aarch64-pc-windows-msvc","-ffreestanding","-fshort-wchar","-fno-stack-protector","-fno-builtin","-O2","-c",str(p/"gop.c"),"-o",str(p/"gop.obj")],check=True)
        subprocess.run([lld,"/machine:arm64","/subsystem:efi_application","/entry:efi_main","/nodefaultlib","/out:"+str(p/"gop.efi"),str(p/"gop.obj")],check=True)
        blob=(p/"gop.efi").read_bytes()
        need(blob[:2]==b"MZ","EFI executable was not produced")
        with payload.open("xb") as f:
            f.write(blob)
            f.flush()
            os.fsync(f.fileno())
        need(payload.read_bytes()==blob,"USB payload readback mismatch")
    need(cfg.read_text()==old,"Menu changed")
    backup=cfg.with_name(cfg.name+".backup-gop-"+str(time.time_ns()))
    shutil.copyfile(cfg,backup)
    temp=cfg.with_name(cfg.name+".gop.tmp")
    with temp.open("x") as f:
        f.write(new)
        f.flush()
        os.fsync(f.fileno())
    os.replace(temp,cfg)
    os.sync()
    print("GOP MODE CHECK INSTALLED:",entry["title"])
    print("Original entries unchanged:",backup)
if __name__=="__main__": main()
