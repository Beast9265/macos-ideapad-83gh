#!/usr/bin/env python3
"""Add the local QCA firmware to the 83GH Bluetooth test payload, preserving Wi-Fi."""
import argparse, importlib.util, json, os, re, shutil, struct, subprocess, time, tomllib
from pathlib import Path

def need(ok,msg):
    if not ok: raise SystemExit(msg)

def module(path,name):
    spec=importlib.util.spec_from_file_location(name,path)
    m=importlib.util.module_from_spec(spec); spec.loader.exec_module(m)
    return m

SUFFIXES=("",".adt",".trustcache",".gpuaddon")
FW=("hmtbtfw20.tlv","hmtnv20.b112","hmtnv20.b10f","hmtnv20.b201","hmtnv20.b202","hmtnv20.bin")
def unpack(data):
    magic=data[:12]
    need(magic in (b"NGPUADD2X1EW",b"NGPUADD2X1WF"),"Unknown addon magic")
    count,total=struct.unpack_from("<IQ",data,12)
    need(count<=16 and total==len(data) and 24+64*count<=total,"Invalid addon header")
    blobs={}
    ranges=[]
    for i in range(count):
        raw,off,size=struct.unpack_from("<48sQQ",data,24+64*i)
        n=raw.split(b"\0",1)[0].decode("ascii")
        need(n and n not in blobs and size>0 and off>=24+64*count and off+size<=total,"Invalid addon item")
        need(all(off+size<=a or off>=b for a,b in ranges),"Overlapping addon items")
        ranges.append((off,off+size))
        blobs[n]=data[off:off+size]
    return magic,blobs

def pack(magic,blobs):
    need(len(blobs)<=16,"Addon exceeds 16-item limit")
    at=(24+64*len(blobs)+4095)&~4095
    table=[]; body=bytearray()
    for n,val in blobs.items():
        need(0<len(n.encode("ascii"))<48 and len(val)>0,"Invalid blob")
        table.append(struct.pack("<48sQQ",n.encode("ascii"),at+len(body),len(val)))
        body.extend(val); body.extend(bytes((-len(body))%4096))
    head=magic+struct.pack("<IQ",len(blobs),at+len(body))+b"".join(table)
    result=head+bytes(at-len(head))+body
    need(len(result)<=64<<20 and unpack(result)==(magic,blobs),"Addon round trip failed")
    return result

def rebuild(root,h,survey,base,target,magic,work):
    x=root/"build/xnu-x1"; dvm=root.parent/"xnulinux-dvm"
    plan=json.loads((x/"native-83gh-input/input-plan.json").read_text())
    native=[]
    for bundle in plan["native"]:
        if bundle=="com.x1.driver.GopDisplay":
            native.append(x/"native-83gh-audio-v2/X1GopDisplay.json"); continue
        if bundle=="com.unixnu.driver.DroidVMEthernet":
            native.append(x/"native-83gh-wifi-addonfix/X1Ethernet.json"); continue
        cand=[Path(p) for p in plan["candidates"][bundle]]
        if bundle=="com.x1.driver.NVMeBlock": cand=[p for p in cand if "native-83gh-isc/" in str(p)]
        need(len(cand)==1,"Ambiguous descriptor "+bundle)
        native.append(cand[0])
    native += [Path(plan["hid"]),x/"native-83gh-usbc/driver/X1UsbXhci.json",x/"native-83gh-wifi-addonfix/X1Wifi.json"]
    a=base.read_bytes(); orig=(dvm/"out/kc/kc27.bin").read_bytes()
    ae,oe=h.entries(a),h.entries(orig)
    need(all(p.is_file() for p in native),"Missing native descriptors")
    need({json.loads(p.read_text())["bundle"] for p in native}|{"com.x1.driver.Bluetooth"}==set(ae)-set(oe),"Native descriptor set differs from Bluetooth baseline")
    src=work/"src"
    native_root=root/"tools/stage1-kc"
    shutil.copytree(native_root/"native-bt",src)
    for sibling in native_root.iterdir():
        if sibling.is_dir() and sibling.name!="native-bt":
            (work/sibling.name).symlink_to(sibling,target_is_directory=True)
    p=src/"X1Bluetooth.cpp"; s=p.read_text()
    old='memcmp(p, "NGPUADD2X1WF", 12)'
    need(s.count(old)==1,"Unexpected Bluetooth addon validation source")
    p.write_text(s.replace(old,'memcmp(p, "%s", 12)' % magic.decode()))
    print("Bluetooth addon parser aligned to",magic.decode(),flush=True)
    native.append(survey.compile_bt(root,dvm,work/"X1Bluetooth",src))
    keep=[k for k in oe if k!="com.apple.kernel" and k in ae]
    seg=x/"layout-83gh-jitdiag/segaddrs.json"
    if not seg.is_file(): seg=x/"layout-83gh-watchdog/segaddrs.json"
    kernel=x/"kernel-83gh-lv-exact-kc.macho"
    need(kernel.is_file() and seg.is_file(),"Missing original kernel/layout")
    del orig
    need(h.build(root,dvm,seg,kernel,keep,native,target,work/"build.log"),"KC link failed; USB unchanged")
    b=target.read_bytes(); be=h.entries(b)
    need(set(be)==set(ae),"Rebuilt KC fileset changed")
    need(h.uuid(a,ae["com.apple.kernel"])==h.uuid(b,be["com.apple.kernel"]),"Kernel UUID changed")
    for marker in (b"83GHNative1200",b"83GHWifiStage",b"[83gh-audio]",b"83GHUsbCDriver",b"[x1-bt]"):
        need(marker in b,"Missing feature marker "+repr(marker))

def main():
    ap=argparse.ArgumentParser()
    ap.add_argument("config",type=Path)
    ap.add_argument("--helper",type=Path,required=True)
    ap.add_argument("--survey",type=Path,required=True)
    ap.add_argument("--apply",action="store_true")
    ns=ap.parse_args()
    root=Path.cwd().resolve(); cfg=ns.config.resolve()
    need(subprocess.check_output(["findmnt","-n","-o","UUID","-T",str(cfg)],text=True).strip().upper()=="76D8-790F","Wrong boot USB")
    h=module(ns.helper,"wifihelper"); survey=module(ns.survey,"btsurvey")
    old=cfg.read_text(); menu=tomllib.loads(old); entries=menu["entry"]
    ident="83gh-bt-survey-native1200"
    matches=[e for e in entries if e.get("id")==ident]
    need(len(matches)==1 and len(entries)<=4,"Expected one Bluetooth test entry and <=4 menu items")
    entry=matches[0]
    need(entry.get("enabled",True) and entry["args"].split().count("x1-bt=4")==1,"Expected mode 4 Bluetooth entry")
    for fallback in ("83gh-usbc-native1200","83gh-gui-lv-exact"):
        need(any(e.get("id")==fallback and e.get("enabled",True) and (cfg.parent/e["path"]).is_file() for e in entries),"Missing working fallback "+fallback)
    base=cfg.parent/entry["path"]
    need(base.name=="kc-83gh-owner-gui-native1200-bt-survey.macho","Unexpected Bluetooth payload")
    local=root/"build/efi"/base.name
    for suf in SUFFIXES:
        a,b=Path(str(base)+suf),Path(str(local)+suf)
        need(a.is_file() and b.is_file() and h.sha(a)==h.sha(b),"Survey payload differs from local baseline: "+suf)
    magic,blobs=unpack(Path(str(base)+".gpuaddon").read_bytes())
    need({"amss.bin","m3.bin","board-2.bin"}<=set(blobs),"Existing Wi-Fi firmware missing")
    print("Current addon:",magic.decode(),";",len(blobs),"items")
    merged=dict(blobs)
    for n in FW:
        p=Path("/usr/lib/firmware/qca")/n
        need(p.is_file(),"Missing firmware "+str(p))
        data=p.read_bytes()
        need(len(data)>=32 and (not n.endswith(".tlv") or data[0]==1),"Unexpected TLV format "+n)
        merged[n]=data
        print("Local firmware:",n,len(data),"bytes")
    addon=pack(magic,merged)
    need(all(unpack(addon)[1][n]==v for n,v in blobs.items() if n not in FW),"Existing addon data changed")
    print("Wi-Fi and other existing addon blobs verified unchanged")
    if not ns.apply:
        print("DRY RUN OK; USB unchanged. Rebuild required:",magic!=b"NGPUADD2X1WF")
        return
    name="kc-83gh-owner-gui-native1200-bt-fw.macho"
    dest=base.with_name(name); target=local.with_name(name)
    need(not any(Path(str(p)+s).exists() for p in (dest,target) for s in SUFFIXES),"Firmware test payload already exists")
    work=root/"build/xnu-x1"/("native-83gh-bt-fw-"+str(time.time_ns())); work.mkdir(parents=True)
    if magic==b"NGPUADD2X1WF":
        shutil.copyfile(local,target)
    else:
        rebuild(root,h,survey,local,target,magic,work)
    for suf in (".adt",".trustcache"):
        shutil.copyfile(Path(str(local)+suf),Path(str(target)+suf))
    Path(str(target)+".gpuaddon").write_bytes(addon)
    newentry=dict(entry,title="83GH - Native 1200 + Bluetooth Mode 4",path=str(Path(entry["path"]).with_name(name)))
    parts=re.split(r"(?m)(?=^\[\[entry\]\][ \t]*$)",old)
    found=0
    for i in range(1,len(parts)):
        if tomllib.loads(parts[i])["entry"][0]==entry:
            parts[i]="[[entry]]\n"+"\n".join(k+" = "+json.dumps(v) for k,v in newentry.items())+"\n\n"; found+=1
    new="".join(parts); after=tomllib.loads(new)
    need(found==1 and after["entry"]==[newentry if e==entry else e for e in entries],"Menu validation failed")
    need({k:v for k,v in after.items() if k!="entry"}=={k:v for k,v in menu.items() if k!="entry"},"Global config changed")
    need(cfg.read_text()==old,"Menu changed during build")
    need(shutil.disk_usage(cfg.parent).free>=sum(Path(str(target)+s).stat().st_size for s in SUFFIXES)+1048576,"Insufficient USB space")
    for suf in SUFFIXES:
        a,b=Path(str(target)+suf),Path(str(dest)+suf)
        with b.open("xb") as f,a.open("rb") as g:
            shutil.copyfileobj(g,f); f.flush(); os.fsync(f.fileno())
        need(h.sha(a)==h.sha(b),"USB payload verification failed")
    backup=cfg.with_name(cfg.name+".before-bt-fw-"+str(time.time_ns()))
    shutil.copy2(cfg,backup)
    tmp=cfg.with_name(cfg.name+".bt-fw.tmp")
    with tmp.open("x") as f:
        f.write(new); f.flush(); os.fsync(f.fileno())
    os.replace(tmp,cfg); os.sync()
    print("BLUETOOTH FIRMWARE ENTRY INSTALLED; menu entries:",len(entries))
    print("Boot '83GH - Native 1200 + Bluetooth Mode 4'")
    print("Fallbacks and old payload retained; menu backup:",backup)

if __name__=="__main__": main()
