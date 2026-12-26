#!/usr/bin/env python3
"""Add Apple's Bluetooth stack and the Yoga-style ADT node to the working 83GH BT test."""
import argparse, importlib.util, json, os, re, shutil, struct, subprocess, time, tomllib
from pathlib import Path

SUFFIXES=("",".adt",".trustcache",".gpuaddon")
BT="com.apple.iokit.IOBluetoothFamily"
SERIAL="com.apple.driver.driverkit.serial"
MAC=bytes.fromhex("c2bed9120003")

def need(ok,msg):
    if not ok: raise SystemExit(msg)

def load(path):
    spec=importlib.util.spec_from_file_location("wifihelper",path)
    h=importlib.util.module_from_spec(spec); spec.loader.exec_module(h)
    return h

def prop(k,v):
    return (k,v,struct.pack("<32sI",k,len(v))+v+bytes((-len(v))%4))

def adt_patch(h,data):
    tree,end=h.read_adt(data)
    need(h.emit(tree)==data[:end] and not any(data[end:]),"ADT round trip failed")
    def child(n,k):
        m=[c for c in n[1] if h.name(c)==k]
        need(len(m)==1,"Expected one ADT "+k.decode())
        return m[0]
    chosen=child(tree,b"chosen")
    arm=child(tree,b"arm-io")
    existing=[v for k,v,_ in chosen[0] if k==b"mac-address-bluetooth0"]
    need(len(existing)<=1 and (not existing or existing[0]==MAC),"Unexpected chosen Bluetooth MAC")
    if not existing: chosen[0].append(prop(b"mac-address-bluetooth0",MAC))
    need(not any(h.name(c)==b"bluetooth" for c in arm[1]),"Bluetooth ADT node already exists")
    node=([prop(k,v) for k,v in [
        (b"name",b"bluetooth\0"),(b"device_type",b"bluetooth\0"),
        (b"compatible",b"qcom,wcn7850-bt\0"),
        (b"transport-encoding",struct.pack("<I",1)),
        (b"transport-speed",struct.pack("<I",3200000)),
        (b"local-mac-address",MAC)
    ]],[])
    arm[1].append(node)
    output=h.emit(tree)+data[end:]
    check,stop=h.read_adt(output)
    need(h.emit(check)==output[:stop] and not any(output[stop:]),"Modified ADT round trip failed")
    need(dict((k,v) for k,v,_ in child(child(check,b"arm-io"),b"bluetooth")[0])==dict((k,v) for k,v,_ in node[0]),"Bluetooth ADT verification failed")
    # Removing only additions must restore original byte stream.
    arm[1].pop()
    if not existing: chosen[0].pop()
    need(h.emit(tree)+data[end:]==data,"Unrelated ADT content changed")
    return output

def main():
    ap=argparse.ArgumentParser()
    ap.add_argument("config",type=Path)
    ap.add_argument("--helper",type=Path,required=True)
    ap.add_argument("--apply",action="store_true")
    ns=ap.parse_args()
    h=load(ns.helper); root=Path.cwd().resolve()
    cfg=ns.config.resolve(); x=root/"build/xnu-x1"; dvm=root.parent/"xnulinux-dvm"
    need(subprocess.check_output(["findmnt","-n","-o","UUID","-T",str(cfg)],text=True).strip().upper()=="76D8-790F","Wrong boot USB")
    old=cfg.read_text(); menu=tomllib.loads(old); entries=menu["entry"]
    matches=[e for e in entries if e.get("id")=="83gh-bt-survey-native1200"]
    need(len(matches)==1 and len(entries)<=4,"Expected Bluetooth test entry and <=4 menu entries")
    entry=matches[0]
    need(entry.get("enabled",True) and entry["args"].split().count("x1-bt=4")==1,"Expected enabled mode 4")
    for ident in ("83gh-usbc-native1200","83gh-gui-lv-exact"):
        need(any(e.get("id")==ident and e.get("enabled",True) and (cfg.parent/e["path"]).is_file() for e in entries),"Missing working fallback "+ident)
    base=cfg.parent/entry["path"]; local=root/"build/efi"/base.name
    need(base.name=="kc-83gh-owner-gui-native1200-bt-fw.macho","Unexpected current BT KC")
    for s in SUFFIXES:
        a,b=Path(str(base)+s),Path(str(local)+s)
        need(a.is_file() and b.is_file() and h.sha(a)==h.sha(b),"USB/local mismatch "+s)
    newadt=adt_patch(h,Path(str(local)+".adt").read_bytes())
    print("Yoga-style Bluetooth ADT node verified")
    with Path(str(local)+".gpuaddon").open("rb") as f: magic=f.read(12)
    if magic==b"NGPUADD2X1EW":
        candidates=list(x.glob("native-83gh-bt-fw-*/X1Bluetooth/X1Bluetooth.json"))
        need(len(candidates)==1,"Expected exactly one firmware-fixed BT descriptor: "+str(candidates))
        bt=candidates[0]
        source=bt.parent.parent/"src/X1Bluetooth.cpp"
        need(source.is_file() and 'memcmp(p, "NGPUADD2X1EW", 12)' in source.read_text(),"BT descriptor source does not match addon")
    else:
        need(magic==b"NGPUADD2X1WF","Unknown addon format")
        bt=x/"native-83gh-bt-survey/X1Bluetooth/X1Bluetooth.json"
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
        need(len(cand)==1,"Ambiguous descriptor "+bundle)
        native.append(cand[0])
    native += [Path(plan["hid"]),x/"native-83gh-usbc/driver/X1UsbXhci.json",x/"native-83gh-wifi-addonfix/X1Wifi.json",bt]
    need(all(p.is_file() for p in native),"Missing native descriptor")
    a=local.read_bytes(); orig=(dvm/"out/kc/kc27.bin").read_bytes()
    ae,oe=h.entries(a),h.entries(orig)
    need({json.loads(p.read_text())["bundle"] for p in native}==set(ae)-set(oe),"Native descriptor set differs from working BT KC")
    need(BT in oe,"Apple IOBluetoothFamily unavailable in original KC")
    added={k for k in (BT,SERIAL) if k in oe and k not in ae}
    print("Apple drivers to add:",sorted(added))
    if SERIAL not in oe: print("Note: DriverKit serial is not in the source KC")
    keep=[k for k in oe if k!="com.apple.kernel" and k in set(ae)|added]
    seg=x/"layout-83gh-jitdiag/segaddrs.json"
    if not seg.is_file(): seg=x/"layout-83gh-watchdog/segaddrs.json"
    kernel=x/"kernel-83gh-lv-exact-kc.macho"
    need(kernel.is_file() and seg.is_file(),"Missing original kernel/layout")
    del orig
    if not ns.apply:
        print("DRY RUN OK; no USB changes")
        return
    name="kc-83gh-owner-gui-native1200-bt-stack.macho"
    dest=base.with_name(name); target=local.with_name(name)
    need(not any(Path(str(p)+s).exists() for p in (dest,target) for s in SUFFIXES),"Stack test payload already exists")
    work=x/("native-83gh-bt-stack-"+str(time.time_ns())); work.mkdir(parents=True)
    if added:
        need(h.build(root,dvm,seg,kernel,keep,native,target,work/"build.log"),"KC link failed; USB unchanged")
    else: shutil.copyfile(local,target)
    b=target.read_bytes(); be=h.entries(b)
    need(set(ae)|added<=set(be) and set(be)-set(ae)<=set(oe),"KC lost existing members or added unexpected native bundle")
    need(h.uuid(a,ae["com.apple.kernel"])==h.uuid(b,be["com.apple.kernel"]),"Kernel UUID changed")
    print("Added fileset members:",sorted(set(be)-set(ae)))
    for marker in (b"83GHNative1200",b"83GHWifiStage",b"[83gh-audio]",b"83GHUsbCDriver",b"[x1-bt]"):
        need(marker in b,"Missing working feature marker "+repr(marker))
    Path(str(target)+".adt").write_bytes(newadt)
    for s in (".trustcache",".gpuaddon"):
        shutil.copyfile(Path(str(local)+s),Path(str(target)+s))
        need(h.sha(Path(str(local)+s))==h.sha(Path(str(target)+s)),"Sidecar changed "+s)
    newentry=dict(entry,title="83GH - Native 1200 + Bluetooth Stack",path=str(Path(entry["path"]).with_name(name)))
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
    for s in SUFFIXES:
        a,b=Path(str(target)+s),Path(str(dest)+s)
        with b.open("xb") as f,a.open("rb") as g:
            shutil.copyfileobj(g,f); f.flush(); os.fsync(f.fileno())
        need(h.sha(a)==h.sha(b),"USB verification failed")
    backup=cfg.with_name(cfg.name+".before-bt-stack-"+str(time.time_ns()))
    shutil.copy2(cfg,backup)
    tmp=cfg.with_name(cfg.name+".bt-stack.tmp")
    with tmp.open("x") as f:
        f.write(new); f.flush(); os.fsync(f.fileno())
    os.replace(tmp,cfg); os.sync()
    print("BLUETOOTH STACK ENTRY INSTALLED; menu entries:",len(entries))
    print("Boot '83GH - Native 1200 + Bluetooth Stack'")
    print("Original Bluetooth and fallback payloads retained; menu backup:",backup)

if __name__=="__main__": main()
