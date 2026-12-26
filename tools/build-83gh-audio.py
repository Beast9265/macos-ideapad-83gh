#!/usr/bin/env python3
"""Build isolated 83GH stereo speaker test from known-good FSKit KC."""
import argparse, importlib.util, json, os, plistlib, re, shutil, struct, subprocess, time, tomllib
from pathlib import Path
from xml.etree import ElementTree as ET

SUFFIXES = ("", ".adt", ".trustcache", ".gpuaddon")

def need(ok, msg):
    if not ok:
        raise SystemExit(msg)


def once(s,a,b):
    need(s.count(a)==1,"Unexpected upstream source: "+a[:100])
    return s.replace(a,b,1)

def between(s,a,b,replacement):
    i=s.index(a); j=s.index(b,i+len(a))
    return s[:i]+replacement+s[j:]

def patch_audio(s):
    s=s.replace("X1_BOARD_ASUS_X1407QA","X1_AUDIO_83GH")
    s=once(s,"#pragma once","#pragma once\n#define X1_AUDIO_83GH 1")
    s=once(s,"rails[3] = {","rails[2] = {")
    s=once(s,'            { "ldob1",  1800u, 2u }, // VA Macro / DMIC vdd-micb (vreg_l1b_1p8 per Yoga Slim 7x DT)\n',"")
    s=once(s,"r < 3u; ++r","r < 2u; ++r")
    s=between(s,"#ifdef X1_AUDIO_83GH\n        static const char *const bobNames", "    }\n    rscMap.close();","")
    s=between(s,"#ifdef X1_AUDIO_83GH\n    //   gpio0", "    cfgLpi(10u, 2u", "")
    s=once(s,"sr = (sr & ~((0x3Fu << 0) | (0x0Fu << 16))) |\n             (1u << 0) | (1u << 2) | (1u << 4) | (1u << 16) | (1u << 18); // gpio0/1/2 + gpio10/11; leave gpio15/16 untouched",
             "sr = (sr & ~(0x0Fu << 16)) | (1u << 16) | (1u << 18);")
    s=once(s,'IOLog("X1Audio: LPI pins configured (TX SWR gpio0/1/2 func=1, DMIC0/1 gpio6/7 func=1, WSA0 SWR gpio10/11 func=2 + slew=1, sd-n gpio12 high)\\n");',
             'IOLog("[83gh-audio] WSA0 pins and shared GPIO12 reset configured\\n");')
    s=between(s,"    wr32(va, 0x094u, 0x00u);","    gEng.stage = 43;","")
    s=once(s,'IOLog("X1Audio: VA Macro configured (FS_BROADCAST_EN + DMIC0/1 shift4 + DMIC_SEL bit7 + HPF ungated)\\n");',
             'IOLog("[83gh-audio] VA frame sync configured; microphone untouched\\n");')
    s=once(s,"#ifdef X1_AUDIO_83GH\n    initWcd9385MicBias3();\n#endif","")
    s=once(s,"    voteWsaRails();\n    initLpiPins();",
             "    voteWsaRails();\n    if ((gEng.railMask & 3u) != 3u) { gEng.stage = -41; return; }\n    initLpiPins();")
    s=once(s,"    const X1ArFormat fmtIn  = { kRate, 16u, (uint16_t)kInCh };\n","")
    s=between(s,"    // 2. Mic graphs (VA_CODEC_DMA_TX_0 + MultiMedia4)","    gEng.micGraphOk = micOk ? 1u : 0u;",
              "    bool micOk = false; // 83GH speaker-only initial bring-up\n")
    s=once(s,"    gEng.stage = 60;\n    if (!openAudioReachGraphs())",
             "    if (gEng.stage != 50 || (gEng.railMask & 3u) != 3u || gEng.swr0.slaveCount != 2u || (gEng.swr0.devStatus & 0x3cu) != 0x14u) { gEng.stage = -50; return false; }\n    gEng.stage = 60;\n    if (!openAudioReachGraphs())")
    s=once(s,"        if (!swr.bringUp(phys)) return;\n        for (uint8_t dev = 1; dev <= 2; ++dev) {",
             """        if (!swr.bringUp(phys) || swr.slaveCount != 2u || (swr.devStatus & 0x3cu) != 0x14u) { gEng.stage = -50; return; }
        for (unsigned i = 0; i < 2; ++i) {
            const uint64_t id = swr.devId[i];
            const bool match =
                (((id >> 8) & 0xffffu) == 0x0217u && ((id >> 24) & 0xffffu) == 0x0204u) ||
                (((id >> 32) & 0xffffu) == 0x0217u && ((id >> 16) & 0xffffu) == 0x0204u) ||
                (((id >> 24) & 0xffffu) == 0x0217u && ((id >> 8) & 0xffffu) == 0x0204u);
            if (!match) { gEng.stage = -50; return; }
        }
        for (uint8_t dev = 1; dev <= 2; ++dev) {""")
    s=once(s,"    initWsaSwr(gEng.swr0, kWsa0SwrPhys, 0u);",
             "    initWsaSwr(gEng.swr0, kWsa0SwrPhys, 0u);\n    if (gEng.stage == -50) return;")
    return s+"\n#undef X1_AUDIO_83GH\n"

def verify_dt():
    dt=Path("/sys/firmware/devicetree/base")
    expected={0x84:("vreg_l12b_1p2",1200000),0x59:("vreg_l15b_1p8",1800000)}
    matches={}
    for p in dt.rglob("regulator-name"):
        name=p.read_bytes().rstrip(b"\0").decode(errors="replace")
        for key,(wanted,uv) in expected.items():
            if name==wanted:
                need(all(int.from_bytes((p.parent/f).read_bytes(),"big")==uv for f in ("regulator-min-microvolt","regulator-max-microvolt")),"Wrong voltage for "+name)
                matches[key]=int.from_bytes((p.parent/"phandle").read_bytes(),"big")
    need(set(matches)==set(expected),"Missing expected regulator nodes")
    speakers=dt/"soc@0/soundwire@6b10000"
    for idx in (0,1):
        p=speakers/("speaker@0,"+str(idx))
        need(p.is_dir(),"Missing speaker "+str(idx))
        need(int.from_bytes((p/"vdd-io-supply").read_bytes(),"big")==matches[0x84],"Speaker IO supply mismatch")
        need(int.from_bytes((p/"vdd-1p8-supply").read_bytes(),"big")==matches[0x59],"Speaker 1.8V supply mismatch")
        reset=(p/"reset-gpios").read_bytes()
        need(len(reset)==12 and int.from_bytes(reset[4:8],"big")==12 and int.from_bytes(reset[8:12],"big")==1,"Unexpected speaker reset")
        ctl=dt/"soc@0/pinctrl@6e80000"
        need(reset[:4]==(ctl/"phandle").read_bytes(),"Unexpected reset controller")
    print("83GH stereo speaker power/reset topology verified")

def main():
    ap=argparse.ArgumentParser()
    ap.add_argument("config",type=Path)
    ap.add_argument("--helper",type=Path,required=True)
    ap.add_argument("--apply",action="store_true")
    ap.add_argument("--replace", help="Obsolete boot entry ID if menu is full")
    ns=ap.parse_args()
    verify_dt()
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
    current=next((e for e in parsed["entry"] if e.get("id")=="83gh-fskit-native1200"),None)
    need(current and current.get("enabled",True),"Missing working FSKit entry")
    fallback=next((e for e in parsed["entry"] if e.get("id")=="83gh-gui-lv-exact" and e.get("enabled",True)),None)
    need(fallback and (cfg.parent/fallback["path"]).is_file(),"Missing working macOS App Compatibility fallback")
    source=cfg.parent/current["path"]
    baseline=efi/"kc-83gh-owner-gui-native1200-fskit.macho"
    need(source.name==baseline.name,"Wrong FSKit entry payload")
    for suf in SUFFIXES:
        a,b=Path(str(source)+suf),Path(str(baseline)+suf)
        need(a.is_file() and b.is_file() and h.sha(a)==h.sha(b),"Baseline mismatch "+suf)
    name="kc-83gh-owner-gui-native1200-audio.macho"
    target=efi/name
    dest=source.with_name(name)
    need(not any(Path(str(dest)+s).exists() for s in SUFFIXES),"Audio USB payload already exists")
    args=[a for a in current["args"].split() if a.split("=")[0] not in {"x1-audio","x1-adsp-pas"}]
    args += ["x1-audio=1","x1-adsp-pas=0"]
    entry=dict(current,id="83gh-audio-native1200",title="83GH - Native 1200 + Audio",path=str(Path(current["path"]).with_name(name)),args=" ".join(args))
    need(len(entry["args"].encode("ascii"))<=1023,"Boot args too long")
    need(len(parsed["entry"])<=4,"Existing menu exceeds four entries")
    need(not any(e.get("id")==entry["id"] for e in parsed["entry"]),"Audio entry already exists")
    if len(parsed["entry"])==4:
        retired=next((e for e in parsed["entry"] if e.get("id")==ns.replace),None)
        if retired is None:
            retired=next((e for e in parsed["entry"] if e.get("id") in {"83gh-dmg-native1200","83gh-display-native1200"}),None)
        need(retired and retired!=current and retired!=fallback,
             "Four entries: select obsolete entry via --replace ID (not FSKit or LV fallback): "+str([e["id"] for e in parsed["entry"]]))
        parts=re.split(r"(?m)(?=^\[\[entry\]\][ \t]*$)",old)
        for k in range(1,len(parts)):
            if tomllib.loads(parts[k])["entry"][0]==retired:
                parts[k]="[[entry]]\n"+"\n".join(key+" = "+json.dumps(val) for key,val in entry.items())+"\n\n"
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
    need("com.apple.filesystems.lifs" in present,"Not the working FSKit KC")
    need(not target.exists(),"Target KC already exists; move aside before retrying")
    work=x/"native-83gh-audio"
    work.mkdir(parents=True,exist_ok=True)
    cpp=work/"X1GopDisplay.cpp"
    obj=work/"X1GopDisplay.o"
    original=root/"tools/stage1-kc"
    header=(original/"native-audio/X1AudioEngine.h").read_text()
    (work/"X1AudioEngine83GH.h").write_text(patch_audio(header))
    pas=(original/"native-display/X1AdspPas.h").read_text()
    (work/"X1AdspPas.h").write_text(once(pas,"/private/var/firmware/qcom/x1e80100/LENOVO/83ED","/private/var/firmware/qcom/x1p42100/LENOVO/83GH"))
    src=x/"native-83gh-native1200/X1GopDisplay.cpp"
    cpp.write_text(once(src.read_text(),'#include "../native-audio/X1AudioEngine.h"','#include "X1AudioEngine83GH.h"'))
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
    for inc in (root/"tools/stage1-kc/native-display",root/"tools/stage1-kc/native-aes",root/"tools/stage1-kc/native-audio",x/"inc-net"):
        cmd+=["-I",str(inc)]
    sdk=dvm/"toolchains/sdks/MacOSX26.1.sdk/System/Library/Frameworks/Kernel.framework/Headers"
    cmd+=["-isystem",str(sdk),"-Wno-deprecated-declarations","-Wno-unknown-warning-option","-Wno-missing-designated-field-initializers"]
    h.run(cmd,cwd=record["directory"],env=dict(os.environ,CCC_OVERRIDE_OPTIONS="+-Wno-error=missing-designated-field-initializers"))
    need(all(m in obj.read_bytes() for m in (b"83GHNative1200",b"[83gh-audio]",b"/private/var/firmware/qcom/x1p42100/LENOVO/83GH")),"Missing audio/display marker")
    olddesc=x/"native-83gh-native1200/X1GopDisplay.json"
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
    native_ids={json.loads(p.read_text())["bundle"] for p in native}
    need(native_ids==present-set(oe),"Native descriptors differ from working KC: "+str(sorted(native_ids^(present-set(oe)))))
    # Preserve all original Apple members of the running KC, not just a fixed list.
    keep=[k for k in oe if k!="com.apple.kernel" and k in present]
    seg=x/"layout-83gh-jitdiag/segaddrs.json"
    if not seg.is_file(): seg=x/"layout-83gh-watchdog/segaddrs.json"
    kernel=x/"kernel-83gh-lv-exact-kc.macho"
    need(kernel.is_file() and seg.is_file(),"Missing original compatible kernel/layout")
    work=x/"native-83gh-audio"
    work.mkdir(parents=True,exist_ok=True)
    need(not target.exists(),"Local target already exists; inspect or move it aside before rebuilding")
    del orig
    need(h.build(root,dvm,seg,kernel,keep,native,target,work/"build.log"),"Audio KC link failed; USB unchanged")
    b=target.read_bytes()
    be=h.entries(b)
    need(set(be)==present,"KC members differ from expected: "+str(sorted(set(be)^present)))
    need(h.uuid(a,ae["com.apple.kernel"])==h.uuid(b,be["com.apple.kernel"]),"Kernel UUID mismatch")
    need(b"83GHNative1200" in b and b"83GHWifiStage" in b and b"[83gh-audio]" in b,"Working feature markers missing")
    for suf in SUFFIXES[1:]:
        shutil.copyfile(Path(str(baseline)+suf),Path(str(target)+suf))
    print("AUDIO KC BUILT AND VERIFIED")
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
    backup=cfg.with_name(cfg.name+".before-audio-"+str(time.time_ns()))
    shutil.copy2(cfg,backup)
    tmp=cfg.with_name(cfg.name+".audio.tmp")
    with tmp.open("x") as f:
        f.write(new); f.flush(); os.fsync(f.fileno())
    os.replace(tmp,cfg)
    os.sync()
    print("AUDIO ENTRY INSTALLED; boot '83GH - Native 1200 + Audio'")
    print("Previous working payload retained; menu backup:",backup)
    print("Menu entries:",len(expected))

if __name__=="__main__":
    main()
