#!/usr/bin/env python3
"""Offline preparation for 83GH macOS 27.2 (26B123), based on UniXNU/QcaBluetooth.
No installation, no system writes. The original daemon is never modified.
Use the pinned upstream source and build the matching capability library separately.
Root-key and pairing-security handling is deliberately unchanged.
"""
import argparse
import gzip
import hashlib
import importlib
import json
import pathlib
import struct
import sys
import tempfile

UPSTREAM = "2e10ce0cb3282d24ba511dc3ac11b9d108ec2073"
ORIGINAL = "f7b62d35356caa3579cc1f4c68847178ff464630f1c9b597bfa3dd4ecbb27903"
UUID = "B0B14B17-B382-3F57-98CC-F95FFDF3CC7E"
FULL_HASH = "e14318802d3c8e73b85561607baeb1c44120b3a1aeafb8396a8b234dd614982a"

def thin(data):
    if data.startswith(b"\x1f\x8b"):
        data = gzip.decompress(data)
    if data[:4] == bytes.fromhex("cafebabe"):
        if hashlib.sha256(data).hexdigest() != FULL_HASH:
            raise ValueError("universal input does not match uploaded 26B123 binary")
        count = struct.unpack_from(">I", data, 4)[0]
        for i in range(count):
            cpu, subtype, start, size, _ = struct.unpack_from(">5I", data, 8+i*20)
            if cpu == 0x0100000c and subtype == 0x80000002:
                data = data[start:start+size]
                break
        else:
            raise ValueError("no generic arm64e slice")
    if hashlib.sha256(data).hexdigest() != ORIGINAL:
        raise ValueError("not the verified 26B123 arm64e slice")
    return data

def configure(u):
    if u.ORIGINAL_SHA256 != "82e244d5dcafbc150e820416ac7037debc9def106eae043ee51ed4e2c84e7721":
        raise ValueError("incorrect upstream native_macos27.py")
    # Code alignment verified against the exact upstream original. Data offsets
    # are NOT uniform; in particular, upper capability caches move by 0x20.
    for name in ("CHIPSET_DEFAULT CHIPSET_SETTER HOST_BUFFER_STATUS HOST_FLOW_UNSUPPORTED "
                 "ERRONEOUS_STATUS ADDRESS_REFRESH ADDRESS_REFRESH_TARGET ADV_ADDRESS_CACHED "
                 "ADV_ADDRESS_FLAG_SETTER ADDRESS_FALLBACK ADDRESS_FINISH ADDRESS_RETURN "
                 "COMMAND_SUBMIT REGISTER_SITE REGISTER_ACCEPT VENDOR_SITE VENDOR_EPILOGUE "
                 "OPTIONAL_STEP H4_PRESTOP ADVANCE").split():
        setattr(u,name,getattr(u,name)-0x1dc)
    for name in ("CONTROLLER_THUNK","CONTROLLER_INIT"):
        setattr(u,name,getattr(u,name)-0x270)
    for name,value in dict(
        VIRTUAL_MACHINE_CHECK=0x10049324c, ADV_ADDRESS_FLAG_CLEAR=0x10058f27c,
        CHAIN_NEXT=0x100285318, MODEL_GETTER=0x1004046e8, ADV_START=0x100748e70,
        THIRD_PARTY_LE_EVENT_MASK=0x10095bbbb, LEGACY_STEP=0x1009a74fb,
        ALL_STEP=0x1009a748b, MODEL_VTABLE=0x100b42e08, BZERO=0x1008cc60c,
    ).items():
        setattr(u,name,value)
    u.CALLBACKS=tuple(tuple(v-0x1dc for v in row) for row in u.CALLBACKS)
    u.FEATURE_CALLBACKS=tuple((k,a-0x1dc,b-0x1dc,c-0x1dc,d) for k,a,b,c,d in u.FEATURE_CALLBACKS)
    for name in ("DESCRIPTORS SUPPORT_TABLE LE_FEATURES VENDOR_OPS VENDOR_OPCODES "
                 "CHAIN_CONTEXT TRANSPORT H4_TABLE").split():
        setattr(u,name,getattr(u,name)-0x60)
    u.VENDOR_HOOKS=tuple(v-0x60 for v in u.VENDOR_HOOKS)
    u.NATIVE_BINDINGS=dict(u.NATIVE_BINDINGS)
    for name in ("DESCRIPTORS SUPPORT_TABLE LE_FEATURES CHAIN_CONTEXT ADVANCE LEGACY_STEP ALL_STEP").split():
        u.NATIVE_BINDINGS[name]=getattr(u,name)
    u.NATIVE_BINDINGS.update(SUBMIT=u.COMMAND_SUBMIT,MODEL=u.MODEL_GETTER,
                             CHAIN_FAIL=0x10028540c,SET_PERIODIC_SYNC=0x1001031fc)
    for name in ("SET_EXT_ADV SET_SPEC_ADV SET_ADV_HANDLES SET_ENH_CONNECTION "
                 "SET_EXT_SCAN SET_EXT_SCAN_HCI SET_CODED_SCAN SET_PERIODIC_ADV").split():
        u.NATIVE_BINDINGS[name]-=0x1dc
    for name in u.NATIVE_BINDINGS:
        if name.startswith("CACHE_"):
            u.NATIVE_BINDINGS[name]-=0x60 if name=="CACHE_PHY_2M" else 0x20
        elif name=="INIT_SUBMIT_FLAG":
            u.NATIVE_BINDINGS[name]-=0x60
    u.ORIGINAL_UUID=UUID
    u.ORIGINAL_SHA256=ORIGINAL

def check_cache_refs(u,image):
    # Decode actual ADRP/LDRB pairs at the capability getters, not section
    # offset guesses. This caught a 0x40 discrepancy in the preliminary map.
    sites={
        "CACHE_EXT_SCAN":0x10047fc80, "CACHE_EXT_ADV":0x10048001c,
        "CACHE_PERIODIC_ADV":0x100480360, "CACHE_PERIODIC_SYNC":0x100480610,
        "CACHE_PAST_SEND":0x1004808c0, "CACHE_PAST_RECV":0x100480b68,
        "CACHE_CODED_PHY":0x1004837a8, "CACHE_PHY_2M":0x100483b30,
        "CACHE_SPEC_ADV":0x100484668, "CACHE_ENH_CONNECTION":0x100484a04,
    }
    for name,pc in sites.items():
        a,b=image.here(pc,2)
        if a&0x9f000000 != 0x90000000 or b&0xffc00000 != 0x39400000 or (b>>5)&31 != a&31:
            raise ValueError("cache getter changed: "+name)
        imm=((a>>5)&0x7ffff)<<2 | ((a>>29)&3)
        if imm&(1<<20):imm-=1<<21
        target=(pc&~4095)+(imm<<12)+((b>>10)&4095)
        if target!=u.NATIVE_BINDINGS[name]:
            raise ValueError("cache destination changed: "+name)
    return len(sites)

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("image",type=pathlib.Path,help="original 26B123 universal/arm64e file or gzip")
    p.add_argument("--upstream",type=pathlib.Path,required=True,help="pinned QcaBluetooth checkout")
    p.add_argument("--output",type=pathlib.Path,help="optional NEW staging directory, not a system location")
    args=p.parse_args()
    sys.path.insert(0,str(args.upstream.resolve()/"tools"))
    u=importlib.import_module("native_macos27")
    configure(u)
    payload=thin(args.image.read_bytes())
    with tempfile.TemporaryDirectory() as temp:
        src=pathlib.Path(temp)/"original.arm64e"
        src.write_bytes(payload)
        image=u.NativeImage(src)
        caches=check_cache_refs(u,image)
        slots=image.capability_slots()
        image.vendor_routing().h4_shutdown().capability_adapter()
        if len(image.patches)!=35:
            raise ValueError("unexpected guarded patch count")
        report=image.report()
        report.update(original_capability_slots=slots, verified_cache_getters=caches,
                      root_key_changes=False, upstream_commit=UPSTREAM,
                      hardware_verified=False, signed=False, installed=False)
        print("26B123 OFFLINE CHECKS PASSED: 35 guarded writes, 11 capability slots, 10 cache references")
        if args.output:
            out=args.output.resolve()
            # Fresh output only; never write into an existing directory.
            out.mkdir(parents=False,exist_ok=False)
            (out/"bluetoothd.arm64e.unsigned").write_bytes(image.data)
            (out/"qbt_macos27_layout.h").write_text(u.layout_header())
            (out/"report.json").write_text(json.dumps(report,indent=2)+"\n")
            at=image.offset(u.DESCRIPTORS)
            (out/"native-descriptors.bin").write_bytes(image.original[at:at+u.DESCRIPTOR_COUNT*24])
            print("Prepared unsigned offline staging files:",out)
            print("NOT installed. Matching Type0 library and runtime integration required.")
        else:
            print("Dry run only; no output files created.")

if __name__=="__main__":
    main()
