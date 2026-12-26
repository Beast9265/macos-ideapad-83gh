#!/usr/bin/env python3
"""83GH fresh-install account provisioning; no kernel or security policy changes.
Inspired by UniXNU scripts/make-macos-data-seed.py and macOS-DroidVM's
stage-gpu-plugin.py. Run on Arch only while macOS is shut down.
"""
import argparse
import contextlib
import getpass
import hashlib
import os
from pathlib import Path
import plistlib
import re
import shutil
import subprocess
import tempfile
import time
import uuid

DEV = Path("/dev/disk/by-partuuid/ea4f0e77-655e-4a6f-acd8-d982c4fd3b44")
CONTAINER = "80fb58c9-c34b-4cd2-a1a8-d4982d42eeb2"
SIZE = 51539607552
MODULE = "/home/beast/macos/xnulinux-dvm/sources/linux-apfs-rw/apfs.ko"
DB = "private/var/db/dslocal/nodes/Default"
MARKER = "private/var/db/.AppleSetupDone"
LOGIN = "Library/Preferences/com.apple.loginwindow.plist"
KCPASS = "private/etc/kcpassword"

def run(*args, **kwargs):
    return subprocess.run(args, check=True, **kwargs)

def need(value, msg):
    if not value:
        raise SystemExit(msg)

def safe(root, rel):
    p = root / rel
    need(p.resolve().is_relative_to(root.resolve()), "Path escapes volume: " + rel)
    # Never write through symlinks, including symlink parents.
    for q in [p, *p.parents]:
        if q == root: break
        need(not q.is_symlink(), "Unexpected symlink: " + str(q))
    return p

@contextlib.contextmanager
def mounted(dev, vol, rw=False):
    with tempfile.TemporaryDirectory(prefix="83gh-first-login-") as tmp:
        point = Path(tmp)
        opts = [] if rw else ["--read-only"]
        loop = run("losetup", "--find", "--show", *opts, "--sizelimit", str(SIZE),
                   str(dev), capture_output=True, text=True).stdout.strip()
        attached = False
        try:
            run("mount", "-t", "apfs", "-o", ("readwrite" if rw else "ro") + f",vol={vol}", loop, str(point))
            attached = True
            yield point
        finally:
            if attached:
                run("umount", str(point))
            run("losetup", "-d", loop)

def inspect(root, name):
    need(not safe(root, MARKER).exists(), "Setup already completed; refusing to change account state.")
    users = safe(root, DB + "/users")
    need(users.is_dir(), "APFS Data local user database missing")
    records = []
    for p in users.glob("*.plist"):
        need(not p.is_symlink(), "Unexpected symlink in user database")
        rec = plistlib.loads(p.read_bytes())
        uid = int(rec.get("uid", ["-1"])[0])
        if 500 <= uid < 65534:
            records.append((p.stem, uid))
    need(not records, "Existing local users found; refusing to create account: " + repr(records))
    need(not safe(root, DB + "/users/" + name + ".plist").exists(), "Account already exists")
    need(not safe(root, "Users/" + name).exists(), "Home already exists")
    for group in ("admin", "staff"):
        p = safe(root, DB + "/groups/" + group + ".plist")
        need(p.is_file(), "Group database missing: " + group)
        rec = plistlib.loads(p.read_bytes())
        need(isinstance(rec.get("users", []), list) and isinstance(rec.get("groupmembers", []), list), "Group corrupt")
    print("Confirmed: fresh local-account setup; admin/staff records readable")

def write(p, data, mode=0o600):
    with tempfile.NamedTemporaryFile(prefix=".83gh-", dir=p.parent, delete=False) as f:
        tmp = Path(f.name)
        try:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
            os.fchmod(f.fileno(), mode)
            os.fchown(f.fileno(), 0, 0)
        except BaseException:
            tmp.unlink(missing_ok=True)
            raise
    try:
        os.replace(tmp, p)
    finally:
        tmp.unlink(missing_ok=True)

def dump(obj):
    return plistlib.dumps(obj, fmt=plistlib.FMT_BINARY)

def prepare_home(system, stage):
    base = system / "System/Library/Templates/Data/Library/User Template"
    need(base.is_dir() and base.resolve().is_relative_to(system.resolve()),
         "Expected System-volume home template missing")
    parts = [base / part for part in ("Non_localized", "English.lproj")]
    need(any(p.is_dir() and not p.is_symlink() for p in parts), "No usable home template")
    stage.mkdir(mode=0o700)
    for p in parts:
        if p.is_dir() and not p.is_symlink():
            run("cp", "-a", str(p) + "/.", str(stage))
    (stage / ".skipbuddy").touch()
    for rel in ("Desktop", "Documents", "Downloads", "Library", "Movies", "Music", "Pictures"):
        p = stage / rel
        if p.is_dir() and not p.is_symlink():
            p.chmod(0o700)
    perm = base / "__permissions.plist"
    if perm.is_file() and not perm.is_symlink():
        for ent in plistlib.loads(perm.read_bytes()):
            if ent.get("Command") == "CHMOD":
                for rel in ent.get("Paths", []):
                    p = safe(stage, rel.lstrip("/"))
                    if p.exists():
                        p.chmod(int(ent["Argument"], 8))
    run("chown", "-hR", "501:20", str(stage))
    stage.chmod(0o750)

def provision(root, stage, backup, name, password, auto):
    inspect(root, name)
    userrel = DB + "/users/" + name + ".plist"
    rels = [userrel, DB + "/groups/admin.plist", DB + "/groups/staff.plist", MARKER]
    if auto:
        rels += [LOGIN, KCPASS]
    original = {}
    for rel in rels:
        p = safe(root, rel)
        need(p.parent.is_dir(), "Missing directory: " + str(p.parent))
        if p.exists():
            need(p.is_file(), "Unexpected non-file: " + str(p))
            q = backup / rel
            q.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(p, q)
            original[rel] = (q, p.stat().st_uid, p.stat().st_gid, p.stat().st_mode & 0o7777)
    salt = os.urandom(32)
    shadow = dump({"SALTED-SHA512-PBKDF2": {"entropy": hashlib.pbkdf2_hmac(
        "sha512", password.encode(), salt, 50000, 128), "iterations": 50000, "salt": salt}})
    guid = str(uuid.uuid4()).upper()
    record = dict(name=[name], realname=[name], uid=["501"], gid=["20"], home=["/Users/"+name],
                  shell=["/bin/zsh"], generateduid=[guid], passwd=["********"],
                  authentication_authority=[";ShadowHash;HASHLIST:<SALTED-SHA512-PBKDF2>"],
                  ShadowHashData=[shadow], _writers_passwd=[name], _writers_realname=[name], _writers_hint=[name])
    home = safe(root, "Users/" + name)
    tmp_home = safe(root, "Users/.83gh-new-" + name)
    need(not tmp_home.exists(), "Temporary home already exists")
    home_installed = False
    changed = []
    def put(rel, data, mode=0o600):
        changed.append(rel)
        write(safe(root, rel), data, mode)
    try:
        run("cp", "-a", str(stage), str(tmp_home))
        need((tmp_home / ".skipbuddy").is_file(), "Home copy verification failed")
        os.rename(tmp_home, home)
        home_installed = True
        put(userrel, dump(record))
        for group in ("admin", "staff"):
            rel = DB + "/groups/" + group + ".plist"
            rec = plistlib.loads(safe(root, rel).read_bytes())
            rec["users"] = list(dict.fromkeys(rec.get("users", []) + [name]))
            rec["groupmembers"] = list(dict.fromkeys(rec.get("groupmembers", []) + [guid]))
            put(rel, dump(rec))
        if auto:
            lp = safe(root, LOGIN)
            pref = plistlib.loads(lp.read_bytes()) if lp.exists() else {}
            pref["autoLoginUser"] = name
            key = bytes.fromhex("7d895223d2bcddeaa3b91f")
            raw = password.encode() + b"\0"
            raw += bytes(-len(raw) % 12)
            put(KCPASS, bytes(b ^ key[i % len(key)] for i, b in enumerate(raw)))
            put(LOGIN, dump(pref), 0o644)
        # Set the first-boot completion marker only after the account and home exist.
        put(MARKER, b"", 0o644)
        need(plistlib.loads(safe(root, userrel).read_bytes()) == record, "Account readback failed")
        os.sync()
    except BaseException:
        print("Installation interrupted; restoring changed records from", backup)
        for rel in reversed(changed):
            p = safe(root, rel)
            if rel in original:
                q, uid, gid, mode = original[rel]
                write(p, q.read_bytes(), mode)
                os.chown(p, uid, gid)
            else:
                p.unlink(missing_ok=True)
        if home_installed:
            shutil.rmtree(home)
        if tmp_home.exists():
            shutil.rmtree(tmp_home)
        os.sync()
        raise

def main():
    a = argparse.ArgumentParser(description=__doc__)
    a.add_argument("--user", default="beast")
    a.add_argument("--apply", action="store_true")
    a.add_argument("--auto-login", action="store_true", help="Optional temporary test only; stores recoverable password on macOS Data.")
    a.add_argument("--backup-dir", type=Path, required=True)
    ns = a.parse_args()
    need(os.geteuid() == 0, "Run with sudo")
    need(re.fullmatch(r"[a-z_][a-z0-9_-]{0,30}", ns.user), "Invalid short account name")
    dev = DEV.resolve(strict=True)
    need(dev.is_block_device(), "Expected 83GH APFS partition missing")
    got = run("blkid", "-p", "-s", "UUID", "-o", "value", str(dev),
              capture_output=True, text=True).stdout.strip()
    need(got.lower() == CONTAINER, "Unexpected container UUID")
    need(not run("losetup", "-j", str(dev), capture_output=True, text=True).stdout.strip(),
         "An APFS loop device is already attached; unmount it first")
    direct = subprocess.run(["findmnt", "-rn", "-S", str(dev)], capture_output=True, text=True)
    need(direct.returncode == 1 and not direct.stdout.strip(), "APFS partition already mounted or mount state uncertain")
    if not Path("/sys/module/apfs").is_dir():
        run("insmod", MODULE)
    with mounted(dev, 1) as data:
        inspect(data, ns.user)
    if not ns.apply:
        print("Read-only check passed. Repeat with --apply to provision.")
        return
    if ns.auto_login:
        print("WARNING: temporary automatic login stores a recoverable password on disk. Use a disposable password.")
        need(input("Enable temporary automatic login? [type YES] ") == "YES", "Cancelled")
    password = getpass.getpass("New macOS account password (not your Linux password): ")
    need(len(password) >= 8 and "\x00" not in password, "Use at least 8 characters")
    need(password == getpass.getpass("Repeat password: "), "Passwords differ")
    backup = ns.backup_dir.resolve() / ("first-login-" + str(time.time_ns()))
    backup.mkdir(mode=0o700, parents=True)
    print("Local record backup:", backup)
    with tempfile.TemporaryDirectory(prefix="83gh-home-") as td:
        stage = Path(td) / "home"
        with mounted(dev, 0) as system:
            prepare_home(system, stage)
        with mounted(dev, 1, True) as data:
            provision(data, stage, backup, ns.user, password, ns.auto_login)
        with mounted(dev, 1) as data:
            need(safe(data, MARKER).is_file(), "Missing setup marker on readback")
            need(safe(data, "Users/" + ns.user + "/.skipbuddy").is_file(), "Missing home marker on readback")
    print("FIRST LOGIN PREPARED; reboot the existing Native Metal entry")
    print("Record backups (root-only):", backup)

if __name__ == "__main__":
    main()
