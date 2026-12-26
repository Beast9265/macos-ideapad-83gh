#!/usr/bin/env python3
"""Prepare the 83GH Type0 overlay source changes; does not build or install a KC.

Only the kernel's own two fixed, read-only union mounts are authorized; user
bindfs mount policy, AMFI, and the existing Apple daemon launch job stay intact.
A normal boot (x1-bt-type0 absent/0) is unchanged.
"""
import argparse
import difflib
from pathlib import Path
import shutil
import time

HELPER = r'''
/* 83GH Type0: only after the real Data APFS volume is available. */
#if CONFIG_UNION_MOUNTS
const char x1_bt_type0_lib_source[] = "/System/Volumes/Data/private/var/83gh-type0/lib";
const char x1_bt_type0_bin_source[] = "/System/Volumes/Data/private/var/83gh-type0/sbin";
static unsigned int x1_bt_type0_once;
static int x1_bt_type0_stage;
static int x1_bt_type0_error;
SYSCTL_INT(_debug, OID_AUTO, x1_bt_type0_stage, CTLFLAG_RD | CTLFLAG_LOCKED, &x1_bt_type0_stage, 0, "");
SYSCTL_INT(_debug, OID_AUTO, x1_bt_type0_error, CTLFLAG_RD | CTLFLAG_LOCKED, &x1_bt_type0_error, 0, "");

static int
x1_bt_type0_check(const char *path, enum vtype kind, mount_t expected, vfs_context_t ctx)
{
	vnode_t vn = NULLVP;
	int e = vnode_lookup(path, VNODE_LOOKUP_NOFOLLOW, &vn, ctx);
	if (e) return e;
	struct vnode_attr va;
	VATTR_INIT(&va);
	VATTR_WANTED(&va, va_uid);
	VATTR_WANTED(&va, va_mode);
	if (vnode_vtype(vn) != kind || vnode_mount(vn) != expected) {
		e = EINVAL;
	} else if (!(e = vnode_getattr(vn, &va, ctx))) {
		if (!VATTR_IS_SUPPORTED(&va, va_uid) || !VATTR_IS_SUPPORTED(&va, va_mode) ||
		    va.va_uid != 0 || (va.va_mode & (S_IWGRP | S_IWOTH))) e = EACCES;
	}
	vnode_put(vn);
	return e;
}

static int
x1_bt_type0_view(const char *path, mount_t lower, const char *upper, vfs_context_t ctx)
{
	vnode_t v = NULLVP;
	int e = vnode_lookup(path, 0, &v, ctx);
	if (e) return e;
	mount_t m = vnode_mount(v);
	if (upper) {
		if (strcmp(vfs_statfs(m)->f_fstypename, "bindfs") ||
		    strcmp(vfs_statfs(m)->f_mntfromname, upper)) e = EINVAL;
	} else if (m != lower) e = EINVAL;
	vnode_put(v);
	return e;
}

static void
x1_bt_type0_rollback(const char *path, const char *source, vfs_context_t ctx)
{
	vnode_t v = NULLVP;
	if (vnode_lookup(path, 0, &v, ctx)) return;
	mount_t m = vnode_mount(v);
	if (strcmp(vfs_statfs(m)->f_fstypename, "bindfs") ||
	    strcmp(vfs_statfs(m)->f_mntfromname, source)) {
		vnode_put(v);
		return;
	}
	fsid_t fsid = vfs_statfs(m)->f_fsid;
	vnode_put(v);
	printf("[83gh-type0] rollback %s: %d\n", path, vfs_unmountbyfsid(&fsid, 0, ctx));
}

static void
x1_bt_type0_after_apfs(void)
{
	unsigned int enabled = 0;
	if (!PE_parse_boot_argn("x1-bt-type0", &enabled, sizeof(enabled)) || enabled != 1 ||
	    os_atomic_load(&x1_bt_type0_once, relaxed)) return;
	vfs_context_t ctx = vfs_context_kernel();
	vnode_t data = NULLVP;
	int e = vnode_lookup("/System/Volumes/Data", VNODE_LOOKUP_NOFOLLOW, &data, ctx);
	if (e) return;
	mount_t dm = vnode_mount(data);
	if (!vnode_isvroot(data) || (vfs_flags(dm) & MNT_ROOTFS) ||
	    strcmp(vfs_statfs(dm)->f_fstypename, "apfs")) {
		vnode_put(data);
		return;
	}
	/* Do not run the mounts if there is no complete owner-controlled staging tree. */
	static const char *const dirs[] = {
		"/System/Volumes/Data/private",
		"/System/Volumes/Data/private/var",
		"/System/Volumes/Data/private/var/83gh-type0",
		x1_bt_type0_lib_source, x1_bt_type0_bin_source
	};
	static const char *const files[] = {
		"/System/Volumes/Data/private/var/83gh-type0/lib/QcaBTType0.dylib",
		"/System/Volumes/Data/private/var/83gh-type0/sbin/bluetoothd"
	};
	for (unsigned i = 0; i < sizeof(dirs)/sizeof(dirs[0]) && !e; i++)
		e = x1_bt_type0_check(dirs[i], VDIR, dm, ctx);
	for (unsigned i = 0; i < sizeof(files)/sizeof(files[0]) && !e; i++)
		e = x1_bt_type0_check(files[i], VREG, dm, ctx);
	/* Hold the Data root during validation, but not across the new mounts. */
	vnode_put(data);
	if (e) {
		x1_bt_type0_stage = 1;
		x1_bt_type0_error = e;
		printf("[83gh-type0] staging not ready: %d\n", e);
		return;
	}
	if (!os_atomic_cmpxchg(&x1_bt_type0_once, 0, 1, acq_rel)) return;
	x1_bt_type0_stage = 2;
	bool lib_mounted = false, bin_mounted = false;
	mount_t rootmp = vnode_mount(rootvnode);
	if (!(vfs_flags(rootmp) & MNT_RDONLY)) { e = EINVAL; goto done; }
	/* Verify the original paths resolve on System before installing anything. */
	e = x1_bt_type0_check("/usr/lib", VDIR, rootmp, ctx);
	if (!e) e = x1_bt_type0_check("/usr/sbin", VDIR, rootmp, ctx);
	if (e) goto done;
	e = kernel_mount("bindfs", NULLVP, NULLVP, "/usr/lib",
	    (void *)x1_bt_type0_lib_source, sizeof(x1_bt_type0_lib_source),
	    MNT_RDONLY | MNT_UNION | MNT_NOSUID | MNT_NODEV, KERNEL_MOUNT_PERMIT_UNMOUNT, ctx);
	if (e) goto done;
	lib_mounted = true;
	x1_bt_type0_stage = 3;
	/* Check both views before overlaying the executable. */
	e = x1_bt_type0_view("/usr/lib/dyld", rootmp, NULL, ctx);
	if (!e) e = x1_bt_type0_view("/usr/lib/QcaBTType0.dylib", NULL, x1_bt_type0_lib_source, ctx);
	if (e) goto done;
	e = kernel_mount("bindfs", NULLVP, NULLVP, "/usr/sbin",
	    (void *)x1_bt_type0_bin_source, sizeof(x1_bt_type0_bin_source),
	    MNT_RDONLY | MNT_UNION | MNT_NOSUID | MNT_NODEV, KERNEL_MOUNT_PERMIT_UNMOUNT, ctx);
	if (e) goto done;
	bin_mounted = true;
	x1_bt_type0_stage = 4;
	e = x1_bt_type0_view("/usr/sbin/notifyd", rootmp, NULL, ctx);
	if (!e) e = x1_bt_type0_view("/usr/sbin/bluetoothd", NULL, x1_bt_type0_bin_source, ctx);
	if (!e) x1_bt_type0_stage = 5;
done:
	if (e) {
		if (bin_mounted) x1_bt_type0_rollback("/usr/sbin", x1_bt_type0_bin_source, ctx);
		if (lib_mounted) x1_bt_type0_rollback("/usr/lib", x1_bt_type0_lib_source, ctx);
	}
	x1_bt_type0_error = e;
	printf("[83gh-type0] overlay stage=%d error=%d\n", x1_bt_type0_stage, e);
}
#endif /* CONFIG_UNION_MOUNTS */

'''

def replace_once(s, old, new):
    if s.count(old) != 1:
        raise ValueError(f"expected one exact anchor, found {s.count(old)}: {old[:120]!r}")
    return s.replace(old, new, 1)

def patch_vfs(s):
    marker = "#define MAX_NESTED_UNION_MOUNTS"
    if "x1_bt_type0_after_apfs" in s:
        raise ValueError("overlay already present; restore original or use its backup")
    start = s.index(marker)
    start = s.index("\n", start) + 1
    s = s[:start] + HELPER + s[start:]
    # Edit only __mac_mount, after all namei resources have been dropped.
    start = s.index("__mac_mount(struct proc *p,")
    end = s.index("common mount implementation (final stage of mounting)", start)
    body = s[start:end]
    i = body.rfind("\n\treturn error;")
    if i < 0:
        raise ValueError("mount completion anchor not found")
    body = body[:i] + '''
#if CONFIG_UNION_MOUNTS
	if (!error && !strcmp(fstypename, "apfs")) x1_bt_type0_after_apfs();
#endif
''' + body[i:]
    return s[:start] + body + s[end:]

def patch_bind(s):
    s = replace_once(s, '#define BINDFS_ENTITLEMENT "com.apple.private.bindfs-allow"', '''
#define BINDFS_ENTITLEMENT "com.apple.private.bindfs-allow"
#if CONFIG_UNION_MOUNTS
extern const char x1_bt_type0_lib_source[], x1_bt_type0_bin_source[];
extern boolean_t vfs_iskernelmount(mount_t);
#endif'''.lstrip())
    old = """/* check entitlement */
	if (!IOCurrentTaskHasEntitlement(BINDFS_ENTITLEMENT)) {
		return EPERM;
	}"""
    new = """/* Ordinary mounts still require the original entitlement. Only the
	 * kernel's explicitly passed immutable source pointers are accepted here. */
	const char *x1_source = NULL;
#if CONFIG_UNION_MOUNTS
	if (vfs_iskernelmount(mp) && (vfs_flags(mp) & (MNT_RDONLY | MNT_UNION)) ==
	    (MNT_RDONLY | MNT_UNION)) {
		if (user_data == (user_addr_t)(uintptr_t)x1_bt_type0_lib_source)
			x1_source = x1_bt_type0_lib_source;
		else if (user_data == (user_addr_t)(uintptr_t)x1_bt_type0_bin_source)
			x1_source = x1_bt_type0_bin_source;
	}
#endif
	if (!x1_source && !IOCurrentTaskHasEntitlement(BINDFS_ENTITLEMENT)) {
		return EPERM;
	}"""
    s = replace_once(s, old, new)
    s = replace_once(s, "error = copyinstr(user_data, data, MAXPATHLEN - 1, &count);", """if (x1_source) {
		count = strlcpy(data, x1_source, sizeof(data)) + 1;
		error = count > sizeof(data) ? ENAMETOOLONG : 0;
	} else {
		error = copyinstr(user_data, data, MAXPATHLEN - 1, &count);
	}""")
    return s

def main():
    p = argparse.ArgumentParser()
    p.add_argument("xnu", type=Path)
    p.add_argument("--apply", action="store_true")
    a = p.parse_args()
    paths = [a.xnu / x for x in ("bsd/vfs/vfs_syscalls.c", "bsd/miscfs/bindfs/bind_vfsops.c")]
    originals = [x.read_text() for x in paths]
    changed = [patch_vfs(originals[0]), patch_bind(originals[1])]
    for path, old, new in zip(paths, originals, changed):
        print("".join(difflib.unified_diff(old.splitlines(True), new.splitlines(True),
                                          fromfile=str(path), tofile=str(path)+".type0")))
    if a.apply:
        suffix = ".before-83gh-type0-" + str(time.time_ns())
        for path in paths:
            shutil.copy2(path, str(path)+suffix)
        for path, new in zip(paths, changed):
            path.write_text(new)
        print("SOURCE PREPARED; backup suffix:", suffix)
    else:
        print("DRY RUN ONLY; no files changed")
    print("No KC built, no boot media modified. Requires CONFIG_UNION_MOUNTS.")
if __name__ == "__main__":
    main()
