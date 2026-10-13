#!/usr/bin/env python3
# udisks_mock.py -- a small stand-in for udisksd, for the sandbox (no
# device-mapper, no udisks). It speaks the same D-Bus methods and properties
# Samson uses, with the same signatures, so a wrong GVariant shape fails
# here and not on Scott's machine. It is NOT a disk: "unlock" checks the
# key with the real cryptsetup (--test-passphrase) and "mount" makes a
# folder. Run on a private bus given as DBUS_SYSTEM_BUS_ADDRESS.
#
#   udisks_mock.py MEDIA_DIR LOG
#
# A file named .busy inside a "mounted" folder makes Unmount fail with
# DeviceBusy, like a shell sitting in it.

import os
import subprocess
import sys

import dbus
import dbus.mainloop.glib
import dbus.service
from gi.repository import GLib

BUS = "org.freedesktop.UDisks2"
ROOT = "/org/freedesktop/UDisks2"
P = "org.freedesktop.UDisks2."
media, logpath = sys.argv[1], sys.argv[2]
PROBE_MS = int(os.environ.get("MOCK_PROBE_MS", "600"))
log = open(logpath, "a", buffering=1)


class Err(dbus.DBusException):
    def __init__(self, name, msg):
        super().__init__(msg)
        self._dbus_error_name = "org.freedesktop.UDisks2.Error." + name


def ay(s):
    return dbus.Array([dbus.Byte(b) for b in s.encode() + b"\0"], signature="y")


class Dev(dbus.service.Object):
    """One block device: a loop (backing file) or a cleartext (dm) device."""

    def __init__(self, mgr, path, props):
        super().__init__(mgr.conn, path)
        self.mgr, self.path, self.props = mgr, path, props

    # -- Loop
    @dbus.service.method(P + "Loop", in_signature="ba{sv}", out_signature="")
    def SetAutoclear(self, value, opts):
        log.write("SetAutoclear %s\n" % bool(value))
        # Like the real kernel (s007, proven on Scott's Fedora): autoclear on
        # a loop nothing holds open detaches it at once.
        if value and not self.mgr.clear_of(self.path):
            self.props[P + "Loop"]["BackingFile"] = ay("")
            self.props.pop(P + "Encrypted", None)
            self.props["file"] = ""
            return
        self.props[P + "Loop"]["Autoclear"] = dbus.Boolean(value)

    @dbus.service.method(P + "Loop", in_signature="a{sv}", out_signature="")
    def Delete(self, opts):
        log.write("Loop.Delete\n")
        if self.mgr.clear_of(self.path):
            raise Err("DeviceBusy", "loop is in use")
        self.mgr.drop(self)

    # -- Encrypted
    @dbus.service.method(P + "Encrypted", in_signature="sa{sv}", out_signature="o")
    def Unlock(self, passphrase, opts):
        if P + "Encrypted" not in self.props:
            raise dbus.DBusException("No such interface \u201corg.freedesktop.UDisks2.Encrypted\u201d on object at path " + self.path,
                                     name="org.freedesktop.DBus.Error.UnknownMethod")
        key = bytes(opts.get("keyfile_contents", b""))
        log.write("Unlock keyfile_contents=%d bytes passphrase=%d chars\n" % (len(key), len(passphrase)))
        if self.mgr.clear_of(self.path):
            raise Err("AlreadyUnlocked", "already unlocked")
        backing = self.props["file"]
        r = subprocess.run(["cryptsetup", "open", "--test-passphrase", "--key-file=-", backing],
                           input=key, capture_output=True)
        if r.returncode != 0:
            raise Err("Failed", "Error unlocking: Failed to activate device: Operation not permitted")
        size = os.path.getsize(backing) - 16 * 1024 * 1024
        n = self.mgr.next_dm()
        path = ROOT + "/block_devices/dm_2d%d" % n
        d = Dev(self.mgr, path, {
            P + "Block": {"CryptoBackingDevice": dbus.ObjectPath(self.path),
                          "PreferredDevice": ay("/dev/dm-%d" % n), "Size": dbus.UInt64(size),
                          "IdLabel": ""},
            "file": backing,
        })
        # A filesystem made earlier "survives" lock / unlock, keyed by file.
        fsinfo = self.mgr.formatted.get(backing)
        if fsinfo:
            d.props[P + "Block"]["IdLabel"] = fsinfo["label"]
            d.props[P + "Filesystem"] = {"MountPoints": dbus.Array([], signature="ay"),
                                         "Size": dbus.UInt64(fsinfo["size"])}
            # Like GNOME's gvfs (s007, Scott's Fedora): a newly unlocked disk
            # with a filesystem is mounted by the desktop before Samson asks.
            if os.environ.get("MOCK_AUTOMOUNT") or os.path.exists(os.path.join(media, ".automount")):
                where = os.path.join(media, fsinfo["label"] or "disk")
                os.makedirs(where, exist_ok=True)
                d.props[P + "Filesystem"]["MountPoints"] = dbus.Array([ay(where)], signature="ay")
                log.write("automount -> %s\n" % where)
        d.props["unlocked_at"] = GLib.get_monotonic_time()
        self.mgr.add(d)
        return dbus.ObjectPath(path)

    @dbus.service.method(P + "Encrypted", in_signature="a{sv}", out_signature="")
    def Lock(self, opts):
        log.write("Encrypted.Lock\n")
        c = self.mgr.clear_of(self.path)
        if not c:
            raise Err("NotUnlocked", "not unlocked")
        if c.props.get(P + "Filesystem", {}).get("MountPoints"):
            raise Err("DeviceBusy", "mounted")
        self.mgr.drop(c)
        if self.props[P + "Loop"].get("Autoclear"):
            self.mgr.drop(self)

    # -- Block
    @dbus.service.method(P + "Block", in_signature="sa{sv}", out_signature="")
    def Format(self, fstype, opts):
        label = str(opts.get("label", ""))
        log.write("Format %s label=%s take-ownership=%s\n" % (fstype, label, bool(opts.get("take-ownership"))))
        if fstype != "ext4":
            raise Err("Failed", "mock only knows ext4")
        size = int(self.props[P + "Block"]["Size"])
        self.mgr.formatted[self.props["file"]] = {"label": label, "size": size - 8 * 1024 * 1024}
        self.props[P + "Block"]["IdLabel"] = label
        self.props[P + "Filesystem"] = {"MountPoints": dbus.Array([], signature="ay"),
                                        "Size": dbus.UInt64(size - 8 * 1024 * 1024)}

    # -- Filesystem
    @dbus.service.method(P + "Filesystem", in_signature="a{sv}", out_signature="s")
    def Mount(self, opts):
        # Like udisks on Scott's Fedora (s007): for a moment after Unlock the
        # disk is not yet "unlocked by this user"; a quiet Mount is refused.
        if os.path.exists(os.path.join(media, ".slowauth")) and \
                GLib.get_monotonic_time() - self.props.get("unlocked_at", 0) < 700000:
            log.write("Mount refused (not yet the user's)\n")
            raise Err("NotAuthorizedCanObtain", "Not authorized to perform operation")
        if P + "Filesystem" not in self.props:
            raise Err("NotSupported", "no filesystem")
        if self.props[P + "Filesystem"]["MountPoints"]:
            cur = bytes(self.props[P + "Filesystem"]["MountPoints"][0]).rstrip(b"\0").decode()
            raise Err("AlreadyMounted", "Device %s is already mounted at `%s'." % ("/dev/dm-x", cur))
        label = str(self.props[P + "Block"]["IdLabel"]) or "disk"
        where = os.path.join(media, label)
        os.makedirs(where, exist_ok=True)
        self.props[P + "Filesystem"]["MountPoints"] = dbus.Array([ay(where)], signature="ay")
        log.write("Mount -> %s\n" % where)
        return where

    @dbus.service.method(P + "Filesystem", in_signature="a{sv}", out_signature="")
    def Unmount(self, opts):
        mps = self.props[P + "Filesystem"]["MountPoints"]
        if not mps:
            raise Err("NotMounted", "not mounted")
        where = bytes(mps[0]).rstrip(b"\0").decode()
        if os.path.exists(os.path.join(where, ".busy")):
            raise Err("DeviceBusy", "Error unmounting %s: target is busy" % where)
        self.props[P + "Filesystem"]["MountPoints"] = dbus.Array([], signature="ay")
        log.write("Unmount\n")

    @dbus.service.method(P + "Filesystem", in_signature="ta{sv}", out_signature="")
    def Resize(self, size, opts):
        log.write("Resize %d\n" % size)
        block = int(self.props[P + "Block"]["Size"])
        self.props[P + "Filesystem"]["Size"] = dbus.UInt64(block - 8 * 1024 * 1024)
        self.mgr.formatted[self.props["file"]]["size"] = block - 8 * 1024 * 1024

    def managed(self):
        return {k: v for k, v in self.props.items() if k not in ("file", "unlocked_at")}


class Manager(dbus.service.Object):
    def __init__(self, conn):
        super().__init__(conn, ROOT + "/Manager")
        self.conn = conn
        self.devs = {}
        self.formatted = {}
        self.loops = 0
        self.dms = 0
        Root(conn, self)

    def next_dm(self):
        self.dms += 1
        return self.dms

    def add(self, d):
        self.devs[d.path] = d

    def drop(self, d):
        self.devs.pop(d.path, None)
        d.remove_from_connection()

    def clear_of(self, loop_path):
        for d in self.devs.values():
            if str(d.props.get(P + "Block", {}).get("CryptoBackingDevice", "")) == loop_path:
                return d
        return None

    @dbus.service.method(P + "Manager", in_signature="ha{sv}", out_signature="o")
    def LoopSetup(self, fd, opts):
        f = fd.take()
        backing = os.readlink("/proc/self/fd/%d" % f)
        os.close(f)
        log.write("LoopSetup %s\n" % os.path.basename(backing))
        n = self.loops
        self.loops += 1
        path = ROOT + "/block_devices/loop%d" % n
        self.add(Dev(self, path, {
            P + "Block": {"CryptoBackingDevice": dbus.ObjectPath("/"), "PreferredDevice": ay("/dev/loop%d" % n),
                          "Size": dbus.UInt64(os.path.getsize(backing)), "IdLabel": ""},
            P + "Loop": {"BackingFile": ay(backing), "Autoclear": dbus.Boolean(False)},
            "file": backing,
        }))
        # Like real udisks: LoopSetup returns before the new disk is probed
        # (udev + blkid). The Encrypted interface turns up a moment later.
        # (s007: Scott's Fedora hit "No such interface ...Encrypted".)
        def probed():
            d = self.devs.get(path)
            if d:
                d.props[P + "Encrypted"] = {}
                d.props[P + "Block"]["IdType"] = "crypto_LUKS"
            return False
        GLib.timeout_add(PROBE_MS, probed)
        return dbus.ObjectPath(path)


class Root(dbus.service.Object):
    def __init__(self, conn, mgr):
        super().__init__(conn, ROOT)
        self.mgr = mgr

    @dbus.service.method("org.freedesktop.DBus.ObjectManager", in_signature="", out_signature="a{oa{sa{sv}}}")
    def GetManagedObjects(self):
        out = {dbus.ObjectPath(ROOT + "/Manager"): {P + "Manager": {"Version": "2.10.1-mock"}}}
        for p, d in self.mgr.devs.items():
            out[dbus.ObjectPath(p)] = {k: dbus.Dictionary(v, signature="sv") for k, v in d.managed().items()}
        return out


dbus.mainloop.glib.DBusGMainLoop(set_as_default=True)
conn = dbus.bus.BusConnection(os.environ["DBUS_SYSTEM_BUS_ADDRESS"])
name = dbus.service.BusName(BUS, conn)
Manager(conn)
log.write("ready\n")
GLib.MainLoop().run()
