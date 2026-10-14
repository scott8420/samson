# tile_shell_mock.py -- stand-ins for samsond's tile interface and the Samson
# app's org.freedesktop.Application, for tests/gui_tile_shell.sh (s011, M7).
# Logs each call to $1. Two containers: Taxes (open) and Photos (locked, the
# default). LockAll locks Taxes and says so with PropertiesChanged.
import sys
import dbus, dbus.service, dbus.mainloop.glib
from gi.repository import GLib
dbus.mainloop.glib.DBusGMainLoop(set_as_default=True)
out = sys.argv[1]
IF = "io.github.example.Samson.Daemon1"
def log(s): open(out, "a").write(s + "\n")

class Daemon(dbus.service.Object):
    def __init__(self, bus):
        super().__init__(bus, "/io/github/example/Samson/Daemon")
        self.boxes = [("/home/user/Taxes.samson", "Taxes", "open", "/run/media/user/Taxes", False),
                      ("/home/user/Photos.samson", "Photos", "locked", "", True)]
    def props(self):
        return {"KeysReady": dbus.Boolean(True), "KeysNote": "", "HotWaiting": dbus.UInt32(2),
                "Sealing": dbus.Boolean(False), "LastSeal": "3 files at 18:40",
                "Containers": dbus.Array([dbus.Struct(b) for b in self.boxes], signature="(ssssb)"),
                "AnyOpen": dbus.Boolean(any(b[2] == "open" for b in self.boxes))}
    @dbus.service.method(dbus.PROPERTIES_IFACE, in_signature="ss", out_signature="v")
    def Get(self, i, n): return self.props()[n]
    @dbus.service.method(dbus.PROPERTIES_IFACE, in_signature="s", out_signature="a{sv}")
    def GetAll(self, i): return self.props()
    @dbus.service.signal(dbus.PROPERTIES_IFACE, signature="sa{sv}as")
    def PropertiesChanged(self, i, ch, inv): pass
    def lock(self, f):
        self.boxes = [(a, b, "locked" if a == f else c, "" if a == f else d, e) for (a, b, c, d, e) in self.boxes]
    @dbus.service.method(IF, in_signature="s")
    def Lock(self, f):
        log("Lock " + f); self.lock(f); self.changed()
    @dbus.service.method(IF, out_signature="as")
    def LockAll(self):
        log("LockAll")
        for b in list(self.boxes): self.lock(b[0])
        self.changed(); return dbus.Array([], signature="s")
    @dbus.service.method(IF)
    def Refresh(self): log("Refresh")
    def changed(self):
        p = self.props()
        self.PropertiesChanged(IF, {"Containers": p["Containers"], "AnyOpen": p["AnyOpen"]}, dbus.Array([], signature="s"))

class App(dbus.service.Object):
    @dbus.service.method("org.freedesktop.Application", in_signature="sava{sv}")
    def ActivateAction(self, name, params, platform):
        log("ActivateAction " + name + " " + " ".join(str(p) for p in params) + (" token" if "activation-token" in platform else ""))
    @dbus.service.method("org.freedesktop.Application", in_signature="a{sv}")
    def Activate(self, platform): log("Activate")

bus = dbus.SessionBus()
names = [dbus.service.BusName("io.github.example.Samson.Daemon", bus), dbus.service.BusName("io.github.example.Samson", bus)]
Daemon(bus); App(bus, "/io/github/example/Samson")
log("ready")
GLib.MainLoop().run()
