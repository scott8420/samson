# notify_mock.py -- a stand-in GNOME notification server on the session bus.
# s009: records each freedesktop Notify call to $1. s010: also serves GNOME's
# app route (org.gtk.Notifications.AddNotification), which samsond tries
# first; `--fdo-only` leaves it out so the fallback can be tested.
import sys
import dbus, dbus.service, dbus.mainloop.glib
from gi.repository import GLib
dbus.mainloop.glib.DBusGMainLoop(set_as_default=True)
out = sys.argv[1]
class Fdo(dbus.service.Object):
    @dbus.service.method("org.freedesktop.Notifications", in_signature="susssasa{sv}i", out_signature="u")
    def Notify(self, app, rid, icon, summ, body, actions, hints, t):
        open(out, "a").write(f"fdo|{app}|{summ}|{body}|{dict(hints)}\n"); return 7
class Gtk(dbus.service.Object):
    @dbus.service.method("org.gtk.Notifications", in_signature="ssa{sv}", out_signature="")
    def AddNotification(self, app_id, nid, n):
        open(out, "a").write(f"gtk|{app_id}|{nid}|{n.get('title','')}|{n.get('body','')}\n")
bus = dbus.SessionBus()
names = [dbus.service.BusName("org.freedesktop.Notifications", bus)]
Fdo(bus, "/org/freedesktop/Notifications")
if "--fdo-only" not in sys.argv:
    names.append(dbus.service.BusName("org.gtk.Notifications", bus))
    Gtk(bus, "/org/gtk/Notifications")
GLib.MainLoop().run()
