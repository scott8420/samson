# drag_source.py -- a tiny GTK3 window that drags FILE(s) as text/uri-list,
# so tests/gui_tile_app_xvfb.sh can drop real files on the Drop to Seal
# window under Xvfb (s011). Placed at (700, 400), 200x120.
import sys, gi
gi.require_version("Gtk", "3.0")
from gi.repository import Gtk, Gdk, GLib
uris = [GLib.filename_to_uri(p, None) for p in sys.argv[1:]]
w = Gtk.Window(title="drag source")
w.set_default_size(200, 120)
w.move(700, 400)
box = Gtk.EventBox()
box.add(Gtk.Label(label="DRAG ME"))
w.add(box)
box.drag_source_set(Gdk.ModifierType.BUTTON1_MASK, [Gtk.TargetEntry.new("text/uri-list", 0, 0)], Gdk.DragAction.COPY | Gdk.DragAction.MOVE)
def get(widget, ctx, data, info, t):
    data.set_uris(uris)
box.connect("drag-data-get", get)
w.connect("destroy", Gtk.main_quit)
w.show_all()
Gtk.main()
