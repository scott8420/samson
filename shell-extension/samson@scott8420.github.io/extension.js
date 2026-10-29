// Samson -- the GNOME Quick Settings tile (M7, s011). GNOME Shell 46-50, ESM.
//
// Scott's calls (s011): the switch is lit while any container is open and
// switching it off locks them all; switching it on opens the DEFAULT
// container (the star on Samson's Containers page). Opening needs the PIN,
// so it goes to the Samson app (its own PIN dialog) -- never typed here.
// Lock / Lock All go to samsond, no PIN. "Drop Files to Seal…" opens
// Samson's small drop window: the Shell's menus cannot take a file dragged
// from Files, and this menu closes when Files is clicked.
//
//   samsond   io.github.example.Samson.Daemon  /io/github/example/Samson/Daemon
//             (status properties, Lock, LockAll, Refresh -- daemon/Bus.hpp)
//   the app   io.github.example.Samson  org.freedesktop.Application.ActivateAction
//             (open-container(s), drop, containers -- D-Bus activation starts it)

import GObject from 'gi://GObject';
import Gio from 'gi://Gio';
import GLib from 'gi://GLib';
import St from 'gi://St';
import Clutter from 'gi://Clutter';

import {Extension} from 'resource:///org/gnome/shell/extensions/extension.js';
import * as Main from 'resource:///org/gnome/shell/ui/main.js';
import * as PopupMenu from 'resource:///org/gnome/shell/ui/popupMenu.js';
import {QuickMenuToggle, SystemIndicator} from 'resource:///org/gnome/shell/ui/quickSettings.js';

const DAEMON = 'io.github.example.Samson.Daemon';
const DAEMON_PATH = '/io/github/example/Samson/Daemon';
const APP_ID = 'io.github.example.Samson';
const APP_PATH = '/io/github/example/Samson';

const DaemonXml = `
<node>
  <interface name="io.github.example.Samson.Daemon1">
    <property name="KeysReady"  type="b" access="read"/>
    <property name="KeysNote"   type="s" access="read"/>
    <property name="HotWaiting" type="u" access="read"/>
    <property name="Sealing"    type="b" access="read"/>
    <property name="LastSeal"   type="s" access="read"/>
    <property name="Containers" type="a(ssssb)" access="read"/>
    <property name="AnyOpen"    type="b" access="read"/>
    <property name="Passwords"  type="s" access="read"/>
    <method name="Lock"><arg name="file" type="s" direction="in"/></method>
    <method name="LockAll"><arg name="failed" type="as" direction="out"/></method>
    <method name="Refresh"/>
  </interface>
</node>`;
const DaemonProxy = Gio.DBusProxy.makeProxyWrapper(DaemonXml);

const MARK_OK = '✓ ';     // ✓
const MARK_NO = '✗ ';     // ✗
const MARK_DEF = '★ ';    // ★

// Ask the Samson app to do something. D-Bus activation starts it when it is
// not running (tools/install-desktop.sh puts in the .service file). The
// activation token lets the new window come to the front on Wayland.
function appAction(name, param) {
    const platform = {};
    try {
        const info = Gio.DesktopAppInfo.new(`${APP_ID}.desktop`);
        const ctx = global.create_app_launch_context(0, -1);
        const token = info ? ctx.get_startup_notify_id(info, []) : null;
        if (token) {
            platform['activation-token'] = new GLib.Variant('s', token);
            platform['desktop-startup-id'] = new GLib.Variant('s', token);
        }
    } catch (e) {
        // no token: the window still opens, maybe behind
    }
    const args = param === undefined ? [] : [param];
    Gio.DBus.session.call(APP_ID, APP_PATH, 'org.freedesktop.Application', 'ActivateAction',
        new GLib.Variant('(sava{sv})', [name, args, platform]),
        null, Gio.DBusCallFlags.NONE, 20000, null,
        (conn, res) => {
            try {
                conn.call_finish(res);
            } catch (e) {
                // Not installed as a D-Bus service? Start it the plain way.
                console.warn(`Samson tile: ${name}: ${e.message}`);
                try {
                    Gio.DesktopAppInfo.new(`${APP_ID}.desktop`)?.launch([], null);
                } catch (e2) {
                    Main.notifyError('Samson', 'Could not start Samson -- run tools/install-desktop.sh');
                }
            }
        });
}

// One container in the menu: name, status line, and the one button that
// fits (Lock when open, Open… when locked). The row itself does the same.
const ContainerItem = GObject.registerClass(
class ContainerItem extends PopupMenu.PopupBaseMenuItem {
    _init(box, tile) {
        super._init({style_class: 'samson-row'});
        const [file, name, state, mount, isDefault] = box;
        this._file = file;
        this._tile = tile;
        this._open = state === 'open' || state === 'unlocked';

        const icon = new St.Icon({
            icon_name: this._open ? 'drive-harddisk-symbolic' : 'changes-prevent-symbolic',
            style_class: 'popup-menu-icon',
        });
        this.add_child(icon);

        const text = new St.BoxLayout({vertical: true, x_expand: true, y_align: Clutter.ActorAlign.CENTER});
        text.add_child(new St.Label({text: (isDefault ? MARK_DEF : '') + name, style_class: 'samson-row-name'}));
        let sub = state;
        if (state === 'open') sub = MARK_OK + (mount ? `open at ${mount}` : 'open');
        else if (state === 'unlocked') sub = 'unlocked, not mounted';
        else if (state === 'missing') sub = MARK_NO + 'file missing';
        else if (state === 'unknown') sub = 'state unknown (udisks)';
        text.add_child(new St.Label({text: sub, style_class: 'samson-row-sub'}));
        this.add_child(text);

        if (state !== 'missing') {
            const btn = new St.Button({
                label: this._open ? 'Lock' : 'Open…',
                style_class: 'button samson-row-button',
                y_align: Clutter.ActorAlign.CENTER,
            });
            btn.connect('clicked', () => this._act());
            this.add_child(btn);
        } else {
            this.reactive = false;
        }
        this.connect('activate', () => this._act());
    }

    _act() {
        if (this._open) this._tile.lock(this._file);
        else this._tile.openContainer(this._file);
        this._tile.menu.close();
    }
});

const SamsonToggle = GObject.registerClass(
class SamsonToggle extends QuickMenuToggle {
    _init(ext) {
        this._gicon = Gio.icon_new_for_string(`${ext.path}/icons/samson-logo-symbolic.svg`);
        super._init({title: 'Samson', gicon: this._gicon, toggleMode: false});
        this._ext = ext;
        this._proxy = null;
        this._boxes = [];

        this.menu.setHeader(this._gicon, 'Samson', '');

        this._boxSection = new PopupMenu.PopupMenuSection();
        this.menu.addMenuItem(this._boxSection);
        this.menu.addMenuItem(new PopupMenu.PopupSeparatorMenuItem());

        this._keysItem = this._statusItem();
        this._hotItem = this._statusItem();
        this._lastItem = this._statusItem();
        this.menu.addMenuItem(new PopupMenu.PopupSeparatorMenuItem());

        // s020: passwords -- the lease's state; a click opens the Passwords page.
        this._pwItem = this.menu.addAction('Passwords', () => appAction('passwords'), 'dialog-password-symbolic');
        this.menu.addAction('Drop Files to Seal…', () => appAction('drop'), 'document-send-symbolic');
        this._lockAllItem = this.menu.addAction('Lock All', () => this.lockAll(), 'changes-prevent-symbolic');
        this.menu.addAction('Open Samson', () => appAction('containers'), 'drive-multidisk-symbolic');

        this.connect('clicked', () => this._onClicked());
        this.menu.connect('open-state-changed', (m, open) => {
            if (open) this._proxy?.RefreshRemote(() => {});
        });

        new DaemonProxy(Gio.DBus.session, DAEMON, DAEMON_PATH, (proxy, error) => {
            if (error) {
                console.warn(`Samson tile: ${error.message}`);
                this._sync();
                return;
            }
            this._proxy = proxy;
            this._propsId = proxy.connect('g-properties-changed', () => this._sync());
            this._ownerId = proxy.connect('notify::g-name-owner', () => this._sync());
            this._sync();
        }, null, Gio.DBusProxyFlags.NONE);
        this._sync();
    }

    _statusItem() {
        // Reactive but inert: an insensitive item is faded, too dim to read
        // on the dark theme (Scott, s010).
        const item = new PopupMenu.PopupMenuItem('', {activate: false, hover: false, can_focus: false});
        item.label.add_style_class_name('samson-status');
        this.menu.addMenuItem(item);
        return item;
    }

    _up() {
        return this._proxy !== null && this._proxy.g_name_owner !== null;
    }

    _sync() {
        const up = this._up();
        const boxes = up ? (this._proxy.Containers ?? []) : [];
        const anyOpen = up && !!this._proxy.AnyOpen;
        this._boxes = boxes;

        this._boxSection.removeAll();
        for (const b of boxes) this._boxSection.addMenuItem(new ContainerItem(b, this));
        if (up && boxes.length === 0) {
            const none = new PopupMenu.PopupMenuItem('No containers yet -- New Container… in Samson', {reactive: false});
            this._boxSection.addMenuItem(none);
        }

        let subtitle;
        if (!up) {
            subtitle = 'Service off';
            this._keysItem.label.text = MARK_NO + 'samsond is not running (tools/install-desktop.sh starts it)';
            this._hotItem.visible = false;
            this._lastItem.visible = false;
        } else {
            const open = boxes.filter(b => b[2] === 'open' || b[2] === 'unlocked');
            const def = boxes.find(b => b[4]);
            if (open.length === 1) subtitle = `${open[0][1]} open`;
            else if (open.length > 1) subtitle = `${open.length} open`;
            else if (def) subtitle = `${def[1]} locked`;
            else subtitle = 'Locked';

            this._keysItem.label.text = this._proxy.KeysReady
                ? MARK_OK + 'Keys ready to seal'
                : MARK_NO + `Keys not ready: ${this._proxy.KeysNote}`;
            const waiting = this._proxy.HotWaiting ?? 0;
            const sealing = !!this._proxy.Sealing;
            this._hotItem.visible = true;
            this._hotItem.label.text = sealing
                ? 'Hot folder: sealing…'
                : waiting > 0 ? `Hot folder: ${waiting} waiting` : MARK_OK + 'Hot folder: nothing waiting';
            const last = this._proxy.LastSeal ?? '';
            this._lastItem.visible = last !== '';
            this._lastItem.label.text = `Last sealed: ${last}`;
        }
        this.subtitle = subtitle;
        this.menu.setHeader(this._gicon, 'Samson', subtitle);
        const pw = up ? (this._proxy.Passwords ?? '') : '';
        this._pwItem.visible = pw !== '';
        this._pwItem.label.text = pw === 'locked' ? 'Passwords: locked' : `Passwords: unlocked ${pw}`;
        this.checked = anyOpen;
        this._lockAllItem.setSensitive(anyOpen || pw.startsWith('until'));
        this._ext.indicatorVisible(anyOpen);
    }

    _onClicked() {
        if (this.checked) {
            this.lockAll();
            return;
        }
        const def = this._boxes.find(b => b[4]);
        if (def && def[2] !== 'missing') this.openContainer(def[0]);
        else appAction('containers');     // no default: the Containers page, to pick or star one
    }

    openContainer(file) {
        appAction('open-container', new GLib.Variant('s', file));
    }

    lock(file) {
        // samsond notifies in plain words if it will not (a file in use).
        this._proxy?.LockRemote(file, () => {});
    }

    lockAll() {
        this._proxy?.LockAllRemote(() => {});
    }

    destroy() {
        if (this._proxy) {
            if (this._propsId) this._proxy.disconnect(this._propsId);
            if (this._ownerId) this._proxy.disconnect(this._ownerId);
            this._proxy = null;
        }
        super.destroy();
    }
});

const SamsonIndicator = GObject.registerClass(
class SamsonIndicator extends SystemIndicator {
    _init(ext) {
        super._init();
        // Shown in the top bar only while a container is open.
        this._icon = this._addIndicator();
        this._icon.gicon = Gio.icon_new_for_string(`${ext.path}/icons/samson-logo-symbolic.svg`);
        this._icon.visible = false;
    }
});

export default class SamsonExtension extends Extension {
    enable() {
        this._indicator = new SamsonIndicator(this);
        this._toggle = new SamsonToggle(this);
        this._indicator.quickSettingsItems.push(this._toggle);
        Main.panel.statusArea.quickSettings.addExternalIndicator(this._indicator);
    }

    indicatorVisible(v) {
        if (this._indicator) this._indicator._icon.visible = v;
    }

    disable() {
        this._indicator?.quickSettingsItems.forEach(i => i.destroy());
        this._indicator?.destroy();
        this._indicator = null;
        this._toggle = null;
    }
}
