// Hatch top bar button, GNOME 45 to 50. gnome-3.32-44/ has the same button for GNOME 3.32 to 44.
import Clutter from 'gi://Clutter';
import Gio from 'gi://Gio';
import GLib from 'gi://GLib';
import Shell from 'gi://Shell';
import St from 'gi://St';

import {Extension} from 'resource:///org/gnome/shell/extensions/extension.js';
import * as Main from 'resource:///org/gnome/shell/ui/main.js';
import * as PanelMenu from 'resource:///org/gnome/shell/ui/panelMenu.js';
import * as PopupMenu from 'resource:///org/gnome/shell/ui/popupMenu.js';

const APP_ID = 'local.Hatch.desktop';
const STATUS_FILE = GLib.build_filenamev([GLib.get_user_runtime_dir(), 'hatch.status']);
const LAST_UPLOAD = GLib.build_filenamev([GLib.get_user_config_dir(), 'hatch', 'last_uploaded.txt']);
const SHOW_RESULT_S = 12;           // how long done / failed stays visible
const COLORS = {busy: '#62a0ea', ok: '#57e389', failed: '#ff7b63'};

function readText(path) {
    try {
        const [ok, bytes] = GLib.file_get_contents(path);
        return ok ? new TextDecoder().decode(bytes) : null;
    } catch (e) {
        return null;
    }
}

function clock(s) {
    s = Math.max(0, Math.floor(s));
    return `${Math.floor(s / 60)}:${String(s % 60).padStart(2, '0')}`;
}

export default class HatchExtension extends Extension {
    enable() {
        this._btn = new PanelMenu.Button(0.0, 'Hatch', false);
        const box = new St.BoxLayout({style_class: 'panel-status-menu-box'});
        box.add_child(new St.Icon({
            gicon: Gio.icon_new_for_string(`${this.path}/hatch-symbolic.svg`),
            style_class: 'system-status-icon',
        }));
        this._label = new St.Label({y_align: Clutter.ActorAlign.CENTER, visible: false});
        box.add_child(this._label);
        this._btn.add_child(box);

        const add = (text, fn) => {
            const item = new PopupMenu.PopupMenuItem(text);
            item.connect('activate', fn);
            this._btn.menu.addMenuItem(item);
        };
        add('Open Hatch', () => this._app()?.activate());
        add('Manual mode (terminal)', () => this._app()?.get_app_info()
            .launch_action('manual', global.create_app_launch_context(0, -1)));
        add('Copy last uploaded path', () => this._copyLast());
        Main.panel.addToStatusArea(this.uuid, this._btn);

        this._monitor = Gio.File.new_for_path(STATUS_FILE).monitor_file(Gio.FileMonitorFlags.NONE, null);
        this._monitor.connect('changed', () => this._refresh());
        this._refresh();
    }

    disable() {
        this._stopTick();
        this._monitor.cancel();
        this._monitor = null;
        this._btn.destroy();
        this._btn = this._label = null;
    }

    _app() {
        const app = Shell.AppSystem.get_default().lookup_app(APP_ID);
        if (!app)
            Main.notify('Hatch', 'Hatch is not installed for this user. Run install.sh in its folder.');
        return app;
    }

    _copyLast() {
        const text = readText(LAST_UPLOAD)?.trim();
        if (!text) {
            Main.notify('Hatch', 'Nothing uploaded yet.');
            return;
        }
        St.Clipboard.get_default().set_text(St.ClipboardType.CLIPBOARD, text);
        Main.notify('Hatch', `Copied: ${text.split('\n')[0]}`);
    }

    // Shows the state written by Hatch: arrow and elapsed time while busy, then done / failed.
    _refresh() {
        let st = null;
        try {
            st = JSON.parse(readText(STATUS_FILE) ?? 'null');
        } catch (e) {}
        const now = Date.now() / 1000;
        let text = null, state = st?.state;
        if (state === 'busy' && GLib.file_test(`/proc/${st.pid}`, GLib.FileTest.EXISTS))
            text = `${st.kind === 'up' ? '↑' : '↓'} ${clock(now - st.start)}`;
        else if ((state === 'ok' || state === 'failed') && now - st.end < SHOW_RESULT_S)
            text = state === 'ok' ? '✓' : '✗';
        this._label.visible = text !== null;
        if (text) {
            this._label.text = text;
            this._label.style = `color: ${COLORS[state]}; margin-left: 4px;`;
            this._startTick();
        } else {
            this._stopTick();
        }
    }

    _startTick() {
        this._tick ??= GLib.timeout_add_seconds(GLib.PRIORITY_DEFAULT, 1, () => {
            this._refresh();
            return GLib.SOURCE_CONTINUE;
        });
    }

    _stopTick() {
        if (this._tick)
            GLib.source_remove(this._tick);
        this._tick = null;
    }
}
