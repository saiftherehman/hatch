// Hatch top bar button, GNOME 3.32 to 44 (RHEL 8 and 9, Ubuntu 22.04, Debian 12).
// gnome-45-50/ has the same button for GNOME 45 to 50. Written for gjs 1.56 (GNOME 3.32):
// no ?. or ?? and no ES modules. GNOME 40 to 44 load extensions the same way.
const {Clutter, Gio, GLib, Shell, St} = imports.gi;
const ByteArray = imports.byteArray;
const Main = imports.ui.main;
const PanelMenu = imports.ui.panelMenu;
const PopupMenu = imports.ui.popupMenu;
const Me = imports.misc.extensionUtils.getCurrentExtension();

const APP_ID = 'local.Hatch.desktop';
const STATUS_FILE = GLib.build_filenamev([GLib.get_user_runtime_dir(), 'hatch.status']);
const LAST_UPLOAD = GLib.build_filenamev([GLib.get_user_config_dir(), 'hatch', 'last_uploaded.txt']);
const SHOW_RESULT_S = 12;           // how long done / failed stays visible
const COLORS = {busy: '#62a0ea', ok: '#57e389', failed: '#ff7b63'};

function readText(path) {
    try {
        const [ok, bytes] = GLib.file_get_contents(path);
        return ok ? ByteArray.toString(bytes) : null;
    } catch (e) {
        return null;
    }
}

function clock(s) {
    s = Math.max(0, Math.floor(s));
    return `${Math.floor(s / 60)}:${String(s % 60).padStart(2, '0')}`;
}

class HatchButton {
    constructor() {
        this._btn = new PanelMenu.Button(0.0, 'Hatch', false);
        const box = new St.BoxLayout({style_class: 'panel-status-menu-box'});
        box.add_child(new St.Icon({
            gicon: Gio.icon_new_for_string(`${Me.path}/hatch-symbolic.svg`),
            style_class: 'system-status-icon',
        }));
        this._label = new St.Label({y_align: Clutter.ActorAlign.CENTER, visible: false});
        box.add_child(this._label);
        (this._btn.actor || this._btn).add_child(box);

        const add = (text, fn) => {
            const item = new PopupMenu.PopupMenuItem(text);
            item.connect('activate', fn);
            this._btn.menu.addMenuItem(item);
        };
        add('Open Hatch', () => {
            const app = this._app();
            if (app)
                app.activate();
        });
        add('Manual mode (terminal)', () => {
            const app = this._app();
            if (app)
                app.get_app_info().launch_action('manual', global.create_app_launch_context(0, -1));
        });
        add('Copy last uploaded path', () => this._copyLast());
        Main.panel.addToStatusArea(Me.uuid, this._btn);

        this._tick = null;
        this._monitor = Gio.File.new_for_path(STATUS_FILE).monitor_file(Gio.FileMonitorFlags.NONE, null);
        this._monitor.connect('changed', () => this._refresh());
        this._refresh();
    }

    destroy() {
        this._stopTick();
        this._monitor.cancel();
        this._btn.destroy();
    }

    _app() {
        const app = Shell.AppSystem.get_default().lookup_app(APP_ID);
        if (!app)
            Main.notify('Hatch', 'Hatch is not installed for this user. Run install.sh in its folder.');
        return app;
    }

    _copyLast() {
        const text = (readText(LAST_UPLOAD) || '').trim();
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
            st = JSON.parse(readText(STATUS_FILE) || 'null');
        } catch (e) {}
        const now = Date.now() / 1000;
        const state = st ? st.state : null;
        let text = null;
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
        if (this._tick)
            return;
        this._tick = GLib.timeout_add_seconds(GLib.PRIORITY_DEFAULT, 1, () => {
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

let button = null;

function init() {}

function enable() {
    button = new HatchButton();
}

function disable() {
    button.destroy();
    button = null;
}
