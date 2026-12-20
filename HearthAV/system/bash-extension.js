// SPDX-License-Identifier: GPL-2.0-only
// Packaged by bash_gnome.py with imports for the installed Shell version.
const PREVIEW = false;
const HOME = GLib.get_home_dir();
const APP = PREVIEW ? HOME + '/.local/share/hearthav-desktop' : '/usr/lib/hearthav';
const SETTINGS = HOME + '/.local/state/' + (PREVIEW ? 'hearthav-desktop' : 'hearthav') + '/preferences.json';
const CLIPBOARD = St.ClipboardType.CLIPBOARD;
const TYPE = Meta.SelectionType.SELECTION_CLIPBOARD;

class InspectorExtension {
    enable() {
        // Recent Mutter versions dropped the compositor query. The helper
        // also checks its actual GTK backend before starting the bridge.
        const wayland = typeof Meta.is_wayland_compositor === 'function'
            ? Meta.is_wayland_compositor()
            : GLib.getenv('XDG_SESSION_TYPE') === 'wayland';
        if (!wayland)
            return;
        this._settings = Gio.File.new_for_path(SETTINGS).monitor_file(Gio.FileMonitorFlags.NONE, null);
        this._settings.connect('changed', () => this._start());
        this._start();
    }

    disable() {
        this._settings?.cancel();
        this._settings = null;
        this._stop();
    }

    _installation() {
        try {
            const info = Gio.File.new_for_path(APP).query_info(
                'id::file', Gio.FileQueryInfoFlags.NOFOLLOW_SYMLINKS, null);
            return info.get_attribute_string('id::file');
        } catch (_) {
            return null;
        }
    }

    _start() {
        if (this._child || !GLib.file_test(APP + '/bash_inspector.py', GLib.FileTest.IS_REGULAR))
            return;
        // The unprivileged helper verifies the saved opt-in and session lock
        // before sending "ready". No clipboard access until that handshake.
        const flags = Gio.SubprocessFlags.STDIN_PIPE | Gio.SubprocessFlags.STDOUT_PIPE;
        this._appId = this._installation();
        const child = Gio.Subprocess.new(['/usr/bin/python3', '-IB', APP + '/bash_inspector.py', '--gnome'], flags);
        this._child = child;
        this._serial = 0;
        this._input = new Gio.DataInputStream({base_stream: child.get_stdout_pipe()});
        this._output = child.get_stdin_pipe();
        this._receive(child);
    }

    _stop() {
        if (this._handler)
            this._selection.disconnect(this._handler);
        if (this._map)
            global.window_manager.disconnect(this._map);
        if (this._focus)
            GLib.source_remove(this._focus);
        this._focus = null;
        this._handler = this._map = this._previous = null;
        this._transfer?.cancel();
        this._transfer = this._writing = this._queued = null;
        this._sending = false;
        this._child?.force_exit();
        this._child = this._input = this._output = null;
    }

    _place(window) {
        if (!window || window.get_pid() !== Number(this._child.get_identifier()))
            return;
        // GTK maps tooltips and other popups from this same process.
        // Their size and position belong to the toolkit.
        const type = window.get_window_type();
        if (type !== Meta.WindowType.NORMAL && type !== Meta.WindowType.UTILITY)
            return;
        // A Wayland toplevel cannot position itself. Keep the review at
        // the work area's right edge as its contents expand.
        const place = () => {
            const area = window.get_work_area_current_monitor();
            const rect = window.get_frame_rect();
            const x = area.x + Math.max(0, area.width - rect.width);
            if (rect.x !== x || rect.y !== area.y || rect.height !== area.height)
                window.move_resize_frame(false, x, area.y, rect.width, area.height);
        };
        window.make_above();
        place();
        const resize = window.connect('size-changed', place);
        window.connect('unmanaged', () => window.disconnect(resize));
        const previous = this._previous;
        this._previous = null;
        // Mutter may activate a new toplevel after map despite focus_on_map
        // being false. Only return focus if it actually went to this drawer.
        if (previous && !this._focus) {
            this._focus = GLib.idle_add(GLib.PRIORITY_DEFAULT_IDLE, () => {
                this._focus = null;
                if (window.has_focus() && previous.get_workspace() === window.get_workspace()
                    && previous.showing_on_its_workspace())
                    previous.focus(global.get_current_time());
                return GLib.SOURCE_REMOVE;
            });
        }
    }

    _receive(child) {
        this._input.read_line_async(GLib.PRIORITY_DEFAULT, null, (stream, result) => {
            if (this._child !== child)
                return;
            try {
                const [line] = stream.read_line_finish_utf8(result);
                if (line === null) {
                    // Only retry for a replacement app. A normal opt-out or
                    // unavailable clipboard must not cause a restart loop.
                    const current = this._installation();
                    const upgraded = current && this._appId && this._appId !== current;
                    this._stop();
                    if (upgraded && this._settings)
                        this._start();
                    return;
                }
                const [op, arg, data] = JSON.parse(line);
                if (op === 'ready' && !this._handler) {
                    this._private = arg;
                    this._limit = data;
                    this._clipboard = St.Clipboard.get_default();
                    this._selection = global.display.get_selection();
                    this._handler = this._selection.connect('owner-changed', (_, type) => {
                        if (type === TYPE)
                            this._changed();
                    });
                    this._map = global.window_manager.connect('map', (_, actor) => this._place(actor.meta_window));
                    this._send([0, null]);
                } else if (op === 'write' && arg === this._serial) {
                    this._writing = data;
                    if (data === '')
                        this._previous = global.display.focus_window;
                    this._clipboard.set_text(CLIPBOARD, data);
                }
                this._receive(child);
            } catch (_) {
                this._stop();
            }
        });
    }

    _send(message) {
        // Bound backpressure to the latest selection, including large pastes.
        if (this._sending) {
            this._queued = message;
            return;
        }
        const child = this._child;
        this._sending = true;
        const bytes = new TextEncoder().encode(JSON.stringify(message) + '\n');
        this._output.write_all_async(bytes, GLib.PRIORITY_DEFAULT, null, (stream, result) => {
            if (this._child !== child)
                return;
            try {
                stream.write_all_finish(result);
            } catch (_) {
                return this._stop();
            }
            this._sending = false;
            const next = this._queued;
            this._queued = null;
            if (next)
                this._send(next);
        });
    }

    _changed() {
        const serial = ++this._serial;
        const writing = this._writing;
        this._writing = null;
        this._transfer?.cancel();
        if (typeof writing !== 'string')
            this._send([serial, null]); // revoke any pending decision immediately
        const types = this._clipboard.get_mimetypes(CLIPBOARD) || [];
        const mime = types.find(t => /^(text\/plain(;charset=utf-8)?|UTF8_STRING)$/i.test(t));
        if (!mime || types.some(t => this._private.includes(t.toLowerCase()))) {
            if (typeof writing === 'string')
                this._send([serial, null, true]);
            return;
        }
        const output = Gio.MemoryOutputStream.new_resizable();
        const cancel = new Gio.Cancellable();
        this._transfer = cancel;
        this._selection.transfer_async(TYPE, mime, this._limit + 1, output, cancel, (selection, result) => {
            if (cancel.is_cancelled() || this._serial !== serial)
                return;
            let value = null;
            try {
                selection.transfer_finish(result);
                output.close(null);
                if (output.get_data_size() <= this._limit) {
                    const bytes = output.steal_as_bytes().get_data();
                    value = bytes ? new TextDecoder('utf-8', {fatal: true}).decode(bytes) : '';
                    if (value.includes('\0'))
                        value = null;
                }
            } catch (_) {
                value = null;
            }
            this._send([serial, value, typeof writing === 'string' && (value === writing || value === null)]);
        });
    }
}
