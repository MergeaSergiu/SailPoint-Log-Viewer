"""Native "Open file" / "Open folder" dialogs (Windows Explorer style) using tkinter.

tkinter ships with the standard Python installer for Windows and macOS. The dialog only
returns the chosen path; the file is then opened read-only like any other source.
"""

import importlib.util
import threading

_lock = threading.Lock()


class PickerUnavailable(Exception):
    pass


def pick(kind, initial_dir=None):
    """kind: 'files' or 'folder'. Returns a list of paths ([] if cancelled)."""
    if importlib.util.find_spec("tkinter") is None:
        raise PickerUnavailable("This Python has no tkinter, so the system file picker can't open. "
                                "Use Browse… or type the path instead.")
    if not _lock.acquire(blocking=False):
        raise PickerUnavailable("A file picker is already open (it may be behind the browser window).")
    result = {"paths": [], "error": None}

    def run():
        try:
            import tkinter
            from tkinter import filedialog
            root = tkinter.Tk()
            root.withdraw()
            root.attributes("-topmost", True)
            root.update()
            opts = {"parent": root}
            if initial_dir:
                opts["initialdir"] = initial_dir
            if kind == "folder":
                p = filedialog.askdirectory(title="Choose a log folder", mustexist=True, **opts)
                result["paths"] = [p] if p else []
            else:
                ps = filedialog.askopenfilenames(
                    title="Choose log files",
                    filetypes=[("Log files", "*.log *.txt *.out *.err *.json *.jsonl *.ndjson *.csv *.gz *.log.*"),
                               ("All files", "*.*")], **opts)
                result["paths"] = list(ps or [])
            root.destroy()
        except Exception as e:  # noqa: BLE001
            result["error"] = str(e)

    try:
        t = threading.Thread(target=run, daemon=True)
        t.start()
        t.join()
    finally:
        _lock.release()
    if result["error"]:
        raise PickerUnavailable("Could not open the file picker: %s" % result["error"])
    return [p.replace("/", "\\") if "\\" in p or (len(p) > 1 and p[1] == ":") else p for p in result["paths"]]
