
# ---- the IDA window ------------------------------------------------------------------------------------------------
# hydralysis.exe installs worker.py and this part together as one IDA plugin (ida action=install). With a database open in the
# window, the plugin listens on a loopback port and names it, with a one-time token, in <database>.hydralysis. Hydralysis then
# asks this IDA instead of starting its own, which the open database would refuse. Requests run on IDA's main thread; the
# database stays the window's: Hydralysis neither saves nor closes it.
import secrets
import threading

import ida_kernwin

PLUGIN_RELEASE = "@RELEASE@"


def on_main(work):
    box = {}

    def run():
        try:
            box["value"] = work()
        except BaseException as error:
            box["error"] = error
        return 0

    ida_kernwin.execute_sync(run, ida_kernwin.MFF_WRITE)
    if "error" in box:
        raise box["error"]
    return box["value"]


def window_answer(request):
    method = request.get("method")
    if method == "close_database":
        return {"id": request["id"], "ok": True, "result": {"closed": True, "window": True}}
    if method == "save_database":
        # the window's user decides when the database is saved
        return {"id": request["id"], "ok": True, "result": {"saved": False, "window": True}}

    def work():
        State.analysed = State.analysed or ida_auto.auto_is_ok()
        return answer(request)

    return on_main(work)


def talk(link, token):
    with contextlib.closing(link), contextlib.suppress(OSError, ValueError):
        lines = link.makefile("rb")
        if lines.readline().strip() != token.encode():
            return
        for line in lines:
            request = json.loads(line)
            link.sendall(json.dumps(window_answer(request)).encode() + b"\n")
            if request.get("method") == "close_database":
                return


class Window:
    def __init__(self):
        self.listener = socket.create_server(("127.0.0.1", 0))
        self.token = secrets.token_hex(32)
        self.path = ida_loader.get_path(ida_loader.PATH_TYPE_IDB) + ".hydralysis"
        self.hooks = Journal()
        self.hooks.hook()
        State.window = True
        State.revision = time.time_ns()
        load_journal()
        threading.Thread(target=self.serve, daemon=True).start()
        with open(self.path, "w", encoding="utf-8") as named:
            json.dump({"pid": os.getpid(), "port": self.listener.getsockname()[1], "token": self.token, "release": PLUGIN_RELEASE}, named)

    def serve(self):
        with contextlib.suppress(OSError):
            while True:
                link, _ = self.listener.accept()
                threading.Thread(target=talk, args=(link, self.token), daemon=True).start()

    def close(self):
        self.hooks.unhook()
        with contextlib.suppress(OSError):
            self.listener.close()
        with contextlib.suppress(OSError):
            os.remove(self.path)


class HydralysisPlugin(ida_idaapi.plugin_t):
    # loaded with each database and ended when it closes
    flags = ida_idaapi.PLUGIN_PROC | ida_idaapi.PLUGIN_HIDE
    comment = "Lets Hydralysis read and edit the database open in this IDA"
    help = ""
    wanted_name = "Hydralysis"
    wanted_hotkey = ""

    def init(self):
        # an IDA that Hydralysis started itself already answers it (worker.py)
        if os.environ.get("HYDRALYSIS_IDA_WORKER") or not ida_loader.get_path(ida_loader.PATH_TYPE_IDB):
            return ida_idaapi.PLUGIN_SKIP
        self.window = Window()
        return ida_idaapi.PLUGIN_KEEP

    def run(self, arg):
        return 0

    def term(self):
        if getattr(self, "window", None):
            self.window.close()
            self.window = None


def PLUGIN_ENTRY():
    return HydralysisPlugin()
