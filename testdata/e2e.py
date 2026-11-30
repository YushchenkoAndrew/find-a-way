"""pty end-to-end test: drives the real binary against the fakes in testdata/.
Needs root (it drops to uid 65534 so sudo handling is exercised) and setpriv.
Usage: make e2e"""
import subprocess, os, pty, re, select, socket, struct, fcntl, termios, threading, time, sys, shutil, json

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BIN = os.environ.get("FAW_BIN", "/tmp/faw")

STATE = "/tmp/e2e-fw-state"; TICKET = "/tmp/e2e-sudo-ticket"
for f in (STATE, TICKET):
    if os.path.exists(f): os.remove(f)
open(STATE, "w").close(); os.chmod(STATE, 0o666)
for d in ("/tmp/e2e-net", "/tmp/nocfg", "/tmp/e2estate"):
    shutil.rmtree(d, ignore_errors=True)
os.makedirs("/tmp/e2ebin", exist_ok=True); os.makedirs("/tmp/e2e-net"); os.makedirs("/tmp/nocfg/faw"); os.makedirs("/tmp/e2estate")
for d in ("/tmp/e2e-net", "/tmp/e2estate"): os.chmod(d, 0o777)
for f in ("/tmp/e2e-wg.log", "/tmp/e2e-resolv"):
    if os.path.exists(f): os.remove(f)
    open(f, "w").close(); os.chmod(f, 0o666)
for n, t in (("wgnord", "fake-wgnord"), ("resolvconf", "fake-resolvconf"), ("sudo", "fake-sudo")):
    link = "/tmp/e2ebin/" + n
    if os.path.lexists(link): os.remove(link)
    os.symlink(ROOT + "/testdata/" + t, link)
# Config: the primary DNS (.78) is dead at first, the fallback (.77) answers.
open("/tmp/nocfg/faw/config.toml", "w").write('''[vpn]
dns = "127.0.0.78"
dns_fallback = ["127.0.0.77"]
''')

def fake_dns(ip):
    """Answers every A query with 1.2.3.4 on ip:53 (the e2e runs as root)."""
    sk = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sk.bind((ip, 53))
    def run():
        while True:
            try: q, frm = sk.recvfrom(512)
            except OSError: return
            end = 12
            while end < len(q) and q[end] != 0: end += q[end] + 1
            end += 5
            sk.sendto(q[:2] + b"\x81\x80\x00\x01\x00\x01\x00\x00\x00\x00" + q[12:end] +
                      b"\xc0\x0c\x00\x01\x00\x01\x00\x00\x00\x3c\x00\x04\x01\x02\x03\x04", frm)
    threading.Thread(target=run, daemon=True).start()
    return sk
dns_fallback_srv = fake_dns("127.0.0.77")

# a stand-in for vim: records the file, announces itself and reads a line from the terminal
EDITOR = "/tmp/e2e-editor.sh"
for f in ("file", "typed"):
    try: os.remove(f"/tmp/e2e-editor.{f}")
    except FileNotFoundError: pass
open(EDITOR, "w").write("""#!/bin/sh
for f; do :; done
cp "$f" /tmp/e2e-editor.file
echo "EDITOR-RUNNING $(basename "$f")"
read -r line < /dev/tty
echo "$line" > /tmp/e2e-editor.typed
""")
os.chmod(EDITOR, 0o755)
env = {
    "EDITOR": EDITOR, "FAW_SYS_NET_DIR": "/tmp/e2e-net", "FAKE_WG_LOG": "/tmp/e2e-wg.log", "FAKE_RESOLV": "/tmp/e2e-resolv",
    "XDG_STATE_HOME": "/tmp/e2estate", "PATH": "/tmp/e2ebin:/usr/bin:/bin",
    "TERM": "xterm-256color", "HOME": "/tmp", "XDG_CONFIG_HOME": "/tmp/nocfg",
    "FAKE_FW_STATE": STATE, "FAKE_SUDO_TICKET": TICKET,
}
ROWS, COLS = 36, 120
pid, fd = pty.fork()
if pid == 0:
    # CAP_NET_RAW stands in for what the real sudo would give the capture helper.
    os.execvpe("setpriv", ["setpriv", "--reuid=65534", "--regid=65534", "--clear-groups",
        "--inh-caps=+net_raw", "--ambient-caps=+net_raw",
        BIN, "-tool", ROOT + "/testdata/fake-nixos-firewall-tool"], env)
fcntl.ioctl(fd, termios.TIOCSWINSZ, struct.pack("HHHH", ROWS, COLS, 0, 0))

raw = b""
class Term:
    """Just enough of a terminal to replay faw's frames: CUP, SGR, ED."""
    def __init__(s, r, c): s.resize(r, c)
    def resize(s, r, c): s.r, s.c = r, c; s.g = [[" "] * c for _ in range(r)]; s.y = s.x = 0
    def feed(s, data):
        t = data.decode("utf8", "replace"); i = 0
        while i < len(t):
            ch = t[i]
            if ch == "\x1b":
                m = re.match(r"\x1b\[([0-9;?]*)([A-Za-z])", t[i:])
                if m:
                    p, k = m.groups(); i += m.end()
                    if k == "H":
                        a = [int(v) if v else 1 for v in p.split(";")] if p else [1, 1]
                        s.y, s.x = a[0] - 1, (a[1] if len(a) > 1 else 1) - 1
                    elif k == "J" and p == "2": s.g = [[" "] * s.c for _ in range(s.r)]
                    continue
                i += 1; continue
            if ch == "\r": s.x = 0
            elif ch == "\n": s.y += 1
            elif 0 <= s.y < s.r and 0 <= s.x < s.c:
                s.g[s.y][s.x] = ch; s.x += 1
            i += 1
    def text(s): return "\n".join("".join(r).rstrip() for r in s.g)
term = Term(ROWS, COLS)

def pump(t=0.6):
    global raw
    end = time.time() + t
    while time.time() < end:
        r, _, _ = select.select([fd], [], [], 0.05)
        if r:
            try: d = os.read(fd, 65536)
            except OSError: return
            if not d: return
            raw += d; term.feed(d)
def screen(): return term.text()
def send(s, t=0.5): os.write(fd, s.encode()); pump(t)
def show(title): print(f"\n===== {title} =====\n{screen()}")
def check(cond, msg):
    print(("PASS " if cond else "FAIL ") + msg)
    if not cond: check.failed = True
check.failed = False

pump(1.2)
show("startup")
check("sudo password" in screen() and "Password:" in screen(), "password popup floats over the UI at startup")
check("[2] Firewall" in screen() and "LocalSend" in screen(), "panels still visible behind the popup")
send("wrong\r", 0.8)
check("ncorrect" in screen() or "try again" in screen().lower(), "wrong password rejected inside the popup")
send("\x7f" * 5 + "secret\r", 1.2)
show("after auth")
check("sudo password" not in screen(), "popup closed after the right password")
check("sudo ✓" in screen(), "status panel shows sudo ✓")
check(re.search(r"\[ \] LocalSend.*closed", screen()) is not None, "presets read as closed")
check("secret" not in screen(), "password never drawn on screen")

# enter opens, enter again closes
send("\r", 1.2)
check(re.search(r"\[✓\] LocalSend.*open", screen()) is not None, "enter opens LocalSend")
check("--dport 53317" in open(STATE).read(), "fake firewall got LocalSend")
send("j"); send("\r", 1.2)
check("--dport 1701" in open(STATE).read(), "enter on Weylus opens it too")
send("\r", 1.8)
state = open(STATE).read()
check("--dport 1701" not in state and "--dport 9001" not in state, "enter again closes Weylus")
check("--dport 53317" in state, "closing Weylus keeps LocalSend open (re-opened after the reset)")
check(re.search(r"\[✓\] LocalSend", screen()) is not None and re.search(r"\[ \] Weylus", screen()) is not None, "rows reflect it")
check("re-opened your other runtime ports" in screen(), "command log says what was re-opened")
send("k", 0.3)

send("c", 0.4); send("9090/udp"); send("\r", 1.0)
check("--dport 9090" in open(STATE).read(), "custom port opened")

# filter
send("/", 0.3); send("oll", 0.4)
check("Filter: oll" in screen() and "] Weylus" not in screen() and "] Ollama" in screen(), "filter narrows the list")
send("\x1b", 0.4)
check("] Weylus" in screen(), "esc clears the filter")

# VPN
send("3", 0.4)
send("j"); send("\r", 1.6)   # Netherlands
show("after VPN connect")
check(os.path.isdir("/tmp/e2e-net/wgnord"), "fake tunnel exists")
check("nameserver 127.0.0.77" in open("/tmp/e2e-resolv").read(), "dead primary DNS -> resolvconf got the fallback on stdin")
check("fallback — 127.0.0.78 did not answer" in screen() or "did not answer" in screen(), "log explains the fallback")
check("-a wgnord -m 0 -x" in open("/tmp/e2e-wg.log").read(), "resolvconf called with the original flags")
check("sudo wgnord c Netherlands" in screen(), "log shows `sudo wgnord c Netherlands`")
hist = json.load(open("/tmp/e2estate/faw/vpn-history.json"))
check("netherlands" in json.dumps(hist).lower(), "last-used persisted")
check(re.search(r"●.*Netherlands", screen()) is not None, "connected location marked ●")
send("\r", 1.2)
check(not os.path.exists("/tmp/e2e-net/wgnord"), "enter on the connected location disconnects")
check("Netherlands" in screen().split("[3] VPN")[1].split("\n")[1], "most recently used sorts to the top")
send("n", 0.4); send("swe\t", 0.4)
check("Sweden" in screen(), "tab completes country")
send("\r", 1.6)
check(os.path.isdir("/tmp/e2e-net/wgnord") and "wgnord c Sweden" in open("/tmp/e2e-wg.log").read(), "custom country connects")
check("127.0.0.77 (fallback)" in screen(), "VPN detail shows the fallback in use")

# the primary comes back; `t` re-checks and switches back
dns_primary_srv = fake_dns("127.0.0.78")
send("t", 1.5)
check("nameserver 127.0.0.78" in open("/tmp/e2e-resolv").read().splitlines()[-1] + "", "t switches back to the primary DNS once it answers")
check("127.0.0.78 (primary)" in screen(), "detail shows the primary in use again")
send("d", 1.0)

# h / l move between panels
send("2", 0.3); send("l", 0.4)
check(re.search(r"\[3\] VPN", screen()) and "Connect/disconnect: enter" in screen(), "l moves down to the VPN panel")
send("h", 0.4)
check("Open/close: enter" in screen(), "h moves back up to Firewall")

# network + listeners panels
send("4", 0.8); show("network")
check("Download" in screen() or "↓" in screen(), "network panel renders traffic")
send("5", 0.8); show("listeners")
check("Listener" in screen() or "LISTEN" in screen().upper(), "listeners panel renders")

# resize + narrow layout
fcntl.ioctl(fd, termios.TIOCSWINSZ, struct.pack("HHHH", 24, 80, 0, 0)); term.resize(24, 80); pump(0.9)
show("80x24")
check("[2] Firewall" in screen() and "Quit: q" in screen(), "narrow layout renders")
fcntl.ioctl(fd, termios.TIOCSWINSZ, struct.pack("HHHH", ROWS, COLS, 0, 0)); term.resize(ROWS, COLS); pump(0.9)

# ---- mouse
def click_at(x, y, n=1):
    seq = "\x1b[<0;%d;%dM\x1b[<0;%d;%dm" % (x, y, x, y)
    os.write(fd, (seq * n).encode()); pump(0.8)
def find_row(text):
    for i, l in enumerate(screen().split("\n")):
        if text in l: return i
    return -1
send("5", 0.3)
y0 = find_row("[2] Firewall")
check(y0 >= 0, "firewall panel found on screen")
click_at(6, y0 + 1 + 3 + 1)          # 4th row = Ollama (1-based row)
check("Preset: Ollama" in screen(), "a click focuses the Firewall panel and highlights the row")
check("--dport 11434" not in open(STATE).read(), "a single click opens nothing")
y0 = find_row("[2] Firewall")
click_at(6, y0 + 1 + 3 + 1, n=2)     # the panel moved under the cursor; same screen position
check("--dport 11434" in open(STATE).read(), "a double-click opens the preset")
y1 = find_row("[3] VPN")
os.write(fd, ("\x1b[<65;6;%dM" % (y1 + 2)).encode()); pump(0.6)
check("Location:" in screen(), "the wheel over the VPN panel focuses it and moves the cursor")
check(b"\x1b[?1006h" in raw, "mouse reporting was switched on")

send("2", 0.3); send("x", 0.4)
check("Reset firewall" in screen(), "reset asks for confirmation")
send("y", 1.2)
check(open(STATE).read().strip() == "", "reset cleared the fake firewall")

# ---- packet capture: the real helper, a real AF_PACKET socket, loopback traffic
def dns_query(name, ident):
    q = struct.pack(">HHHHHH", ident, 0x0100, 1, 0, 0, 0)
    for part in name.split("."): q += bytes([len(part)]) + part.encode()
    return q + b"\x00\x00\x01\x00\x01"
cli = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
stop_traffic = threading.Event()
def traffic():
    i = 0
    while not stop_traffic.is_set():
        i += 1
        cli.sendto(dns_query("capture.test", 0x4000 + i), ("127.0.0.77", 53))
        time.sleep(0.1)
threading.Thread(target=traffic, daemon=True).start()
# live preview under the Listeners panel: the fake DNS server listens on 127.0.0.77:53
send("5", 0.5); send("/", 0.3); send("udp 53", 0.5); send("\r", 0.5)
send("v", 2.0); show("listener preview")
check("Live traffic" in screen() and "udp port 53" in screen() and "● live" in screen(), "v starts the live preview for the highlighted listener")
check("DNS Standard query 0x4" in screen() and "127.0.0.77:53" in screen(), "the preview shows the DNS traffic of that port")
send("2", 0.4); send("5", 0.4)   # history survives a panel switch
check("DNS Standard query 0x4" in screen() and "● cap" in screen(), "the preview keeps running and its history while switching panels")
send("L", 0.8); show("traffic pane")
check("Packets" in screen() and "Details" in screen() and "Domain Name System" in screen(), "L opens the traffic pane with packet details")
send("d", 0.5); show("traffic pane data")
check("Data" in screen() and "capture" in screen() and "d: back" in screen(), "d shows the payload of the packet as text")
# o: the whole data in $EDITOR; faw steps aside and the editor gets the keyboard
mark = len(raw)
send("o", 1.0)
check(b"EDITOR-RUNNING faw-packet-" in raw[mark:], "o starts $EDITOR on a temporary file")
check(b"\x1b[?1049l" in raw[mark:] and b"\x1b[?1049h" not in raw[mark:], "faw left the alternate screen for the editor")
send("typed in the editor\r", 1.0)
check(open("/tmp/e2e-editor.typed").read().strip() == "typed in the editor", "the editor, not faw, received the keystrokes")
check(b"capture" in open("/tmp/e2e-editor.file", "rb").read(), "the editor was given the packet's data")
check(b"\x1b[?1049h" in raw[mark:], "faw came back to the alternate screen afterwards")
show("after the editor")
check("Data" in screen() and "Traffic: udp port 53" in screen(), "the traffic pane is back, still on the data")
check(subprocess.run(["pgrep", "-f", "e2e-editor"], capture_output=True).returncode != 0, "the editor process is gone")
send("d", 0.4)
send(" ", 0.4)
check("paused" in screen(), "space pauses the traffic pane")
send(" ", 0.3)
send("H", 0.5)
check("Live traffic" in screen() and "● cap" in screen(), "H goes back to the panels, capture still on")
send("p", 2.0)
check("Filter /: udp port 53" in screen(), "p from a listener opens the packet view filtered to its port")
send("\x1b", 0.4)    # clear the filter
send("q", 0.6)
check(subprocess.run(["pgrep", "-f", "capture-helper"], capture_output=True).returncode != 0, "the preview helper is gone too")
send("\x1b", 0.3)    # clear the listener filter
send("2", 0.3)
send("p", 2.0); show("packets")
check("Packets" in screen() and "● live" in screen(), "p opens the packet view and the capture runs")
check("Standard query 0x4" in screen() and "capture.test" in screen(), "DNS queries on loopback show up")
check("Standard query response" in screen() and "A capture.test A 1.2.3.4" in screen(), "and the answers, decoded")
check("Domain Name System" in screen() and "Query: capture.test" in screen(), "details of the selected packet")
check("0000  " in screen(), "hex dump of the selected packet")
send("/", 0.3); send("udp and not dns", 0.6)
check("0 shown" in screen() or "no packet matches" in screen(), "a filter that excludes everything empties the list")
send("\x7f" * 15, 0.3); send("dst port 53", 0.4); send("\r", 0.6)
check("Standard query 0x4" in screen() and "Standard query response" not in screen().split("Details")[0], "dst port 53 keeps the queries, drops the answers")
send("\x1b", 0.5)                                   # first esc clears the filter
check("Packets" in screen(), "esc with a filter clears it and stays")
send(" ", 0.5)
check("⏸ paused" in screen(), "space pauses")
send(" ", 0.3)
stop_traffic.set()
send("q", 0.8)
check("[2] Firewall" in screen() and "Packets" not in screen().split("[2] Firewall")[0], "q goes back to the panels")
time.sleep(0.5)
check(subprocess.run(["pgrep", "-f", "capture-helper"], capture_output=True).returncode != 0, "the capture helper process is gone")

send("q", 0.8); pump(0.5)
_, status = os.waitpid(pid, 0)
check(os.WIFEXITED(status) and os.WEXITSTATUS(status) == 0, "exits 0 on q")
check(b"\x1b[?1049l" in raw and b"\x1b[?25h" in raw, "alt screen left and cursor restored")
check(b"\x1b[?1006l" in raw and b"\x1b[?1000l" in raw, "mouse reporting switched off again")
print("\nRESULT:", "FAILED" if check.failed else "ALL PASSED")
sys.exit(1 if check.failed else 0)
