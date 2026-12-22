#!/usr/bin/env python3
"""Compares the port with the Perl plugin on a monitoring server.

  field_test.py                 catch the running checks for 10 minutes, run
                                both plugins twice with them, print a report
  field_test.py --extra         also try modes which are not monitored, with two
                                devices of every type

The configuration of the monitoring is not touched. Both plugins use their own
state files, which are deleted at the end. Devices get additional SNMP requests:
at most 4 at the same time, never two for the same device.

report.txt can be shown to others: it has no credentials, and addresses and names
of the devices are replaced. Names of interfaces, peers and so on may be left,
so read it first. private.txt has the names of the devices and all results of the
differing checks, without credentials. Commands are only kept in memory.
Works with Python 3.6. Run it as the user which runs the checks, or as root.
"""
import argparse, collections, os, re, shutil, subprocess, sys, tempfile, time
from concurrent.futures import ThreadPoolExecutor

HERE = os.path.dirname(os.path.abspath(__file__))
SECRET = ("community", "community2", "username", "authpassword", "privpassword", "contextname", "contextengineid")
CONNECT = SECRET + ("hostname", "port", "domain", "protocol", "authprotocol", "privprotocol", "timeout", "servertype",
                    "join-communities")
SHORT = {"-H": "hostname", "-C": "community", "-P": "protocol", "-t": "timeout"}
FLAGS = ("join-communities",)
SKIP = re.compile(r"^(walk|bulkwalk|encode|decode|supportedmibs|my-)")
EXTRA = """hardware-health cpu-load memory-usage disk-usage uptime interface-status interface-usage interface-errors
interface-discards interface-health ha-role ha-status fw-connections session-usage
security-status vpn-status bgp-peer-status ospf-neighbor-status count-accesspoints accesspoint-status""".split()


def options(args):
    """[(name or None, words)]"""
    r, i = [], 0
    while i < len(args):
        a, name, value = args[i], None, True
        if a.startswith("--") and "=" in a:
            name, value = a[2:].split("=")[0], False
        elif a.startswith("--"):
            name = a[2:]
        elif a in SHORT:
            name = SHORT[a]
        elif a[:2] in SHORT and len(a) > 2:
            name, value = SHORT[a[:2]], False
        words = [a]
        if name and value and name not in FLAGS and i + 1 < len(args) and not args[i + 1].startswith("--"):
            i += 1
            words.append(args[i])
        r.append((name, words))
        i += 1
    return r


def value(words):
    if len(words) == 2:
        return words[1]
    w = words[0]
    return w.split("=", 1)[1] if w.startswith("--") and "=" in w else w[2:] if not w.startswith("--") else ""


class Check:
    def __init__(self, cmd):
        self.plugin, self.opts = cmd[0], [o for o in options(cmd[1:]) if o[0] != "statefilesdir"]
        get = {n: value(w) for n, w in self.opts if n}
        self.host, self.mode = get.get("hostname", ""), get.get("mode", "")
        self.secrets = [get[n] for n in SECRET if get.get(n)]
        self.extra = False
        self.runs = []

    def args(self):
        return [w for _, words in self.opts for w in words]

    def key(self):
        return (self.plugin,) + tuple(self.args())

    def connect(self):
        return [w for n, words in self.opts if n in CONNECT for w in words]


def capture(seconds, rust):
    """commands of all processes which are the Perl plugin"""
    found, tries, end = {}, collections.Counter(), time.time() + seconds
    done = set()
    while time.time() < end:
        pids = {p for p in os.listdir("/proc") if p.isdigit()}
        done &= pids
        for p in pids - done:
            # a new process is a copy of its parent for a moment
            tries[p] += 1
            if tries[p] > 20:
                done.add(p)
                del tries[p]
                continue
            try:
                with open("/proc/%s/cmdline" % p, "rb") as h:
                    argv = os.fsdecode(h.read()).split("\0")[:-1]
            except OSError:
                continue
            at = [i for i, a in enumerate(argv[:5]) if re.match(r"^\S*check_nwc_health\S*$", a) and "=" not in a]
            if not at or not os.path.isfile(argv[at[0]]) or os.path.samefile(argv[at[0]], rust):
                continue
            c = Check(argv[at[0]:])
            if c.mode and c.host and not SKIP.match(c.mode):
                found[c.key()] = c
            done.add(p)
        time.sleep(0.05)
    return list(found.values())


def execute(cmd):
    p = subprocess.Popen(cmd, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
    try:
        out = p.communicate(timeout=120)[0]
    except subprocess.TimeoutExpired:
        p.kill()
        p.communicate()
        return -1, "timeout"
    return p.returncode, out.decode("latin-1").strip()


def per_device(checks, work):
    """different devices at the same time, one device only once"""
    hosts = collections.OrderedDict()
    for c in checks:
        hosts.setdefault(c.host, []).append(c)
    with ThreadPoolExecutor(4) as pool:
        for _ in pool.map(lambda l: [work(c) for c in l], hosts.values()):
            pass


NUMBER = re.compile(r"\d+(?:\.\d+)?")


def tokens(text):
    # the order of the messages is random in Perl
    return sorted(t for t in re.split(r", |\n| \| | - | (?=')", text) if t.strip())


def compare(perl, rust):
    """same, close (only numbers differ, a bit), NUMBERS or DIFFERENT, and what differs"""
    a, b = tokens(perl[1]), tokens(rust[1])
    ca, cb = collections.Counter(a), collections.Counter(b)
    only = (sorted((ca - cb).elements()), sorted((cb - ca).elements()))
    if perl[0] == rust[0] and not any(only):
        return "same", only
    mask = lambda t: NUMBER.sub("#", t)
    x, y = sorted(only[0], key=lambda t: (mask(t), t)), sorted(only[1], key=lambda t: (mask(t), t))
    if perl[0] != rust[0] or [mask(t) for t in x] != [mask(t) for t in y]:
        return "DIFFERENT", (x, y)
    for t, u in zip(x, y):
        for m, n in zip(NUMBER.findall(t), NUMBER.findall(u)):
            m, n = float(m), float(n)
            if abs(m - n) > 1 and abs(m - n) > 0.25 * max(m, n):
                return "NUMBERS", (x, y)
    return "close", (x, y)


def not_possible(r):
    return r[0] == 3 and re.search(r"not implemented|not yet ported|no \w+ found|either specify", r[1])


class Anonymizer:
    def __init__(self, checks):
        self.secrets = sorted({s for c in checks for s in c.secrets}, key=len, reverse=True)
        self.names = {}
        for n, h in enumerate(sorted({c.host for c in checks}), 1):
            self.names[h.lower()] = "DEVICE%d" % n
            if not re.match(r"^[\d.:]+$", h) and len(h.split(".")[0]) > 2:
                self.names.setdefault(h.split(".")[0].lower(), "DEVICE%d" % n)

    def hide(self, text):
        for s in self.secrets:
            text = text.replace(s, "***")
        return text

    def __call__(self, text):
        text = self.hide(text)
        for n in sorted(self.names, key=len, reverse=True):
            text = re.sub(re.escape(n), self.names[n], text, flags=re.I)
        text = re.sub(r"\b(?:[0-9a-fA-F]{2}[:-]){5}[0-9a-fA-F]{2}\b", "MAC", text)
        text = re.sub(r"\b(?:[0-9a-fA-F]{1,4}:){2,7}:?[0-9a-fA-F]{0,4}\b", "IPV6", text)
        return re.sub(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])", "IP", text)


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--minutes", type=float, default=10, help="time to catch checks, at least one check interval (10)")
    p.add_argument("--wait", type=float, default=300, help="seconds between the two runs of a check (300)")
    p.add_argument("--per", type=int, default=3, help="commands per type of device and mode (3), 0: all")
    p.add_argument("--extra", action="store_true", help="also try modes which are not monitored")
    p.add_argument("--binary", default=HERE + "/../bin/check_nwc_health")
    p.add_argument("--dir", default=os.path.expanduser("~/nwc_field_test"), help="for the results, not in the repository")
    a = p.parse_args()
    rust = os.path.abspath(a.binary)
    os.umask(0o077)
    if not os.path.isdir(a.dir):
        os.makedirs(a.dir)
    say = lambda t: print(t, file=sys.stderr, flush=True)
    try:
        version = subprocess.check_output([rust, "-V"]).decode().strip().split("\n")[-1]
    except (OSError, subprocess.CalledProcessError) as e:
        sys.exit("cannot run %s: %s" % (rust, e))

    say("catching checks for %g minutes" % a.minutes)
    checks = capture(a.minutes * 60, rust)
    if not checks:
        sys.exit("no running check_nwc_health found. Is this the server which runs the checks?")
    state = tempfile.mkdtemp(prefix="state.", dir=a.dir)
    try:
        kinds = {}

        def find_kind(c):
            if c.host not in kinds:
                out = execute([rust] + c.connect() + ["--mode", "uptime", "-" + 11 * "v", "--statefilesdir", state + "/kind"])[1]
                using = re.findall(r": using ([\w:]+)", out)
                kinds[c.host] = using[-1] if using else "no answer"

        per_device(checks, find_kind)
        total, count, chosen = len(checks), collections.Counter(), []
        for c in sorted(checks, key=lambda c: c.args()):
            c.kind = kinds[c.host]
            count[c.kind, c.mode] += 1
            if a.per == 0 or count[c.kind, c.mode] <= a.per:
                chosen.append(c)
        if a.extra:
            devices = collections.defaultdict(dict)
            for c in checks:
                if c.kind != "no answer":
                    devices[c.kind].setdefault(c.host, c)
            for kind, hosts in devices.items():
                for h in sorted(hosts)[:2]:
                    for m in EXTRA:
                        if (h, m) not in {(c.host, c.mode) for c in chosen}:
                            c = Check([hosts[h].plugin] + hosts[h].connect() + ["--mode", m])
                            c.kind, c.extra = kind, True
                            chosen.append(c)
        say("%d different checks of %d devices found, %d commands will be compared" % (total, len(kinds), len(chosen)))

        def both(c):
            r = []
            for name, plugin in (("perl", c.plugin), ("rust", rust)):
                r.append(execute([plugin] + c.args() + ["--statefilesdir", "%s/%s%s" % (state, name, "x" * c.extra)]))
            c.runs.append(r)

        start = time.time()
        say("first run")
        per_device(chosen, both)
        rest = start + a.wait - time.time()
        if rest > 0:
            say("waiting %d seconds, counters need two runs" % rest)
            time.sleep(rest)
        say("second run")
        per_device(chosen, both)
        perls = {c.plugin for c in chosen}
        perl = sorted({(re.findall(r"\d+(?:\.\d+)+", execute([x, "-V"])[1]) or ["?"])[0] for x in perls})
    finally:
        shutil.rmtree(state, ignore_errors=True)

    hide = Anonymizer(checks)
    table, blocks, private, seen = collections.defaultdict(collections.Counter), [], [], set()
    for n, c in enumerate(chosen, 1):
        perl_run, rust_run = c.runs[1]
        result, only = compare(perl_run, rust_run)
        if "timed out after" in perl_run[1] or perl_run[0] not in (0, 1, 2, 3):
            result = "perl failed"
        elif result != "DIFFERENT" and not_possible(perl_run):
            result = "not possible"
        table[c.kind][result] += 1
        if result not in ("DIFFERENT", "NUMBERS"):
            continue
        names = ["--" + o for o, _ in c.opts if o and o not in CONNECT + ("mode",)]
        head = "#%d %s: %s --mode %s %s%s" % (n, result, c.kind, c.mode, " ".join(names), " (not monitored)" * c.extra)
        private.append("%s\ndevice %s\n%s\nperl rc=%d %s\nrust rc=%d %s\n" % (
            head, c.host, hide.hide(" ".join(c.args())), perl_run[0], hide.hide(perl_run[1]), rust_run[0], hide.hide(rust_run[1])))
        lines = ["  exit code perl %d, rust %d" % (perl_run[0], rust_run[0])]
        for who, l in zip(("perl", "rust"), only):
            lines += ["  only %s: %s" % (who, hide(t)[:300]) for t in l[:6]]
            lines += ["  only %s: %d more" % (who, len(l) - 6)] * (len(l) > 6)
        # the same problem on many devices is shown once
        same = (c.kind, c.mode, NUMBER.sub("#", "\n".join(lines)))
        if same not in seen:
            seen.add(same)
            blocks.append("\n".join([head.strip()] + lines) + "\n")
    cols = ["same", "close", "NUMBERS", "DIFFERENT", "not possible", "perl failed"]
    out = ["perl %s, %s" % (", ".join(perl), version), ""]
    out.append("%-24s" % "type of device" + "".join("%13s" % c for c in cols))
    for kind in sorted(table):
        out.append("%-24s" % kind + "".join("%13d" % table[kind][c] for c in cols))
    out += ["", "same: identical, close: numbers differ a bit, not possible: UNKNOWN with both", ""] + blocks
    text = "\n".join(out) + "\n"
    for name, t in (("report.txt", text), ("private.txt", "\n".join(private))):
        with open(os.path.join(a.dir, name), "w", encoding="latin-1", errors="replace") as h:
            h.write(t)
    print(text)
    say("written to %s: report.txt to show, private.txt only for you" % a.dir)


if __name__ == "__main__":
    main()
