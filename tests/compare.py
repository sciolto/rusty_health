#!/usr/bin/env python3
"""Runs the original perl plugin and the port on the same data and compares.

  compare.py --oracle "perl /path/to/check_nwc_health" [--golden] [filter ...]

Fixtures are written with MIB names (tests/fixtures/*.fx). More walks with random
values are made from tests/devices.txt, see fuzz.py.
--golden saves the output of the perl plugin for `cargo test`.
"""
import fuzz
import argparse, collections, concurrent.futures, glob, hashlib, json, os, re, shlex, shutil, socket, subprocess, sys, tempfile, time, zlib

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
NOW = 2000000000
STEP = 300


def load_mibs():
    mibs = {}
    for f in glob.glob(ROOT + "/data/mibs/*.txt"):
        syms, name = {}, None
        for line in open(f, encoding="latin-1"):
            p = line.rstrip("\n").split("\t")
            if p[0] == "M":
                name = p[1]
            elif p[0] == "O" and len(p) > 2 and not p[1].endswith("Definition"):
                syms[p[1]] = p[2]
        mibs[name] = syms
    return mibs


def cell(typ, v):
    v = v.strip()
    if typ == "s":
        return 'STRING: "%s"' % v.replace("\\n", "\n")
    if typ == "t":
        return "Timeticks: (%s) 0:00:00.00" % v
    if typ == "o":
        return "OID: ." + v
    return {"h": "Hex-STRING: ", "i": "INTEGER: ", "c": "Counter32: ", "C": "Counter64: ", "g": "Gauge32: ",
            "a": "IpAddress: ", "O": "Opaque: Float: "}[typ] + v


def compile_fixture(path, mibs):
    """returns one walk per step"""
    cells, cols, mib = [], [], None

    def oid(m, sym):
        if re.match(r"^[\d.]+$", sym):
            return sym
        if m not in mibs or sym not in mibs[m]:
            sys.exit("%s: unknown symbol %s::%s" % (path, m, sym))
        return mibs[m][sym]

    for line in open(path):
        line = line.rstrip("\n")
        if not line.strip() or line.startswith("#"):
            continue
        if line.startswith("%include "):
            cells += compile_fixture(os.path.join(HERE, "fixtures", line.split()[1] + ".fx"), mibs)[1]
        elif line.startswith("@"):
            f = line[1:].split()
            mib, cols = f[0], [(oid(f[0], c.split(":")[0]), c.split(":")[1]) for c in f[1:]]
        elif "::" in line.split("=")[0] and not line.startswith("|"):
            m, sym, idx, typ, v = re.match(r"^\s*([^:\s]+(?:::\d+)?)::(\w+)\.([\d.]+)\s*=\s*(\w):(.*)$", line).groups()
            cells.append((oid(m, sym) + "." + idx, typ, v))
        else:
            f = [c.strip() for c in line.split("|")]
            if len(f) != len(cols) + 1:
                sys.exit("%s: %d columns expected: %s" % (path, len(cols), line))
            cells += [(o + "." + f[0], t, v) for (o, t), v in zip(cols, f[1:]) if v != ""]
    steps = max([v.count(" > ") for _, _, v in cells] + [0]) + 1
    walks = []
    for n in range(steps):
        d = {}
        for o, t, v in cells:
            p = v.split(" > ")
            v = p[min(n, len(p) - 1)].strip()
            if v == "-":  # row does not exist in this step
                d.pop(o, None)
                continue
            d[o] = cell(t, v)
        key = lambda o: [int(x) for x in o.split(".")]
        walks.append("".join(".%s = %s\n" % (o, d[o]) for o in sorted(d, key=key)))
    return walks, cells


def read_cases():
    cases = []
    for f in sorted(glob.glob(HERE + "/cases/*.txt")):
        for line in open(f):
            line = line.strip()
            if line and not line.startswith("#"):
                cases.append((os.path.basename(f)[:-4], line))
    return cases


live = None  # snmp options and ports


def run(cmd, case, walks, env0, seed="0"):
    """a case is: fixture[xN] args. Returns [stdout, exit code] of every run"""
    words = shlex.split(case[1])
    m = re.match(r"^(\S+?)(?:x(\d+))?$", words[0])
    name, times = m.group(1), int(m.group(2) or 1)
    res = []
    with tempfile.TemporaryDirectory() as d:
        for n in range(times):
            args = words[1:] + ["--statefilesdir", d + "/state"]
            if live and name != "none":
                port = live[1][zlib.crc32(case[1].encode()) % len(live[1])]
                args += ["--hostname", "127.0.0.1", "--port", str(port), "--timeout", "15"]
                args += [a.replace("%", "%s-%d" % (name, min(n, len(walks[name]) - 1))) for a in live[0]]
            elif name != "none":
                w = walks[name]
                with open(d + "/walk", "w", encoding="utf-8") as h:
                    h.write(w[min(n, len(w) - 1)])
                args += ["--snmpwalk", "walk"]
            env = dict(env0, FAKE_NOW=str(NOW + n * STEP), TZ="UTC", LC_ALL="C", PERL_HASH_SEED=seed)
            p = subprocess.run(cmd + args, cwd=d, env=env, stdin=subprocess.DEVNULL, capture_output=True, timeout=60)
            err = p.stderr.decode("latin-1") if p.returncode not in (0, 1, 2, 3) else ""
            res.append([p.stdout.decode("latin-1") + err, p.returncode])
    return res


def cached(cache, cmd, case, walks, env, seed="0"):
    """The perl plugin is slow. Its answer depends only on the case and the walks."""
    if not cache:
        return run(cmd, case, walks, env, seed)
    name = re.match(r"^(\S+?)(?:x\d+)?(\s|$)", case[1]).group(1)
    key = json.dumps([cmd, case[1], walks.get(name), seed, NOW, STEP] + (live[0] if live else []))
    f = "%s/%s" % (cache, hashlib.sha256(key.encode()).hexdigest())
    if os.path.exists(f):
        with open(f) as h:
            return json.load(h)
    r = run(cmd, case, walks, env, seed)
    with open("%s.%d.%s" % (f, os.getpid(), seed), "w") as h:
        json.dump(r, h)
    os.replace(h.name, f)
    return r


def loose(r):
    """the order of messages and perfdata depends on the hash seed of perl"""
    return [[sorted(re.split(r", |\n| \| | - |[()]|: | (?=')", o.replace("\n", ", "))), c] for o, c in r]


def snmprec(walk):
    """the same data for snmpsim"""
    tags = {"INTEGER": "2", "Counter32": "65", "Counter64": "70", "Gauge32": "66", "IpAddress": "64", "OID": "6"}
    r = []
    for line in re.split(r"\n(?=\.1)", walk.strip("\n")):
        o, v = line[1:].split(" = ", 1)
        t, v = v.split(": ", 1)
        if t == "STRING":
            v = "4x|" + v[1:-1].encode().hex()
        elif t == "Hex-STRING":
            v = "4x|" + v.replace(" ", "").lower()
        elif t == "Timeticks":
            v = "67|" + v[1:].split(")")[0]
        elif t == "Opaque":
            continue
        else:
            v = tags[t] + "|" + v.lstrip(".")
        r.append("%s|%s\n" % (o, v))
    return "".join(r)


def simulators(cmd, walks, d, count=6):
    """a few SNMP agents with all the walks, the community selects one"""
    for name, w in walks.items():
        for n, t in enumerate(w):
            with open("%s/%s-%d.snmprec" % (d, name, n), "w") as h:
                h.write(snmprec(t))
    ports, procs = [], []
    for n in range(count):
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.bind(("127.0.0.1", 0))
        ports.append(s.getsockname()[1])
        s.close()
        os.mkdir("%s/cache%d" % (d, n))
        users = []
        for u, ap, pp in V3USERS:
            users += ["--v3-user=" + u] + (["--v3-auth-proto=" + ap, "--v3-auth-key=authsecret"] if ap else [])
            users += ["--v3-priv-proto=" + pp, "--v3-priv-key=privsecret"] if pp else []
        procs.append(subprocess.Popen(cmd + ["--data-dir", d, "--cache-dir", "%s/cache%d" % (d, n), "--logging-method=null",
            "--agent-udpv4-endpoint=127.0.0.1:%d" % ports[-1]] + users, stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL))
    return ports, procs


V3USERS = [("noauth", None, None), ("md5", "MD5", None), ("sha", "SHA", None), ("sha256", "SHA256", None), ("sha512", "SHA512", None),
           ("md5des", "MD5", "DES"), ("shaaes", "SHA", "AES"), ("sha256aes256", "SHA256", "AES256")]


def compare(a, oracle, cases, walks, env):
    with concurrent.futures.ThreadPoolExecutor(max(2, (os.cpu_count() or 4) * 2 // 3)) as ex:
        perlenv = dict(env, PERL5OPT=os.environ.get("ORACLE_PERL5OPT", "-MFakeTime"))
        perl = [ex.submit(cached, a.cache, oracle, c, walks, perlenv) for c in cases]
        rust = [ex.submit(run, [a.binary], c, walks, env) for c in cases]
        count = collections.Counter()
        golden = []
        for c, p, r in zip(cases, perl, rust):
            p, r = p.result(), r.result()
            state = "same" if p == r else "perl died" if any(x[1] == 255 for x in p) else "reordered" if loose(p) == loose(r) else "DIFFERENT"
            if state == "reordered":
                # is the order really random? then the perl plugin has to show it, too
                other = [ex.submit(cached, a.cache, oracle, c, walks, perlenv, str(i)) for i in range(1, 7)]
                if all(o.result() == p for o in other):
                    state = "ORDER"
            count[state] += 1
            golden.append({"case": c[1], "expect": p, "order": state == "same", "ok": state in ("same", "reordered")})
            if state != "same" or a.v:
                print("%s: [%s] %s" % (state, c[0], c[1]))
                if state != "reordered" or a.v:
                    for n, (x, y) in enumerate(zip(p, r)):
                        if x != y or a.v:
                            xl, yl = x[0].splitlines(), y[0].splitlines()
                            if x != y:
                                xl, yl = [[t for t in s if t not in o][:12] for s, o in ((xl, yl), (yl, xl))]
                            print("  perl %d: rc=%d %s" % (n + 1, x[1], "\n          ".join(t[:a.width] for t in xl)))
                            if x != y:
                                print("  rust %d: rc=%d %s" % (n + 1, y[1], "\n          ".join(t[:a.width] for t in yl)))
    return count, golden


def main():
    global live
    a = argparse.ArgumentParser()
    a.add_argument("--oracle", required=True)
    a.add_argument("--binary", default=ROOT + "/target/debug/check_nwc_health")
    a.add_argument("--golden", action="store_true")
    a.add_argument("-v", action="store_true", help="show the output of matching cases")
    a.add_argument("--width", type=int, default=600)
    a.add_argument("--seeds", type=int, default=3, help="number of random walks per device in devices.txt")
    a.add_argument("--cache", help="directory for the results of the perl plugin, delete it if you change the plugin")
    a.add_argument("--live", metavar="SNMPSIM", help="path of snmpsim-command-responder, use the network instead of files")
    a.add_argument("--snmp", default="--community %", help="snmp options for --live, %% is the name of the walk")
    a.add_argument("filter", nargs="*")
    a = a.parse_args()
    mibs = load_mibs()
    walks = {}
    for f in glob.glob(HERE + "/fixtures/*.fx"):
        walks[os.path.basename(f)[:-3]] = compile_fixture(f, mibs)[0]
    enum, cases = fuzz.load_enums(ROOT), read_cases()
    for dev in fuzz.devices():
        for n in range(1, a.seeds + 1):
            walks["%s-%d" % (dev[0], n)] = fuzz.walk(dev, n, mibs, enum, cell)
            cases += [("devices", "%s-%dx3 --mode %s" % (dev[0], n, m)) for m in dev[4]]
    cases = [c for c in cases if not a.filter or any(x in " ".join(c) for x in a.filter)]
    oracle = shlex.split(a.oracle)
    if a.cache:
        os.makedirs(a.cache, exist_ok=True)
    env = dict(os.environ)
    simdir, procs = tempfile.TemporaryDirectory(), []
    if a.live:
        used = {re.match(r"^(\S+?)(?:x\d+)?(\s|$)", c[1]).group(1) for c in cases}
        ports, procs = simulators(shlex.split(a.live), {k: w for k, w in walks.items() if k in used}, simdir.name)
        live = (shlex.split(a.snmp), ports)
        time.sleep(5)
    try:
        count, golden = compare(a, oracle, cases, walks, env)
    finally:
        for p in procs:
            p.terminate()
    print(dict(count))
    if a.golden and not a.filter:
        shutil.rmtree(HERE + "/golden", ignore_errors=True)
        os.makedirs(HERE + "/golden")
        for n, w in walks.items():
            for i, t in enumerate(w):
                with open("%s/golden/%s.%d.walk" % (HERE, n, i + 1), "w") as h:
                    h.write(t)
        with open(HERE + "/golden/cases.json", "w") as h:
            json.dump([g for g in golden if g["ok"]], h, indent=1)
    sys.exit(1 if count["DIFFERENT"] + count["ORDER"] else 0)


main()
