"""Makes walks from tests/devices.txt: tables filled with random, but plausible
values. The same seed always gives the same walk.

  [name] sysObjectID sysDescr     a new device, - is an empty description
  scalar MIB sym[=values] ...
  table MIB fooTable index,index [column=values] ...
  drop MIB fooTable n             the table exists only in every n-th seed
  mode args                       a test case

values: a/b/c one of these, 5~99 a number from this range, +5~99 a counter which
grows by this between two runs, x:.. hex string, o:.. oid, - column is missing.
* in a value stands for the last number of the index, _ for a space and | for a
slash, a? in an index list
means that this row exists only sometimes.
Without values the enumerations of the MIB are used, or a guess by the name.
"""
import glob, os, random, re

GOOD = re.compile(r"^(ok|normal|up|true|active|operable|on|enabled?|success|green|associated|equipped|good|ready|onEnvFine)$", re.I)


def load_enums(root):
    """MIB -> column -> list of (key, text)"""
    maps, inline, refs, name = {}, {}, {}, None
    for f in glob.glob(root + "/data/mibs/*.txt"):
        cur = None
        for line in open(f, encoding="latin-1"):
            p = line.rstrip("\n").split("\t")
            if p[0] == "M":
                name = p[1]
            elif p[0] == "D":
                cur = maps.setdefault((name.split("::")[0], p[1]), [])
            elif p[0] == "H":
                cur = inline.setdefault((name, p[1]), [])
            elif p[0] in ("h", "d") and cur is not None and len(p) > 2:
                cur.append((p[1], p[2]))
            elif p[0] in ("B", "C"):
                cur = None
            elif p[0] == "O" and len(p) > 2 and p[1].endswith("Definition"):
                refs[(name, p[1])] = p[2]
    def enum(mib, col):
        d = col + "Definition"
        if (mib, d) in inline:
            return inline[(mib, d)]
        r = refs.get((mib, d), "")
        return maps.get(tuple(r.split("::", 1))) if "::" in r else None
    return enum


def pick(rnd, spec, idx, steps):
    """one (type, value) per step"""
    last = idx.split(".")[-1]
    v = rnd.choice(spec.split("/"))
    m = re.match(r"^(\+?)(-?\d+)~(-?\d+)$", v)
    if m:
        a, b = int(m[2]), int(m[3])
        if not m[1]:
            x = rnd.randint(a, b)
            return [("i", str(x if rnd.random() < 0.7 else rnd.randint(a, b))) for _ in range(steps)]
        x, r = rnd.randint(0, 100000), []
        for _ in range(steps):
            r.append(("c", str(x)))
            x += rnd.randint(a, b)
        return r
    if v == "-":
        return [None] * steps
    typ = "i" if re.match(r"^-?\d+$", v) else "s"
    if v.startswith("x:"):
        typ, v = "h", " ".join(re.findall("..", v[2:]))
    elif v.startswith("o:"):
        typ, v = "o", v[2:]
    return [(typ, v.replace("*", last).replace("_", " ").replace("|", "/"))] * steps


def guess(rnd, enum, mib, col, idx, steps):
    e = enum(mib, col)
    if e:
        good = [k for k, t in e if GOOD.match(t)]
        k = lambda: rnd.choice(good) if good and rnd.random() < 0.6 else rnd.choice(e)[0]
        a = k()
        r = [a if rnd.random() < 0.8 else k() for _ in range(steps)]
        return [("i" if re.match(r"^-?\d+$", x) else "o" if re.match(r"^[\d.]+$", x) else "s", x) for x in r]
    if re.search(r"(Descr|Name|Text|Dn|Rn|Tag|Alias|Color|Description|Reason)$", col):
        return pick(rnd, "%s-*" % re.sub(r"^.*?([A-Z][a-z]*[A-Z]?[a-z]*)$", r"\1", col), idx, steps)
    return pick(rnd, "0~100", idx, steps)


def expand(s):
    m = re.search(r"\{(\d+)~(\d+)\}", s)
    if not m:
        return [s]
    return [x for n in range(int(m[1]), int(m[2]) + 1) for x in expand(s[:m.start()] + str(n) + s[m.end():])]


def devices():
    l = []
    for line in open(os.path.dirname(os.path.abspath(__file__)) + "/devices.txt"):
        line = line.rstrip("\n")
        m = re.match(r"^\[([\w-]+)\] (\S+) (.*)$", line)
        if m:
            l.append((m[1], m[2], "" if m[3] == "-" else m[3], [], []))
        elif line.startswith("mode "):
            l[-1][4].append(line[5:])
        elif line.strip() and not line.startswith("#"):
            l[-1][3].append(line.split())
    return l


def walk(dev, seed, mibs, enum, cell, steps=3):
    name, oid, descr, specs, _ = dev
    out = [{} for _ in range(steps)]

    def put(o, vals):
        for d, v in zip(out, vals):
            if v is not None:
                d[o] = cell(*v)

    sys = mibs["MIB-2-MIB"]
    put(sys["sysDescr"] + ".0", [("s", descr)] * steps)
    put(sys["sysObjectID"] + ".0", [("o", oid)] * steps)
    put(sys["sysName"] + ".0", [("s", name)] * steps)
    put(sys["sysUpTime"] + ".0", [("t", str(207187270 + n * 30000)) for n in range(steps)])
    drop = {(s[1], s[2]) for s in specs if s[0] == "drop" and seed % int(s[3])}
    for s in specs:
        # do not let a change in one table influence all the others
        rnd = random.Random("%s %d %s" % (name, seed, " ".join(s[:3]) if s[0] == "table" else s[1]))
        syms = mibs[s[1]]
        if s[0] == "scalar":
            for c in s[2:]:
                sym, _, val = c.partition("=")
                if (s[1], sym) not in drop:
                    put(syms[sym] + ".0", pick(rnd, val, "0", steps) if val else guess(rnd, enum, s[1], sym, "0", steps))
        elif s[0] == "table" and (s[1], s[2]) not in drop:
            over = dict(c.split("=", 1) for c in s[4:])
            entry = syms.get(s[2].replace("Table", "Entry")) or syms[s[2].replace("Table", "TableEntry")]
            cols = sorted((c, o) for c, o in syms.items() if re.match(re.escape(entry) + r"(\.\d+)+$", o))
            bad = set(over) - {c for c, _ in cols}
            if bad:
                raise SystemExit("devices.txt: %s has no %s" % (s[2], " ".join(bad)))
            for i in s[3].split(","):
                for idx in expand(i.rstrip("?")):
                    if i.endswith("?") and rnd.random() < 0.5:
                        continue
                    gone = rnd.randrange(1, steps) if i.endswith("?") and rnd.random() < 0.3 else steps
                    for c, o in cols:
                        v = pick(rnd, over[c], idx, steps) if c in over else guess(rnd, enum, s[1], c, idx, steps)
                        put(o + "." + idx, [x if n < gone else None for n, x in enumerate(v)])
    key = lambda o: [int(x) for x in o.split(".")]
    return ["".join(".%s = %s\n" % (o, d[o]) for o in sorted(d, key=key)) for d in out]
