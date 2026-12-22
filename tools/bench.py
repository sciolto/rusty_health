#!/usr/bin/env python3
"""Measures the Perl plugin and the port with captured check commands.

  bench.py nwc_cmds.txt /path/to/rust/binary [--rounds 3] [--csv bench.csv]

One shell quoted command per line, beginning with the Perl plugin. Both plugins
run one after the other, never at the same time, and take turns in going first.
The first run of every command is a warm-up and is not counted. Commands which
one of the plugins cannot really do are left out: different exit codes,
timeouts, UNKNOWN, or an answer without any content.

The output contains neither host names nor credentials. Works with Python 3.6.
"""
import argparse, collections, csv, os, re, shlex, statistics, subprocess, sys, tempfile, threading, time

NAMES = ("perl", "rust")
LIMIT = 90  # seconds


def run(cmd):
    """exit code, output, elapsed, CPU seconds"""
    with tempfile.TemporaryFile() as out:
        start = time.perf_counter()
        p = subprocess.Popen(cmd, stdin=subprocess.DEVNULL, stdout=out, stderr=subprocess.DEVNULL)
        timer = threading.Timer(LIMIT, p.kill)
        timer.start()
        _, status, use = os.wait4(p.pid, 0)
        wall = time.perf_counter() - start
        timer.cancel()
        p.returncode = os.WEXITSTATUS(status) if os.WIFEXITED(status) else -os.WTERMSIG(status)
        out.seek(0)
        text = out.read().decode("latin-1").strip()
    return p.returncode, text, wall, use.ru_utime + use.ru_stime


def peak_memory(cmd):
    """MiB. Not from wait4, that includes the memory of this script."""
    p = subprocess.Popen(cmd, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    peak, end = 0, time.time() + LIMIT
    while p.poll() is None:
        try:
            with open("/proc/%d/status" % p.pid) as h:
                m = re.search(r"VmHWM:\s+(\d+)", h.read())
            peak = max(peak, int(m.group(1)) if m else 0)
        except OSError:
            pass
        if time.time() > end:
            p.kill()
        time.sleep(0.0005)
    return peak / 1024


def why_not(perl, rust):
    if any("timed out after" in r[1] or r[0] < 0 for r in (perl, rust)):
        return "timeout"
    if perl[0] != rust[0]:
        return "different exit codes"
    if perl[0] not in (0, 1, 2):
        return "UNKNOWN with both"
    if any(r[1] in ("", "OK") for r in (perl, rust)):
        return "answer without content"
    if any(re.search("cannot create session|could not contact|^CRITICAL - file .* not found", r[1]) for r in (perl, rust)):
        return "no connection"


def table(rows):
    width = [max(len(r[i]) for r in rows) for i in range(len(rows[0]))]
    for r in rows:
        print("  ".join(c.ljust(w) if i == 0 else c.rjust(w) for i, (c, w) in enumerate(zip(r, width))).rstrip())


def main():
    a = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    a.add_argument("commands")
    a.add_argument("rust")
    a.add_argument("--rounds", type=int, default=3)
    a.add_argument("--csv", default="bench.csv")
    a = a.parse_args()
    os.umask(0o077)
    if a.rounds < 1:
        sys.exit("--rounds must be at least 1")
    rust = os.path.abspath(a.rust)
    if not os.access(rust, os.X_OK):
        sys.exit("%s is not executable" % a.rust)
    cases, skipped = [], collections.Counter()
    with tempfile.TemporaryDirectory(prefix="nwc_bench_") as state, open(a.commands) as h:
        for line in h:
            if not line.strip():
                continue
            if "$'" in line:
                skipped["special characters"] += 1
                continue
            args = shlex.split(line)
            mode = args[args.index("--mode") + 1] if "--mode" in args[:-1] else "?"
            cases.append((mode, [
                [prog] + args[1:] + ["--statefilesdir", os.path.join(state, name)]
                for name, prog in zip(NAMES, (args[0], rust))
            ]))
        note = lambda s: print(s, file=sys.stderr, flush=True)
        note("warm-up with %d commands ..." % len(cases))
        good, once = [], 0
        memory = {n: [] for n in NAMES}
        data = collections.defaultdict(list)  # (case, plugin) -> [(wall, cpu)]
        done = 0
        try:
            for mode, cmds in cases:
                res = [run(c) for c in cmds]
                reason = why_not(*res)
                if reason:
                    skipped[reason] += 1
                else:
                    good.append((mode, cmds))
                    once += res[0][2] + res[1][2]
            if not good:
                sys.exit("no command works with both plugins: %s" % dict(skipped))
            note("%d commands, %d rounds, about %.0f minutes. Ctrl-C ends it with the results so far."
                 % (len(good), a.rounds, max(1, once * (a.rounds + 1) / 60)))
            for _, cmds in good:
                for n, c in zip(NAMES, cmds):
                    memory[n].append(peak_memory(c))
            for r in range(a.rounds):
                for i, (_, cmds) in enumerate(good):
                    for p in ((0, 1) if (r + i) % 2 == 0 else (1, 0)):
                        _, _, wall, cpu = run(cmds[p])
                        data[i, NAMES[p]].append((wall, cpu))
                done = r + 1
                note("round %d of %d" % (done, a.rounds))
        except KeyboardInterrupt:
            note("interrupted")
    # only complete rounds
    data = {k: v[:done] for k, v in data.items()}
    if not done:
        sys.exit("no complete round, no result")

    with open(a.csv, "w", newline="") as h:
        w = csv.writer(h)
        w.writerow(["command", "mode", "plugin", "round", "elapsed_s", "cpu_s"])
        for (i, n), v in sorted(data.items()):
            for r, (wall, cpu) in enumerate(v):
                w.writerow([i + 1, good[i][0], n, r + 1, "%.4f" % wall, "%.4f" % cpu])

    def row(name, idx):
        out = [name, str(len(idx))]
        for k in (0, 1):  # elapsed, CPU
            v = [statistics.mean(statistics.median(x[k] for x in data[i, n]) for i in idx) * 1000 for n in NAMES]
            out += ["%.0f" % v[0], "%.1f" % v[1], "%.1fx" % (v[0] / v[1]) if v[1] else "-"]
        return out

    print("%d commands, %d rounds. Milliseconds per check: median of the rounds, mean of the commands.\n"
          % (len(good), done))
    rows = [["mode", "checks", "elapsed perl", "rust", "", "CPU perl", "rust", ""]]
    for m in sorted({g[0] for g in good}):
        rows.append(row(m, [i for i, g in enumerate(good) if g[0] == m]))
    rows.append(row("all", range(len(good))))
    table(rows)
    print("\nPeak memory in MiB, median (highest): " + ", ".join(
        "%s %.1f (%.1f)" % (n, statistics.median(memory[n]), max(memory[n])) for n in NAMES))
    slower = sum(statistics.median(x[0] for x in data[i, "rust"]) > statistics.median(x[0] for x in data[i, "perl"])
                 for i in range(len(good)))
    print("Commands where the port took longer: %d of %d" % (slower, len(good)))
    if skipped:
        print("Left out: " + ", ".join("%d %s" % (n, r) for r, n in skipped.most_common()))


main()
