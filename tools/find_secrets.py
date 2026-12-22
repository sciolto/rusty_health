#!/usr/bin/env python3
"""Looks for real credentials and host names in all commits of this repository.

  find_secrets.py nwc_cmds.txt

Takes the values from captured check commands and never prints them. Ends with
1 if something was found. Works with Python 3.6.
"""
import os, re, shlex, subprocess, sys

OPTIONS = {"--community", "--community2", "-C", "--username", "--authpassword", "--privpassword",
           "--contextname", "--contextengineid", "--hostname", "-H"}
if len(sys.argv) != 2:
    sys.exit(__doc__)
repo = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def git(*args, **kw):
    return subprocess.run(("git", "-C", repo) + args, stdout=subprocess.PIPE, check=True, **kw).stdout


values = {}
with open(sys.argv[1]) as h:
    for line in h:
        if not line.strip():
            continue
        # $'...' is bash syntax
        args = shlex.split(line.replace("$'", "'"))
        for i, a in enumerate(args):
            name, eq, value = a.partition("=")
            if name in OPTIONS and not eq:
                value = args[i + 1] if i + 1 < len(args) else ""
            if name in OPTIONS and value:
                values.setdefault(value, name)
                if name in ("--hostname", "-H") and not re.match(r"[\d.]+$", value):
                    values.setdefault(value.split(".")[0], name)
                    if value.count(".") > 1:
                        values.setdefault(value.split(".", 1)[1], "domain")
values.pop("public", None)  # the usual example, also in the documentation
if not values:
    sys.exit("no values in %s" % sys.argv[1])

names = {}
for line in git("rev-list", "--all", "--objects").decode("utf-8", "replace").splitlines():
    sha, _, path = line.partition(" ")
    names[sha] = path or "commit"
found = 0
for sha, path in names.items():
    kind = git("cat-file", "-t", sha).decode().strip()
    if kind == "tree":
        continue
    data = git("cat-file", kind, sha)
    for value, name in values.items():
        if re.search(rb"(?<![A-Za-z0-9])" + re.escape(value.encode()) + rb"(?![A-Za-z0-9])", data):
            found += 1
            print("FOUND a value of %s (%d characters) in %s, object %s" % (name, len(value), path, sha[:10]))
print("%d values, %d objects, %d found" % (len(values), len(names), found))
sys.exit(1 if found else 0)
