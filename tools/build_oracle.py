#!/usr/bin/env python3
"""Puts the original Perl plugin together, the reference for tests/compare.py.

  git clone --recurse-submodules https://github.com/lausser/check_nwc_health upstream
  tools/build_oracle.py upstream oracle/check_nwc_health

The file must be called check_nwc_health, the plugin derives a class from its
name. CISCO-SDWAN-BFD-MIB is added, which upstream forgot in its Makefile.am.
"""
import os, re, sys

VERSION = "12.18"
BFD = "../GLPlugin/lib/Monitoring/GLPlugin/SNMP/MibsAndOids/CISCOSDWANBFDMIB.pm"
BEFORE = "../GLPlugin/lib/Monitoring/GLPlugin/SNMP/MibsAndOids/CISCOSDWANSECURITYMIB.pm"

if len(sys.argv) != 3:
    sys.exit(__doc__)
src, out = os.path.join(sys.argv[1], "plugins-scripts"), sys.argv[2]


def read(name):
    with open(os.path.join(src, name), encoding="latin-1") as h:
        return h.read()


def modules(var):
    m = re.search(var + r"=\\\n((?:.*\\\n)*.*\n)", read("Makefile.am"))
    return [x.strip(" \\\t") for x in m.group(1).split("\n") if x.strip(" \\\t")]


parts = ["#! /usr/bin/perl -w\n"]
for var in ("GL_MODULES", "EXTRA_MODULES"):
    files = modules(var)
    if BEFORE in files and BFD not in files:
        files.insert(files.index(BEFORE), BFD)
    for f in files:
        s = re.sub(r"^1;", "", read(f), flags=re.M)
        s = re.sub(r"^__END__.*", "", s, flags=re.M | re.S)
        if var == "GL_MODULES":
            s = re.sub(r"^__PACKAGE__.*", "", s, flags=re.M | re.S)
        parts.append(s)
parts.append(read("check_nwc_health.pl").replace("#PACKAGE_VERSION#", VERSION))
os.makedirs(os.path.dirname(os.path.abspath(out)), exist_ok=True)
with open(out, "w", encoding="latin-1") as h:
    h.write("\n".join(parts))
os.chmod(out, 0o755)
