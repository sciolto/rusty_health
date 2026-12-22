# Instructions

## Build

You need a current stable Rust (developed with 1.95).

    cargo build --release

This binary needs a glibc at least as new as the one of the build machine. For
older systems, build a static one for x86_64 Linux. It was tested on RHEL 8.10.

    rustup target add x86_64-unknown-linux-musl
    cargo build --release --target x86_64-unknown-linux-musl

`--servertype windowslocal` and `solarislocal` check the server on which the
plugin runs, so they need a binary for this system. Nobody has tried this yet.
Build it there with `cargo build --release`, or on Linux with one of the targets
`x86_64-pc-windows-gnu` (needs MinGW), `x86_64-pc-solaris` and
`sparcv9-sun-solaris` (need a linker and the libraries of Solaris). Windows needs
PowerShell 3 or later, Solaris the command `kstat`. Use `--statefilesdir` on
Windows, the default is `/var/tmp/check_nwc_health`.

The result is `target/x86_64-unknown-linux-musl/release/check_nwc_health`.

## Use

    check_nwc_health --hostname HOST --community COMMUNITY --mode MODE

    check_nwc_health --hostname HOST --protocol 3 --username USER \
      --authprotocol sha --authpassword SECRET \
      --privprotocol aes --privpassword SECRET --mode MODE

Exit codes: 0 OK, 1 WARNING, 2 CRITICAL, 3 UNKNOWN. Good modes for a start are
`uptime`, `hardware-health`, `cpu-load`, `memory-usage`, `list-interfaces` and
`interface-usage`.

Modes with counters, like `interface-usage` or `interface-errors`, compare with
the previous run. They need two runs before the values mean anything.

## Try it next to the Perl plugin

The easiest way is `tools/field_test.py`. Clone this repository on the server
which runs the checks, and start it as the user which runs them, or as root:

    tools/field_test.py            # about 20 minutes
    tools/field_test.py --extra    # also modes which are not monitored

It catches the running checks for 10 minutes and runs both plugins twice with a
selection of them, for every type of device. The configuration of the monitoring
and the state files of the production checks are not touched. The devices get
additional SNMP requests, at most 4 at the same time.

`~/nwc_field_test/report.txt` has a summary and the differences, without
credentials, names and addresses of the devices. Names of interfaces, peers or
disks may be left, so read it before you show it to somebody. `private.txt` is
only for you. See `--help` for more options.

To compare a single check by hand:

No change in Icinga or Nagios is necessary. Work as the user which runs the
checks.

1. Clone this repository. `bin/check_nwc_health` is a static binary, nothing has to
   be built. Below it is called `~/nwc_test/check_nwc_health_rs`.
2. Run both plugins with the same options, but **give each one its own
   `--statefilesdir`**, also the Perl one. The default directory is
   `/var/tmp/check_nwc_health`, where your production checks keep their counters.

       mkdir -p ~/nwc_test/state_rust ~/nwc_test/state_perl
       OPTS="--hostname HOST --community COMMUNITY --mode hardware-health"
       ~/nwc_test/check_nwc_health_rs  $OPTS --statefilesdir ~/nwc_test/state_rust; echo "rc=$?"
       /path/to/perl/check_nwc_health  $OPTS --statefilesdir ~/nwc_test/state_perl; echo "rc=$?"

3. Compare exit code, message and performance data. Live counters differ a bit,
   labels and structure must not.
4. Check different devices: small and big ones, SNMP v3, other vendors.

`tools/replay.sh` does this for a list of commands and hides the credentials in
its output:

    tools/replay.sh commands.txt ~/nwc_test/check_nwc_health_rs > result.txt

`tools/bench.py commands.txt BINARY` measures run time, CPU time and memory of both.

The commands contain credentials, and the results host names. Keep them outside of
the repository. `tools/find_secrets.py commands.txt` checks that none of these
values is in any commit.

If they differ, `-vvvvvvvvvvv` (11 times) shows the details. Do not publish them. A walk file makes the difference
reproducible without the device. It contains data of your network, so do not
publish it:

    snmpwalk -On -v2c -c COMMUNITY HOST .1 > device.walk
    check_nwc_health --snmpwalk device.walk --mode hardware-health

"Permission denied" for an executable file often means that the file system is
mounted with `noexec`.

## Release

    tools/release.sh

builds `bin/check_nwc_health` from the last commit. It needs the Rust target
`x86_64-unknown-linux-musl`.

## Test

    cargo test

runs the unit tests and compares with about 500 recorded results of the Perl
plugin (`tests/golden`). It does not need Perl.

### Compare with the Perl plugin

You need Perl with the modules JSON, File::Slurp and Net::SNMP.

    git clone --recurse-submodules https://github.com/lausser/check_nwc_health upstream
    git -C upstream checkout 3325035 && git -C upstream submodule update
    tools/build_oracle.py upstream oracle/check_nwc_health
    cargo build
    PERL5LIB=$PWD/tests/perl python3 tests/compare.py --oracle $PWD/oracle/check_nwc_health --cache cache

* `tests/perl` contains a fake clock for the Perl plugin. The port has one, too,
  but only in debug builds. Do not test release builds with this script.
* `--cache` keeps the slow results of the Perl plugin.
* `--seeds 6` makes more random devices, words at the end select test cases.
* `--golden` writes `tests/golden` again.

The first run takes a few minutes. "reordered" means that the order in Perl is
random, "perl died" that there is nothing to compare with.

### Compare over the network

    python3 -m venv venv
    venv/bin/pip install snmpsim-lextudio==1.1.1 'pysnmp>=6.2,<7' pyasn1==0.6.0
    PERL5LIB=$PWD/tests/perl python3 tests/compare.py --oracle $PWD/oracle/check_nwc_health \
      --cache cache --seeds 1 --live "$PWD/venv/bin/python $PWD/tools/snmpsim_responder.py"

`supportedmibs` and `supportedoids` are reported as different here, because the
Perl plugin runs into the timeout.

### Test data

* `tests/fixtures/*.fx` and `tests/cases/*.txt`: hand written
* `tests/devices.txt`: devices with random values, explained in `tests/fuzz.py`

## Port another vendor

1. `src/devices/generic.rs` recognizes the vendor already (`Other(...)`). Add a
   module for it and call it in `init`.
2. The MIBs are in `data/mibs`. If upstream has new ones, use
   `perl tools/export_mibs.pl oracle/check_nwc_health data/mibs`.
3. Port the components, `src/devices/cisco/small.rs` has short examples.
4. Describe the device in `tests/devices.txt`, compare, then record it with
   `--golden`.
