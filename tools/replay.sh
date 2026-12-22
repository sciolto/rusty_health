#!/bin/bash
# Runs captured check commands with the Perl plugin and the port.
#   replay.sh nwc_cmds.txt /path/to/rust/binary > result.txt
# One shell quoted command per line. Both plugins get their own state files.
# Credentials are not written to the result, host names are.
umask 077
cmds=$1 rust=$2 dir=${STATEDIR:-$PWD}
[ -r "$cmds" ] && [ -x "$rust" ] || { sed -n '2,5s/^# *//p' "$0" >&2; exit 1; }
mkdir -p "$dir/st_perl" "$dir/st_rust" || exit 1
same=0 diff=0
# seconds of an uptime differ, because one plugin runs after the other
norm() { sed -E 's/(up since [^,|]*[0-9]m )[0-9]+s/\1Xs/g' <<< "$1"; }
while IFS= read -r line <&3; do
  [ -n "$line" ] || continue
  eval "a=($line)"
  show="" hide=0
  for x in "${a[@]:1}"; do
    if [ $hide = 1 ]; then x='***' hide=0
    else case $x in
      --community=*|--community2=*|--username=*|--auth*=*|--priv*=*) x="${x%%=*}=***" ;;
      --community|--community2|-C|--username|--authpassword|--privpassword) hide=1 ;;
    esac; fi
    show+=" $x"
  done
  p=$("${a[@]}" --statefilesdir "$dir/st_perl" </dev/null 2>/dev/null); pc=$?
  r=$("$rust" "${a[@]:1}" --statefilesdir "$dir/st_rust" </dev/null 2>/dev/null); rc=$?
  if [ "$pc|$(norm "$p")" = "$rc|$(norm "$r")" ]; then s=SAME; same=$((same+1)); else s=DIFF; diff=$((diff+1)); fi
  printf '%s%s\n' "$s" "$show"
  [ $s = SAME ] || printf 'PERL rc=%s %s\nRUST rc=%s %s\n' "$pc" "$p" "$rc" "$r"
  echo
done 3< "$cmds"
echo "same: $same, different: $diff" >&2
