use strict; no strict 'refs'; no warnings; use B::Deparse;
my ($f,$out)=@ARGV; open(my $h,'<',$f); my $src=do{local $/;<$h>};
$src =~ s/\njoin\(''.*run_plugin\(\);\s*$/\n/s; eval $src; die $@ if $@;
package Monitoring::GLPlugin::SNMP::MibsAndOids;
our($mibs_and_oids,$mib_ids,$definitions,$requirements);
my $d=B::Deparse->new; my %all=map {$_=>1} keys %$mibs_and_oids,keys %$mib_ids,keys %$definitions,keys %$requirements;
sub esc { my $s=shift; $s='' unless defined $s; $s=~s/\\/\\\\/g; $s=~s/\t/\\t/g; $s=~s/\n/\\n/g; $s }
my %code;
for my $m (sort keys %all){
  my $fn=$m; $fn=~s/[^\w.-]/_/g; open(my $o,'>:raw',"$out/$fn.txt") or die "$fn $!";
  print $o "M\t$m\n";
  print $o "I\t".esc($mib_ids->{$m})."\n" if exists $mib_ids->{$m};
  print $o "R\t$_\n" for @{$requirements->{$m}||[]};
  my $t=$mibs_and_oids->{$m}; print $o "K\n" if $t;
  for (sort keys %{$t||{}}){ my $v=$t->{$_}; if(ref $v eq 'HASH'){ print $o "H\t$_\n"; my $k=$v; print $o "h\t".esc($_)."\t".esc($k->{$_})."\n" for sort keys %$k } else { print $o "O\t$_\t".esc($v)."\n" } }
  my $D=$definitions->{$m}; print $o "X\n" if $D;
  for my $n (sort keys %{$D||{}}){ my $v=$D->{$n};
    if(ref $v eq 'CODE'){ my $c=$d->coderef2text($v); if($c=~/my \$bit_mapping = (\{.*?\});/s){ my $b=eval $1; print $o "B\t$n\n"; print $o "d\t$_\t".esc($b->{$_})."\n" for sort {$a<=>$b} keys %$b } else { print $o "C\t$n\n"; push @{$code{$c}},"$m\::$n" } }
    else { print $o "D\t$n\n"; print $o "d\t".esc($_)."\t".esc($v->{$_})."\n" for sort keys %$v } }
}
for(sort {length $a<=>length $b} keys %code){ my $x=$_; s/^\s*(package|use|no) .*?;\n//mg; print "=== @{$code{$x}}\n$_\n" if length>1050 || $code{$x}[0]!~/^(ARISTA|SNMPv2-TC|ENTITY-S|CISCO-E|HOST|INET-ADDRESS-MIB::InetAddress$|HUAWEI-ENT)/ }
