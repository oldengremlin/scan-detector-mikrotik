package RosSim;
# Мінімальний симулятор filter/raw RouterOS: рівно ті матчі й дії, які вживає
# gen-scandet. Незнайоме -- die, щоб тест не "проходив" через недогляд.
# Це МОДЕЛЬ: вона перевіряє логіку правил, а не те, що їх прийме RouterOS.
use strict;
use warnings;
use Socket qw(inet_pton AF_INET AF_INET6);

sub new {
    my ($class, $rsc, %opt) = @_;
    # refresh: чи оновлює повторний add-src-to-address-list таймаут запису
    my $self = bless { chain => {}, list => {}, net => {}, now => 0, refresh => 1, %opt }, $class;
    my $skip = 0;
    for (split /\n/, $rsc) {
        $skip = 1 if /^\} else=\{/;     # гілка для порожнього ланцюга -- дубль
        $skip = 0 if /^\}$/;
        next if $skip;
        next unless m{/(?:ip|ipv6) firewall (filter|raw|address-list) add (.*)};
        my ($table, $rest) = ($1, $2);
        my %r;
        $r{$1} = $2 // $3 while $rest =~ /([\w-]+)=(?:"([^"]*)"|(\S+))/g;
        if ($table eq 'address-list') { push @{ $self->{net}{ $r{list} } }, $r{address}; next }
        my $first = delete $r{'place-before'};
        my $c = $self->{chain}{"$table/$r{chain}"} //= [];
        $first ? unshift @$c, \%r : push @$c, \%r;
    }
    return $self;
}

sub secs {
    my %m = (w => 604800, d => 86400, h => 3600, m => 60, s => 1);
    my ($d, $s) = ($_[0], 0);
    $s += $1 * $m{$2} while $d =~ /(\d+)([wdhms])/g;
    return $s;
}

sub in_net {
    my ($ip, $net) = @_;
    my ($n, $len) = split m{/}, $net;
    my $f = $ip =~ /:/ ? AF_INET6 : AF_INET;
    my $bn = inet_pton($f, $n) // return 0;
    my ($x, $y) = map { unpack 'B*', $_ } inet_pton($f, $ip), $bn;
    $len //= length $x;
    return substr($x, 0, $len) eq substr($y, 0, $len);
}

sub listed {
    my ($self, $list, $ip) = @_;
    return 1 if ($self->{list}{$list}{$ip} // -1) > $self->{now};
    return !!grep { in_net($ip, $_) } @{ $self->{net}{$list} // [] };
}

my %meta = map { $_ => 1 } qw(chain action comment jump-target log log-prefix
                              address-list address-list-timeout);

sub match {
    my ($self, $r, $p) = @_;
    for my $k (grep { !$meta{$_} } keys %$r) {
        my $v = $r->{$k};
        my $ok;
        if    ($k eq 'src-address-list')  { my $neg = $v =~ s/^!//; $ok = ($self->listed($v, $p->{src}) xor $neg) }
        elsif ($k eq 'connection-state')  { $ok = grep { $_ eq $p->{state} } split /,/, $v }
        elsif ($k eq 'src-address-type')  { $ok = $v eq 'local' && grep { $_ eq $p->{src} } @{ $self->{own} // [] } }
        elsif ($k eq 'protocol')          { $ok = $v eq $p->{proto} }
        elsif ($k eq 'in-interface-list') { $ok = $v eq $p->{iface} }
        elsif ($k =~ /^(src|dst)-port$/)  { $ok = grep { $_ == $p->{"$1port"} } split /,/, $v }
        elsif ($k eq 'tcp-flags') {
            my %f = map { $_ => 1 } split /,/, $p->{flags};
            $ok = !grep { /^!(.*)/ ? $f{$1} : !$f{$_} } split /,/, $v;
        }
        else { die "RosSim: невідомий матч '$k'" }
        return 0 unless $ok;
    }
    return 1;
}

sub walk {
    my ($self, $name, $p) = @_;
    my $c = $self->{chain}{$name} or die "RosSim: jump у неіснуючий ланцюг '$name'";
    my ($table) = split m{/}, $name;
    for my $r (@$c) {
        next unless $self->match($r, $p);
        my $a = $r->{action};
        if ($a eq 'add-src-to-address-list') {
            my ($l, $ip) = ($r->{'address-list'}, $p->{src});
            my $alive = ($self->{list}{$l}{$ip} // -1) > $self->{now};
            $self->{list}{$l}{$ip} = $self->{now} + secs($r->{'address-list-timeout'})
                if !$alive || $self->{refresh};
            $p->{adds}++;
        }
        elsif ($a eq 'return') { return }
        elsif ($a eq 'jump')   { my $v = $self->walk("$table/$r->{'jump-target'}", $p); return $v if $v }
        elsif ($a =~ /^(?:drop|tarpit|accept)$/) { return $a }
        else { die "RosSim: невідома дія '$a'" }
    }
    return;
}

# Повертає вердикт (drop/tarpit) або 'pass' -- "далі не наша справа".
sub packet {
    my ($self, %p) = @_;
    my $p = { src => '203.0.113.5', proto => 'tcp', state => 'new', flags => 'syn',
              srcport => 40000, dstport => 22, iface => 'WAN', chain => 'input', adds => 0, %p };
    my $v;
    $v = $self->walk('raw/prerouting', $p) if $self->{chain}{'raw/prerouting'};
    $v //= $self->walk("filter/$p->{chain}", $p) if $self->{chain}{"filter/$p->{chain}"};
    $self->{adds} = $p->{adds};
    return $v // 'pass';
}

# Найглибший активний рівень: 'scan', номер або undef.
sub level {
    my ($self, $ip) = @_;
    $ip //= '203.0.113.5';
    return 'scan' if $self->listed('scandet-scan', $ip);
    for (0 .. 99) { return $_ if $self->listed("scandet-level$_", $ip) }
    return;
}

1;
