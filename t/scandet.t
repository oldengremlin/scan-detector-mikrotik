use strict;
use warnings;
use utf8;
use Test::More;
use FindBin;
use File::Temp qw(tempfile);
use lib "$FindBin::Bin/lib";
use RosSim;
binmode Test::More->builder->$_, ':utf8' for qw(output failure_output todo_output);

my $gen  = "$FindBin::Bin/../bin/gen-scandet";
my $base = do { local (@ARGV, $/) = "$FindBin::Bin/../conf/scandet.conf"; <> };

# Згенерувати .rsc з типового конфігу + правки; повертає (rsc, код виходу).
sub gen {
    my ($extra, %o) = @_;
    my $conf = $base;
    for my $k (keys %{ $o{set} // {} }) { $conf =~ s/^$k .*/$k $o{set}{$k}/m or die $k }
    my ($fh, $file) = tempfile(UNLINK => 1);
    print $fh $conf, $extra // '', "\n";
    close $fh;
    my $f = $o{family} // 4;
    my $rsc = qx($^X $gen --config $file --family $f @{[ $o{args} // '' ]} 2>/dev/null);
    return wantarray ? ($rsc, $? >> 8) : $rsc;
}

# Скільки однакових з'єднань із паузою $gap до потрапляння в scan (0 -- ніколи).
sub until_scan {
    my ($s, $gap, %p) = @_;
    for my $n (1 .. 500) {
        return $n if $s->packet(%p) eq 'drop';
        $s->{now} += $gap;
    }
    return 0;
}

my ($levels) = $base =~ /^levels (.*)$/m;
my $nft_levels = '3h 2h30m 2h 1h30m 1h 50m 40m 30m 20m 15m 10m 5m 4m 3m 2m 1m';

# Еталон: каскад scan-detector (gen_cascade_chain): "saddr != @i saddr @i+1 add @i".
sub nft_until_scan {
    my ($gap, $lv) = @_;
    my @t = map { RosSim::secs($_) } split ' ', $lv;
    my @e = (-1) x @t;
    my $now = 0;
    for my $n (1 .. 500) {
        return $n if $e[0] > $now;
        for my $i (0 .. $#t - 1) { $e[$i] = $now + $t[$i] if $e[$i] <= $now && $e[ $i + 1 ] > $now }
        $e[-1] = $now + $t[-1] if $e[-1] <= $now;
        $now += $gap;
    }
    return 0;
}

my $rsc = gen();

subtest 'артефакт' => sub {
    is $rsc, do { local (@ARGV, $/) = "$FindBin::Bin/../dist/scandet-ipv4.rsc"; <> }, 'dist/ відповідає генератору (IPv4)';
    is scalar gen('', family => 6), do { local (@ARGV, $/) = "$FindBin::Bin/../dist/scandet-ipv6.rsc"; <> }, 'dist/ відповідає генератору (IPv6)';
    unlike $rsc, qr/[^\x00-\x7f]/, 'лише ASCII';
    unlike $rsc, qr/action=accept/, 'детектор ніколи нічого не accept-ить';
    my %chain = map { $_ => 1 } $rsc =~ /chain=(\S+)/g;
    ok $chain{$_}, "ланцюг '$_' існує" for do { my %s; grep { !$s{$_}++ } $rsc =~ /jump-target=(\S+)/g };
    my %fill = map { $_ => 1 } $rsc =~ / address-list=(\S+)/g;
    ok $rsc =~ /src-address-list=\Q$_\E /, "список '$_' хтось читає" for sort keys %fill;
    like $rsc, qr/src-address-list=scandet-scan action=drop/, 'scan справді дропається';
};

for my $refresh (0, 1) {
    subtest "драбина тотожна nft, refresh=$refresh" => sub {
        for my $lv ($levels, $nft_levels) {
            my $r = gen('', set => { levels => $lv });
            for my $gap (1, 10, 30, 59, 60, 61, 179, 180, 300, 3600) {
                my $s = RosSim->new($r, refresh => $refresh);
                is until_scan($s, $gap), nft_until_scan($gap, $lv), "...$1, пауза ${gap}s" if $lv =~ /(\S+)$/;
            }
        }
    };
}

subtest 'типова драбина: межа паузи' => sub {
    is until_scan(RosSim->new($rsc), 179), 17, 'раз на 179 с -- ловиться';
    is until_scan(RosSim->new($rsc), 180), 0, 'раз на 180 с -- ні';
};

subtest 'один пакет -- не більше одного кроку' => sub {
    my @f = qw(fin syn rst psh ack urg);
    my %entered;
    for my $state (qw(new invalid)) {
        for my $m (0 .. 63) {
            my $flags = join ',', map { $f[$_] } grep { $m >> $_ & 1 } 0 .. 5;
            my $s = RosSim->new($rsc);
            $s->packet(state => $state, flags => $flags);
            fail "$state/$flags: $s->{adds} кроків" if $s->{adds} > 1;
            $entered{"$state/$flags"} = 1 if $s->{adds};
        }
    }
    ok $entered{$_}, "$_ рахується" for 'new/syn', 'invalid/', 'invalid/fin', 'invalid/fin,psh,urg', 'invalid/fin,syn', 'invalid/syn,rst';
    ok !$entered{$_}, "$_ НЕ рахується (запізнілий пакет легітимної сесії)"
        for 'new/ack', 'new/psh,ack', 'invalid/ack', 'invalid/fin,ack', 'invalid/rst', 'invalid/rst,ack', 'invalid/syn,ack';
};

subtest 'після блокування' => sub {
    my $s = RosSim->new($rsc);
    is until_scan($s, 1), 17, '17-те зʼєднання дропається одразу';
    is $s->level, 'scan', 'джерело в scan';
    is $s->packet(chain => 'forward', proto => 'udp'), 'drop', 'спільний список: forward теж закрито';
    is $s->packet(state => 'established', flags => 'ack'), 'pass', 'встановлене зʼєднання не рветься';
    is $s->packet(src => '203.0.113.6'), 'pass', 'сусідня адреса не зачеплена';
    is $s->packet(iface => 'LAN'), 'pass', 'LAN -- поза наглядом';
    $s->{now} += 31 * 86400;
    is $s->packet, 'pass', 'через 31 день тиші -- амністія';
};

subtest 'списки й винятки' => sub {
    my $s = RosSim->new(scalar gen("trusted 192.0.2.0/24\nblock 198.51.100.7\nexempt tcp/443"));
    is until_scan($s, 1, src => '192.0.2.9'), 0, 'trusted: SYN';
    is until_scan($s, 1, src => '192.0.2.9', state => 'invalid', flags => 'fin'), 0, 'trusted: stealth';
    is until_scan($s, 1, src => '10.1.2.3'), 0, 'ignore';
    is $s->packet(src => '198.51.100.7', state => 'established', flags => 'ack'), 'drop', 'block -- навіть established';
    is until_scan($s, 1, dstport => 443), 0, 'exempt-порт не рахується';
    until_scan($s, 1);
    is $s->packet(dstport => 443), 'drop', 'але заблокованого не пускає';
    is until_scan($s, 1, src => '203.0.113.8', proto => 'udp', srcport => 443), 0, 'запізнілий QUIC';
    is until_scan($s, 1, src => '203.0.113.9', proto => 'udp', srcport => 5555), 17, 'UDP-скан';
};

subtest 'власна адреса роутера' => sub {
    for my $f (4, 6) {
        my $own = $f == 4 ? '203.0.113.1' : '2001:db8::1';
        my $s = RosSim->new(scalar gen('', family => $f), own => [$own]);
        is until_scan($s, 1, src => $own), 0, "IPv$f: не потрапляє в scan";
        is $s->level($own), undef, "IPv$f: і на драбину";
    }
};

subtest 'bypass: відкрито й для заблокованих' => sub {
    my $s = RosSim->new(scalar gen("bypass udp/51820\nexempt tcp/443\ndeny_lists blk"));
    $s->{net} = { %{ $s->{net} }, blk => ['198.51.100.0/24'] };
    my %wg = (proto => 'udp', flags => '', dstport => 51820);
    is until_scan($s, 1, %wg), 0, 'не рахується';
    is until_scan($s, 1), 17, 'решта портів рахується';
    is $s->packet(%wg), 'pass', 'заблокований доходить до bypass-порту';
    is $s->packet(dstport => 443), 'drop', 'але не до exempt-порту';
    is $s->packet(%wg, src => '198.51.100.7'), 'drop', 'deny_lists сильніший';
};

subtest 'чужі списки' => sub {
    my $s = RosSim->new(scalar gen("trusted_lists NOC\ndeny_lists blk"));
    $s->{net} = { %{ $s->{net} }, NOC => ['192.0.2.0/24'], blk => ['192.0.2.0/25', '198.51.100.0/24'] };
    is until_scan($s, 1, src => '192.0.2.9'), 0, 'trusted_lists сильніший за deny_lists';
    is $s->packet(src => '198.51.100.7'), 'drop', 'deny: нове зʼєднання';
    is $s->packet(src => '198.51.100.7', state => 'established', flags => 'ack'), 'pass', 'deny: відповіді на наші зʼєднання проходять';
    is $s->level('198.51.100.7'), undef, 'deny не засмічує драбину';
};

subtest 'tarpit і IPv6' => sub {
    my $s = RosSim->new(scalar gen('', set => { action => 'tarpit' }));
    until_scan($s, 1);
    is $s->packet, 'tarpit', 'TCP -> tarpit';
    is $s->packet(proto => 'udp'), 'drop', 'UDP -> drop';
    my $v6 = gen('trusted 2001:db8:1::/48', set => { action => 'tarpit' }, family => 6);
    unlike $v6, qr/tarpit|\/ip firewall/, 'в IPv6 tarpit нема';
    $s = RosSim->new($v6);
    is until_scan($s, 1, src => '2001:db8:2::1'), 17, 'драбина IPv6';
    is until_scan($s, 1, src => '2001:db8:1::1'), 0, 'trusted IPv6';
};

subtest 'хибний конфіг -- помилка, а не тихий .rsc' => sub {
    my %bad = (
        'невідомий ключ' => ['trustd 192.0.2.1'], 'адреса' => ['block 300.1.1.1'],
        'інʼєкція'       => ['block 1.2.3.4;/system/reset'], 'порт' => ['exempt tcp/70000'], 'bypass' => ['bypass udp/x'],
        'зростання'      => ['', set => { levels => '1m 2m' }], 'тривалість' => ['', set => { scan_timeout => '31x' }],
        'назва списку'   => ['deny_lists a;b'],
        'hook'           => ['', set => { hooks => 'output' }],
    );
    for (sort keys %bad) {
        my ($out, $code) = gen(@{ $bad{$_} });
        ok $code != 0 && $out eq '', $_;
    }
};

done_testing;
