// OSPF, step by step: an adjacency and two link failures, in OSPFv2 and OSPFv3.
// Every packet is built as real bytes (RFC 2328 and RFC 5340 formats, checksums
// included) and the same fields drive the header grid and the hex dump.
(function () {
  'use strict';

  var P = typeof module !== 'undefined' && module.exports ? require('./player.js') : window.Protocol;
  var F = P.F;
  var A = P.A;
  var hex = P.hex;
  var ip6 = P.ip6;
  var ipNum = P.ipNum;
  var copy = P.copy;
  var toBytes = P.toBytes;
  var sum16 = P.sum16;

  /* ---------- Checksum ---------- */

  // Fletcher checksum of an LSA, skipping the age field (RFC 2328, 12.1.7).
  var fletcher = function (lsa) {
    var d = lsa.slice(2);
    var c0 = 0;
    var c1 = 0;
    d[14] = 0;
    d[15] = 0;
    d.forEach(function (b) { c0 = (c0 + b) % 255; c1 = (c1 + c0) % 255; });
    var x = ((d.length - 15) * c0 - c1) % 255;
    if (x <= 0) x += 255;
    var y = 510 - c0 - x;
    if (y > 255) y -= 255;
    return x * 256 + y;
  };

  /* ---------- Addressing ---------- */

  var ID = { R1: '1.1.1.1', R2: '2.2.2.2', R3: '3.3.3.3' };
  var IFID = { R1R2: 11, R1R3: 12, R2R1: 21, R2R3: 22, R3R1: 31, R3R2: 32 };
  var NO = '0.0.0.0';
  var pair = function (a, b) { return a < b ? a[1] + b[1] : b[1] + a[1]; };
  var subnet = function (v, a, b) { return v === 3 ? '2001:db8:' + pair(a, b) + '::/64' : '10.0.' + pair(a, b) + '.0/24'; };
  var own = function (v, a, b) { return v === 3 ? 'fe80::' + a[1] : '10.0.' + pair(a, b) + '.' + a[1]; };
  var loop = function (v, r) { return v === 3 ? '2001:db8::' + r[1] : ID[r]; };

  /* ---------- LSAs ---------- */

  var KIND = { 1: 'Router', 2: 'Network', 0x2001: 'Router', 0x2002: 'Network', 0x2009: 'Prefix', 0x0008: 'Link' };
  var FULLKIND = { Prefix: 'Intra-Area-Prefix' };
  var OPT3 = 'V6: include this router when working out IPv6 routes. E: this area accepts external routes. R: the sender forwards traffic, so others may route through it.';

  var lsaHeader = function (l, age) {
    var k = KIND[l.type];
    var idText = {
      Router: l.v === 3 ? 'Zero for a router\u2019s first Router LSA. It no longer repeats the router ID, because the next field already has it.' : 'For a Router LSA, the router ID of whoever wrote it.',
      Network: l.v === 3 ? 'The DR\u2019s Interface ID on this link. In OSPFv2 it is the DR\u2019s address.' : 'For a Network LSA, the DR\u2019s interface address.',
      Prefix: 'Just a number that tells this router\u2019s Prefix LSAs apart.',
      Link: 'The Interface ID of the port the LSA describes.'
    }[k];
    var typeText = {
      Router: 'one router describing its own links.', Network: 'the DR listing every router on a shared link.',
      Prefix: 'the IPv6 prefixes that belong to a router or a shared link.', Link: 'one router introducing itself to the others on the same link.'
    }[k];
    var first = [F(16, 'LS age', 'LS age', age, age, 'Seconds since the LSA was created. Each router adds 1 when it floods the LSA on, and it keeps counting in the database. At 3600 the LSA is thrown away. Age is left out of the checksum so it can change on the way.')];
    first = first.concat(l.v === 3 ? [
      F(16, 'LS type', 'LS type', l.type, hex(l.type, 4), (FULLKIND[k] || k) + ' LSA: ' + typeText + ' The first three bits are new in OSPFv3. The first says what to do if a router doesn\u2019t know the type, and the next two say how far it may travel: ' + (l.type === 8 ? 'this link only.' : 'the whole area.'))
    ] : [
      F(8, 'Options', 'Options', 0x22, '0x22', 'E: this area accepts external routes. DC: the router understands demand circuits.'),
      F(8, 'Type', 'LS type', l.type, l.type, 'Type ' + l.type + ', a ' + k + ' LSA: ' + typeText)
    ]);
    return first.concat([
      A('Link state ID', 'Link state ID', l.id, idText),
      A('Advertising router', 'Advertising router', l.adv, 'The router that wrote the LSA. Nobody else may change it. Type, link state ID and advertising router together identify an LSA.'),
      F(32, 'Sequence number', 'LS sequence number', l.seq, hex(l.seq, 8), 'The version number, starting at 0x80000001. The higher number is the newer copy. If they tie, the higher checksum wins, then a copy at maximum age, then the younger one if the ages differ by more than 15 minutes.'),
      F(16, 'Checksum', 'LS checksum', l.sum || 0, hex(l.sum || 0, 4), 'A Fletcher checksum over the whole LSA except the age. It stays with the LSA from router to router, so corruption inside a router\u2019s memory is caught too.'),
      F(16, 'Length', 'Length', l.len || 0, l.len || 0, 'Bytes in the full LSA, this 20-byte header included.')
    ]);
  };
  // tells: what the LSA says, as [kind, text] tags for the database view.
  var lsa = function (v, type, id, adv, seq, born, tells, body) {
    var l = { v: v, type: type, id: id, adv: adv, seq: seq, born: born, tells: tells, body: body };
    l.len = 20 + toBytes(body).length;
    l.sum = fletcher(toBytes(lsaHeader(l, 0).concat(body)));
    return l;
  };

  var LINKTYPE = { p2p: [1, 'point-to-point'], transit: [2, 'transit'], stub: [3, 'stub'] };
  var METRIC = 'The cost of sending out of this interface. Every link here costs 1.';

  // OSPFv2 link: twelve bytes, holding topology or an address depending on type.
  var link2 = function (n, kind, id, data, metric) {
    var idText = {
      p2p: 'On a point-to-point link this is the neighbour\u2019s router ID. SPF follows it to the next router.',
      transit: 'On a transit network this is the DR\u2019s interface address, which is also the ID of the Network LSA.',
      stub: 'On a stub link this is the subnet itself. There is no router beyond it, so SPF treats it as a leaf.'
    }[kind];
    var t = LINKTYPE[kind];
    return [
      A('Link ID', 'Link ' + n + ': link ID', id, idText),
      A('Link data', 'Link ' + n + ': link data', data, kind === 'stub' ? 'On a stub link this is the subnet mask.' : 'This router\u2019s own interface address, which its neighbours use as the next hop.'),
      F(8, 'Type', 'Link ' + n + ': type', t[0], t[0], 'Type ' + t[0] + ': ' + t[1] + '. The type decides how to read the two fields above.'),
      F(8, 'TOS', 'Link ' + n + ': number of TOS metrics', 0, '0', 'Left over from an older version of the standard. Always 0 today.'),
      F(16, 'Metric', 'Link ' + n + ': metric', metric, metric, metric ? METRIC : 'A loopback costs nothing to reach.')
    ];
  };
  // OSPFv3 link: sixteen bytes of pure topology, with no address anywhere.
  var link3 = function (n, kind, mine, theirs, router) {
    var t = LINKTYPE[kind];
    return [
      F(8, 'Type', 'Link ' + n + ': type', t[0], t[0], 'Type ' + t[0] + ': ' + t[1] + '. The stub type is gone, because subnets are no longer listed here.'),
      F(8, 'Zero', 'Link ' + n + ': unused', 0, '0', 'Always zero.'),
      F(16, 'Metric', 'Link ' + n + ': metric', 1, '1', METRIC),
      F(32, 'Interface ID', 'Link ' + n + ': Interface ID', mine, mine, 'This router\u2019s own number for the port.'),
      F(32, 'Neighbour interface ID', 'Link ' + n + ': neighbour Interface ID', theirs, theirs, kind === 'transit' ? 'The DR\u2019s number for its port on this link. It points to the Network LSA.' : 'The neighbour\u2019s number for its end of the link, learned from its Hellos.'),
      A('Neighbour router ID', 'Link ' + n + ': neighbour router ID', router, kind === 'transit' ? 'The DR\u2019s router ID.' : 'The router at the other end. SPF follows it.')
    ];
  };
  var prefix3 = function (p, la, metric, hasMetric) {
    var a = p.split('/');
    var len = Number(a[1]);
    return [
      F(8, 'Length', p + ': prefix length', len, len, 'Bits in the prefix.'),
      F(8, 'Options', p + ': prefix options', la ? 2 : 0, la ? 'LA' : '0', la ? 'LA: this is a router\u2019s own address, not a subnet.' : 'None set.'),
      hasMetric ? F(16, 'Metric', p + ': metric', metric, metric, metric ? 'The cost to reach the prefix from the router it belongs to.' : 'No extra cost once you have reached the ' + (la ? 'router.' : 'shared link.')) : F(16, 'Zero', p + ': unused', 0, '0', 'Always zero.'),
      F(len, 'Prefix', 'Address prefix', ip6(a[0]).slice(0, len / 8), p, 'Only the bytes that matter are sent: ' + len / 8 + ' for a /' + len + '.')
    ];
  };
  var lsType3 = function (type, id, adv, what) {
    return [
      F(16, 'Referenced type', 'Referenced LS type', type, hex(type, 4), 'These prefixes belong to ' + what + '.'),
      A('Referenced ID', 'Referenced link state ID', id, 'Which LSA they are attached to.'),
      A('Referenced router', 'Referenced advertising router', adv, 'Who wrote that LSA.')
    ];
  };

  // What router r writes about itself. nets: [peer, state], where state is
  //   p2p      a neighbour across a point-to-point link
  //   transit  a shared link with a DR (R2 here)
  //   stub     the interface is up but there is nobody on it
  // OSPFv2 needs one LSA for that. OSPFv3 uses two: links, then addresses.
  var describeRouter = function (v, r, seq, born, nets) {
    var tells = [];
    var body = [];
    var n = 0;
    nets.forEach(function (x) {
      if (x[1] !== 'stub') tells.push(['link', x[1] === 'transit' ? 'on the shared link' : 'link to ' + x[0]]);
    });
    if (v === 3) {
      body = [F(8, 'V E B', 'Flags', 0, '0', 'V, E and B mark a virtual link endpoint, a router that imports external routes and an area border router. This router is none of those.'), F(24, 'Options', 'Options', 0x13, '0x000013', OPT3)];
      nets.forEach(function (x) {
        if (x[1] === 'stub') return;
        n += 1;
        body = body.concat(x[1] === 'transit' ? link3(n, 'transit', IFID[r + x[0]], IFID.R2R1, ID.R2) : link3(n, 'p2p', IFID[r + x[0]], IFID[x[0] + r], ID[x[0]]));
      });
      var list = [[loop(3, r) + '/128', true, 0]];
      nets.forEach(function (x) { if (x[1] !== 'transit') list.push([subnet(3, r, x[0]), false, 1]); });
      var pb = [F(16, 'Prefixes', 'Number of prefixes', list.length, list.length, 'How many prefixes follow.')].concat(lsType3(0x2001, NO, ID[r], 'a Router LSA, so to the router itself'));
      list.forEach(function (p) { pb = pb.concat(prefix3(p[0], p[1], p[2], true)); });
      return [
        lsa(3, 0x2001, NO, ID[r], seq, born, tells.length ? tells : [['none', 'no links yet']], body),
        lsa(3, 0x2009, '0.0.0.1', ID[r], seq, born, list.map(function (p) { return ['addr', p[0]]; }), pb)
      ];
    }
    body = link2(1, 'stub', ID[r], '255.255.255.255', 0);
    n = 1;
    tells.push(['addr', ID[r] + '/32']);
    nets.forEach(function (x) {
      if (x[1] === 'transit') { n += 1; body = body.concat(link2(n, 'transit', own(2, 'R2', 'R1'), own(2, r, x[0]), 1)); return; }
      if (x[1] === 'p2p') { n += 1; body = body.concat(link2(n, 'p2p', ID[x[0]], own(2, r, x[0]), 1)); }
      n += 1;
      body = body.concat(link2(n, 'stub', subnet(2, r, x[0]).split('/')[0], '255.255.255.0', 1));
      tells.push(['addr', subnet(2, r, x[0])]);
    });
    return [lsa(2, 1, ID[r], ID[r], seq, born, tells, [
      F(8, 'V E B', 'Flags', 0, '0', 'V, E and B mark a virtual link endpoint, a router that imports external routes and an area border router. This router is none of those.'),
      F(8, 'Zero', 'Unused', 0, '0', 'Always zero.'),
      F(16, 'Links', 'Number of links', n, n, 'How many links this router describes in the area. Each one takes the next 12 bytes.')
    ].concat(body))];
  };
  // What the DR, R2, writes about the link it shares with R1.
  var describeSegment = function (v, seq, born) {
    var att = [ID.R2, ID.R1].map(function (r) { return A('Attached router', 'Attached router', r, 'A router that is fully adjacent to the DR on this link.'); });
    var who = ['link', 'joins R1 and R2'];
    var net = subnet(v, 'R1', 'R2');
    if (v === 2) return [lsa(2, 2, own(2, 'R2', 'R1'), ID.R2, seq, born, [who, ['addr', net]], [A('Mask', 'Network mask', '255.255.255.0', 'The mask of the shared subnet. Together with the link state ID it gives 10.0.12.0/24.')].concat(att))];
    var port = '0.0.0.' + IFID.R2R1;
    return [
      lsa(3, 0x2002, port, ID.R2, seq, born, [who], [F(8, 'Zero', 'Unused', 0, '0', 'Always zero. In OSPFv2 this row held the subnet mask.'), F(24, 'Options', 'Options', 0x13, '0x000013', OPT3)].concat(att)),
      lsa(3, 0x2009, '0.0.0.2', ID.R2, seq, born, [['addr', net]], [F(16, 'Prefixes', 'Number of prefixes', 1, '1', 'How many prefixes follow.')].concat(lsType3(0x2002, port, ID.R2, 'a Network LSA, so to the shared link'), prefix3(net, false, 0, true)))
    ];
  };
  // OSPFv3 only: a router introducing itself on one link.
  var describeLink = function (r, peer, seq, born) {
    var net = subnet(3, r, peer);
    return lsa(3, 0x0008, '0.0.0.' + IFID[r + peer], ID[r], seq, born, [['addr', own(3, r, peer)], ['addr', net]], [
      F(8, 'Priority', 'Router priority', 128, '128', 'This router\u2019s DR priority on the link.'),
      F(24, 'Options', 'Options', 0x13, '0x000013', OPT3),
      F(128, 'Link-local address', 'Link-local interface address', ip6(own(3, r, peer)), own(3, r, peer), 'The address the neighbours use as their next hop. It appears in no other LSA.'),
      F(32, 'Prefixes', 'Number of prefixes', 1, '1', 'How many prefixes this router has on the link. The DR collects them for its Prefix LSA.')
    ].concat(prefix3(net, false, 0, false)));
  };

  /* ---------- Packets ---------- */

  var TYPES = {
    1: ['Hello', 'Hello'],
    2: ['DBD', 'Database Description'],
    3: ['LSR', 'Link State Request'],
    4: ['LSU', 'Link State Update'],
    5: ['LSAck', 'Link State Acknowledgment']
  };

  // o: type, from, to, says, sections, and optionally lost, open, direct (sent
  // to the neighbour's own address instead of the multicast group).
  var packet = function (v, o) {
    var src = own(v, o.from, o.to);
    var dst = o.direct ? own(v, o.to, o.from) : (v === 3 ? 'ff02::5' : '224.0.0.5');
    var size = v === 3 ? 16 : 24;
    var len = size + o.sections.reduce(function (n, s) { return n + toBytes(s.fields).length; }, 0);
    var head = [
      F(8, 'Version', 'Version', v, v, v === 3 ? 'OSPFv3. Version 2 is the one for IPv4.' : 'OSPFv2, for IPv4. IPv6 uses version 3.'),
      F(8, 'Type', 'Packet type', o.type, o.type, 'Type ' + o.type + ': ' + TYPES[o.type][1] + '. OSPF has five types: Hello, Database Description, Link State Request, Update and Acknowledgment.'),
      F(16, 'Packet length', 'Packet length', len, len, 'Bytes in the OSPF packet, this ' + size + '-byte header included.'),
      A('Router ID', 'Router ID', ID[o.from], 'Who sent it. It looks like an IPv4 address but is only a unique 32-bit name' + (v === 3 ? ', and that is still true in OSPFv3.' : '.')),
      A('Area ID', 'Area ID', NO, 'Area 0, the backbone. If the receiving interface is in another area, the packet is dropped.'),
      F(16, 'Checksum', 'Checksum', 0, '', v === 3 ? 'Covers the whole OSPF packet plus the IPv6 source, destination, length and protocol.' : 'The standard IP checksum over the OSPF packet, leaving out the authentication field.')
    ].concat(v === 3 ? [
      F(8, 'Instance ID', 'Instance ID', 0, '0', 'New in OSPFv3. It lets separate OSPF instances share one link: a router drops packets whose instance isn\u2019t its own.'),
      F(8, 'Zero', 'Unused', 0, '0', 'Always zero. The authentication fields that sat here in OSPFv2 are gone.')
    ] : [
      F(16, 'Auth type', 'Authentication type', 0, '0', '0: no authentication. 1 is a clear-text password and 2 a cryptographic digest. Both ends must match.'),
      F(64, 'Authentication', 'Authentication', [0, 0, 0, 0, 0, 0, 0, 0], '0', 'Empty, because the authentication type is 0.')
    ]);
    var all = [];
    o.sections.forEach(function (s) { all = all.concat(s.fields); });
    var pseudo = v === 3 ? ip6(src).concat(ip6(dst), [0, 0, len >> 8, len & 255, 0, 0, 0, 89]) : [];
    head[5].value = sum16(pseudo.concat(toBytes(head.concat(all))));
    head[5].shown = hex(head[5].value, 4);
    var sections = P.place([{ label: 'OSPF header', fields: head, pick: v === 3 ? 6 : 1 }].concat(o.sections));
    return {
      v: v, type: o.type, from: o.from, to: o.to, src: src, dst: dst, says: o.says, lost: o.lost,
      ip: TYPES[o.type][1] + ' in IPv' + (v === 3 ? 6 : 4) + ': ' + src + ' \u2192 ' + dst + (v === 3 ? ', next header 89, hop limit 1' : ', protocol 89, TTL 1'),
      name: TYPES[o.type][0], sections: sections, bytes: toBytes(head.concat(all)),
      open: o.open || 1
    };
  };

  // Packet builders for one version. age: seconds to add to each LSA's own age.
  var wire = function (v) {
    var label = function (l) { return KIND[l.type] + ' LSA'; };
    var ageOf = function (l, t, extra) { return Math.floor(t - l.born + extra); };
    var headers = function (lsas, t, extra) {
      return lsas.map(function (l) { return { label: label(l) + ' header', fields: lsaHeader(l, ageOf(l, t, extra)), pick: v === 3 ? 1 : 5 }; });
    };
    return {
      hello: function (from, to, nbrs, dr, bdr, says, lost) {
        var who = function (r) { return r ? (v === 3 ? ID[r] : own(2, r, r === 'R1' ? 'R2' : 'R1')) : NO; };
        var drText = function (r, n) { return r ? (v === 3 ? 'The ' + n + '\u2019s router ID. In OSPFv2 this field holds an interface address.' : 'The ' + n + '\u2019s interface address, not its router ID.') : 'Zero: no ' + n + ' is known, or the link is point-to-point and has none.'; };
        var roles = [A('Designated router', 'Designated router', who(dr), drText(dr, 'DR')), A('Backup DR', 'Backup designated router', who(bdr), drText(bdr, 'BDR'))];
        var f = v === 3 ? [
          F(32, 'Interface ID', 'Interface ID', IFID[from + to], IFID[from + to], 'The sender\u2019s own number for this port. It replaces the subnet mask, so a Hello carries no addressing at all.'),
          F(8, 'Priority', 'Router priority', 128, '128', 'Used to elect the DR. The highest wins, and 0 means never. Default values depend on the vendor.'),
          F(24, 'Options', 'Options', 0x13, '0x000013', OPT3 + ' Both ends must agree on E.'),
          F(16, 'Hello interval', 'Hello interval', 10, '10', 'Seconds between Hellos. Must match on both ends.'),
          F(16, 'Dead interval', 'Router dead interval', 40, '40', 'Seconds of silence before the neighbour is declared down. Must match on both ends.')
        ] : [
          A('Network mask', 'Network mask', '255.255.255.0', 'Must match the receiver\u2019s mask on Ethernet, or the Hello is dropped. Point-to-point links ignore it.'),
          F(16, 'Hello interval', 'Hello interval', 10, '10', 'Seconds between Hellos. Must match on both ends.'),
          F(8, 'Options', 'Options', 2, '0x02', 'E: this area accepts external routes, so it is not a stub area. Both ends must agree.'),
          F(8, 'Priority', 'Router priority', 128, '128', 'Used to elect the DR. The highest wins, and 0 means never. Default values depend on the vendor.'),
          F(32, 'Router dead interval', 'Router dead interval', 40, '40', 'Seconds of silence before the neighbour is declared down. Must match on both ends.')
        ];
        f = f.concat(roles);
        nbrs.forEach(function (n) {
          f.push(A('Neighbour', 'Neighbour', ID[n], 'A router whose Hello was heard here within the dead interval. When a router finds its own ID in this list, it knows the link works both ways.'));
        });
        return packet(v, { type: 1, from: from, to: to, says: says, lost: lost, sections: [{ label: 'Hello', fields: f, pick: nbrs.length ? (dr ? 5 : 7) : 0 }] });
      },
      dbd: function (from, to, flags, seq, lsas, t, says) {
        var names = [flags & 4 ? 'I' : '', flags & 2 ? 'M' : '', flags & 1 ? 'MS' : ''].filter(Boolean).join(' ') || 'none';
        var mtu = F(16, 'Interface MTU', 'Interface MTU', 1500, '1500', 'The largest IP packet this interface can send whole. If it is larger than the receiver can accept, the receiver drops the packet and the pair never gets past ExStart.');
        var fl = F(8, 'Flags', 'I, M and MS bits', flags, names, 'I: first packet of the exchange. M: more to follow. MS: the sender is master. Set here: ' + names + '.');
        var zero = function () { return F(8, 'Zero', 'Unused', 0, '0', 'Always zero.'); };
        var f = v === 3 ? [zero(), F(24, 'Options', 'Options', 0x13, '0x000013', OPT3), mtu, zero(), fl] : [mtu, F(8, 'Options', 'Options', 2, '0x02', 'E: the area accepts external routes.'), fl];
        f.push(F(32, 'DD sequence number', 'DD sequence number', seq, seq, 'Chosen by the master and raised by one for each packet. The slave repeats it, which is how the master knows its packet arrived.'));
        return packet(v, { type: 2, from: from, to: to, direct: true, says: says, sections: [{ label: 'Database description', fields: f, pick: v === 3 ? 4 : 2 }].concat(headers(lsas, t, 0)) });
      },
      lsr: function (from, to, lsas, says) {
        var f = [];
        lsas.forEach(function (l) {
          if (v === 3) f.push(F(16, 'Zero', 'Unused', 0, '0', 'Always zero.'), F(16, 'LS type', 'LS type', l.type, hex(l.type, 4), 'Asking for a ' + label(l) + '.'));
          else f.push(F(32, 'LS type', 'LS type', l.type, l.type, 'Asking for a type ' + l.type + ' LSA, a ' + label(l) + '.'));
          f.push(A('Link state ID', 'Link state ID', l.id, 'Which one.'), A('Advertising router', 'Advertising router', l.adv, 'Written by whom. There is no sequence number here: the request means \u201csend your newest copy\u201d.'));
        });
        return packet(v, { type: 3, from: from, to: to, direct: true, says: says, sections: [{ label: 'Request', pick: v === 3 ? 2 : 1, fields: f }] });
      },
      lsu: function (from, to, lsas, t, extra, says, direct) {
        return packet(v, {
          type: 4, from: from, to: to, direct: direct, says: says, open: 2,
          sections: [{ label: 'Update', pick: 0, fields: [F(32, 'Number of LSAs', 'Number of LSAs', lsas.length, lsas.length, 'How many full LSAs follow in this packet.')] }].concat(lsas.map(function (l) {
            var h = lsaHeader(l, ageOf(l, t, extra));
            h.forEach(function (f) { f.head = true; });
            return { label: label(l) + (l.type === 0x2009 ? (l.id === '0.0.0.2' ? ' (link)' : ' (router)') : ''), fields: h.concat(copy(l.body)), pick: v === 3 ? 4 : 5 };
          }))
        });
      },
      ack: function (from, to, lsas, t, extra, says) {
        return packet(v, { type: 5, from: from, to: to, says: says, sections: headers(lsas, t, extra) });
      }
    };
  };

  /* ---------- Scenarios ---------- */

  // The state after each step:
  //   nbr   R1 and R2's state for each other
  //   db    the LSAs each router holds
  //   route how R1 reaches R2's loopback
  var expand = function (sc) {
    return P.expand(sc, function (s) {
      var n = { nbr: { R1: s.nbr.R1, R2: s.nbr.R2 }, db: {}, route: s.route, flow: s.flow, fault: s.fault, role: s.role };
      Object.keys(s.db).forEach(function (r) { n.db[r] = s.db[r].slice(); });
      return n;
    });
  };
  var keyOf = function (l) { return l.type + ' ' + l.id + ' ' + l.adv; };
  var install = function (n, r, lsas) {
    lsas.forEach(function (l) {
      n.db[r] = n.db[r].filter(function (e) { return keyOf(e) !== keyOf(l); }).concat(l);
    });
  };
  var both = function (n, st) { n.nbr = { R1: st, R2: st }; };

  var adjacency = function (v) {
    var six = v === 3;
    var w = wire(v);
    var S = 0x80000001;
    var ALL = six ? 'ff02::5' : '224.0.0.5';
    var d1 = describeRouter(v, 'R1', S, 0, [['R2', 'stub']]);
    var d2 = describeRouter(v, 'R2', S, 0, [['R1', 'stub']]);
    var k1 = six ? [describeLink('R1', 'R2', S, 2)] : [];
    var k2 = six ? [describeLink('R2', 'R1', S, 0)] : [];
    var a1 = d1.concat(k1);
    var a2 = d2.concat(k2);
    var n1 = describeRouter(v, 'R1', S + 1, 40, [['R2', 'transit']]);
    var n2 = describeRouter(v, 'R2', S + 1, 40, [['R1', 'transit']]);
    var seg = describeSegment(v, S, 40);
    var x1 = 48213977;
    var x2 = 90417326;
    var drName = six ? '2.2.2.2' : '10.0.12.2';
    var bdrName = six ? '1.1.1.1' : '10.0.12.1';

    return expand({
      key: 'adjacency', tab: 'Becoming neighbours', layout: 'pair', v: v,
      start: { nbr: { R1: 'Down', R2: 'Down' }, db: { R1: d1, R2: d2 }, route: null, flow: null, fault: null, role: null },
      steps: [
        { t: 0, title: 'OSPF starts on both routers',
          text: 'R1 and R2 share an Ethernet link in area 0. Each has described itself in its own database and has never heard of the other.',
          note: six && 'Each describes itself in two LSAs: a Router LSA for its links, empty for now, and a Prefix LSA for its addresses. OSPFv2 puts both in the Router LSA. The router ID is still a 32-bit number, so a router with no IPv4 address must be given one.',
          wait: 'the first Hello.',
          stuck: six ? 'If no neighbour ever appears, the Hellos are lost or rejected. Area, instance ID, and Hello and dead intervals must match. Prefixes don\u2019t have to, because the Hello carries none.' : 'If no neighbour ever appears, the Hellos are lost or rejected. Area, subnet mask, Hello and dead intervals and authentication must all match.' },
        { t: 0, title: 'R1 says Hello',
          text: 'R1 multicasts a Hello to ' + ALL + ', the address every OSPF router listens on. R2 now knows R1 exists, but not whether R1 can hear it, so it goes to Init.',
          note: six && 'The Hello comes from R1\u2019s link-local address, fe80::1, and has an Interface ID where the subnet mask used to be. OSPFv3 runs per link, not per subnet.',
          wait: 'a Hello from R2 that names R1.',
          stuck: 'Stuck in Init means Hellos arrive in one direction only. Look for a filter, or lost multicast, on the way back.',
          groups: [[w.hello('R1', 'R2', [], null, null, 'I\u2019m 1.1.1.1. I haven\u2019t heard anyone yet.')]],
          change: function (n) { n.nbr = { R1: 'Down', R2: 'Init' }; install(n, 'R2', k2); } },
        { t: 2, title: 'R2 replies and names R1',
          text: 'R1 finds its own router ID in R2\u2019s neighbour list. That proves the link works both ways, so R1 passes straight through Init to 2-Way.',
          note: six && 'Now that the link has two routers, each has written a Link LSA with its link-local address and the prefix it uses here. It never travels beyond this link.',
          wait: 'R1\u2019s next Hello, so that R2 gets the same proof.',
          groups: [[w.hello('R2', 'R1', ['R1'], null, null, 'I\u2019m 2.2.2.2. I can hear 1.1.1.1.')]],
          change: function (n) { n.nbr = { R1: '2Way', R2: 'Init' }; install(n, 'R1', k1); } },
        { t: 10, title: 'Now both are in 2-Way',
          text: 'On Ethernet the routers must agree on a designated router (DR) before they go further. They listen for one dead interval first, in case a DR is already there.',
          wait: 'the 40-second wait timer, which started with the interface.',
          stuck: '2-Way isn\u2019t always a fault. On a link with four or more routers, any two that are neither DR nor BDR stay in 2-Way for good.',
          timers: [['Wait timer, both routers', 30, 40]],
          groups: [[w.hello('R1', 'R2', ['R2'], null, null, 'I\u2019m 1.1.1.1. I can hear 2.2.2.2.')]],
          change: function (n) { both(n, '2Way'); } },
        { t: 40, title: 'The wait ends: R2 becomes DR',
          text: 'The priorities are equal, so the higher router ID wins. R2 is DR and R1 is backup (BDR). Now they can start comparing databases.',
          note: six && 'The DR and BDR fields hold router IDs. In OSPFv2 they hold interface addresses.',
          wait: 'agreement on who leads the exchange.',
          stuck: 'A link with only two routers doesn\u2019t need a DR. Declaring it point-to-point on both ends skips the election and this 40-second wait.',
          timers: [['Wait timer, both routers', 0, 40]],
          groups: [[w.hello('R2', 'R1', ['R1'], 'R2', 'R1', 'I\u2019m the DR. ' + bdrName + ' is my backup.'), w.hello('R1', 'R2', ['R2'], 'R2', 'R1', 'Agreed. ' + drName + ' is the DR.')]],
          change: function (n) { both(n, 'ExStart'); n.role = { R1: 'BDR', R2: 'DR' }; } },
        { t: 40, title: 'Who leads the exchange?',
          text: 'Each router claims to be master in an empty Database Description packet and proposes a sequence number. The higher router ID wins again, so R1 gives way and is first into Exchange.',
          wait: 'R1 to answer with R2\u2019s sequence number.',
          stuck: 'Stuck in ExStart is often an MTU mismatch. The side with the smaller MTU drops the other\u2019s Database Description packets.',
          groups: [[w.dbd('R1', 'R2', 7, x1, [], 40, 'I\u2019ll lead. We start at ' + x1 + '.'), w.dbd('R2', 'R1', 7, x2, [], 40, 'No, I\u2019ll lead. We start at ' + x2 + '.')]],
          change: function (n) { n.nbr = { R1: 'Exchange', R2: 'ExStart' }; } },
        { t: 40, title: 'R1 gives way and lists what it has',
          text: 'R1 uses R2\u2019s number, clears the MS bit and adds the header of ' + (six ? 'each of the three LSAs' : 'the one LSA') + ' it holds. R2 takes that as agreement and enters Exchange.',
          note: six && 'The LS type grew to 16 bits, and its first bits say how far an LSA may travel. Types 0x2001 and 0x2009 cross the area. Type 0x0008, the Link LSA, stays on this link.',
          wait: 'R2\u2019s list.',
          groups: [[w.dbd('R1', 'R2', 0, x2, a1, 40, six ? 'You lead. I hold three LSAs, and here are their headers.' : 'You lead. I hold one LSA, and here is its header.')]],
          change: function (n) { n.nbr = { R1: 'Exchange', R2: 'Exchange' }; } },
        { t: 40, title: 'R2 lists what it has',
          text: 'Only headers cross the link, because a header is enough to tell whether you already hold that version. Each side finds ' + (six ? 'three LSAs' : 'one LSA') + ' it is missing, and both enter Loading.',
          wait: 'the missing LSAs.',
          groups: [
            [w.dbd('R2', 'R1', 1, x2 + 1, a2, 40, six ? 'I hold three too. That\u2019s all I have.' : 'I hold one too. That\u2019s all I have.')],
            [w.dbd('R1', 'R2', 0, x2 + 1, [], 40, 'Got it. Nothing more from me.')]
          ],
          change: function (n) { both(n, 'Loading'); } },
        { t: 40, title: 'Each asks for what it lacks',
          text: 'A Link State Request names each LSA by type, ID and author. It doesn\u2019t name a version: it means \u201csend your newest copy\u201d.',
          wait: 'the full LSAs.',
          stuck: 'Stuck in Loading means the requests aren\u2019t being answered, or the bigger update packets are lost or corrupted on the way.',
          groups: [[w.lsr('R1', 'R2', a2, six ? 'Send me these three LSAs from 2.2.2.2.' : 'Send me 2.2.2.2\u2019s Router LSA.'), w.lsr('R2', 'R1', a1, six ? 'Send me these three LSAs from 1.1.1.1.' : 'Send me 1.1.1.1\u2019s Router LSA.')]] },
        { t: 40, title: 'The LSAs arrive: Full',
          text: 'Both databases now match, which is what Full means. OSPF acknowledges each LSA itself, because it runs directly on IP (protocol 89) with no TCP underneath to resend anything.',
          wait: '',
          groups: [
            [w.lsu('R2', 'R1', a2, 40, 1, six ? 'Here are my three LSAs.' : 'Here is my Router LSA.', true), w.lsu('R1', 'R2', a1, 40, 1, six ? 'And here are mine.' : 'And here is mine.', true)],
            [w.ack('R1', 'R2', a2, 40, 1, 'Received.'), w.ack('R2', 'R1', a1, 40, 1, 'Received.')]
          ],
          change: function (n) { both(n, 'Full'); install(n, 'R1', a2); install(n, 'R2', a1); } },
        { t: 40.3, title: 'The map changes, and a route appears',
          text: six
            ? 'Both Router LSAs now show the link. As DR, R2 adds a Network LSA saying who is on it and a Prefix LSA saying which subnet it uses. SPF runs a moment later and finds the route.'
            : 'The routers rewrite their LSAs to show the new link, with sequence numbers one higher. As DR, R2 adds a Network LSA listing who is on it. SPF runs a moment later and finds the route.',
          note: six && 'The shape of the network and its addresses travel separately, so a new address never looks like a new shape. In OSPFv2 one Network LSA says both. The next hop is now a link-local address.',
          wait: '',
          groups: [
            [w.lsu('R2', 'R1', [n2[0]].concat(seg, n2.slice(1)), 40, 1, 'I\u2019m on a shared link, and here is what is on it.'), w.lsu('R1', 'R2', n1, 40, 1, 'I\u2019m on that shared link too.')],
            [w.ack('R1', 'R2', [n2[0]].concat(seg, n2.slice(1)), 40, 1, 'Received.'), w.ack('R2', 'R1', n1, 40, 1, 'Received.')]
          ],
          change: function (n) {
            ['R1', 'R2'].forEach(function (r) { install(n, r, n1.concat(n2, seg)); });
            n.route = [own(v, 'R2', 'R1'), 1];
            n.flow = { path: ['R1', 'R2'], ok: true };
          } },
        { t: 50, title: 'From here on, only Hellos',
          text: 'A Hello every 10 seconds resets the other side\u2019s 40-second dead timer. The standard has each router resend its LSAs every 30 minutes, well before they expire at 60.',
          note: six && 'Nothing new here. The neighbour states, flooding, timers and SPF all work as they do in OSPFv2.',
          wait: 'the next change. Try one of the two failures above.',
          timers: [['R1\u2019s dead timer for R2', 40, 40], ['R2\u2019s dead timer for R1', 40, 40]],
          groups: [[w.hello('R1', 'R2', ['R2'], 'R2', 'R1', 'Still here.'), w.hello('R2', 'R1', ['R1'], 'R2', 'R1', 'Still here.')]] }
      ]
    });
  };

  // Both failures share the triangle and the flooding that follows detection.
  var failure = function (silent, v) {
    var six = v === 3;
    var w = wire(v);
    var S = 0x80000005;
    var T = silent ? 40 : 0;
    var far = loop(v, 'R2');
    var full = { R1: [['R2', 'p2p'], ['R3', 'p2p']], R2: [['R1', 'p2p'], ['R3', 'p2p']], R3: [['R1', 'p2p'], ['R2', 'p2p']] };
    var old = { R1: describeRouter(v, 'R1', S, -1204, full.R1), R2: describeRouter(v, 'R2', S, -1187, full.R2), R3: describeRouter(v, 'R3', S, -1198, full.R3) };
    // A dead neighbour takes the link out of the LSA. The subnet stays while the
    // interface is up, and goes with it when the interface is down.
    var left = silent ? 'stub' : null;
    var write = function (r, peer) {
      var l = describeRouter(v, r, S + 1, T, (left ? [[peer, left]] : []).concat([['R3', 'p2p']]));
      return silent ? l.slice(0, 1) : l;
    };
    var new1 = write('R1', 'R2');
    var new2 = write('R2', 'R1');
    var everything = old.R1.concat(old.R2, old.R3);
    var size = old.R1[0].len + ' to ' + new1[0].len + ' bytes';
    var several = new1.length > 1;
    var lostHellos = function () {
      return [[w.hello('R1', 'R2', ['R2'], null, null, 'Still here.', true), w.hello('R2', 'R1', ['R1'], null, null, 'Still here.', true)]];
    };
    var dead = function (n) { return [['R1\u2019s dead timer for R2', n, 40], ['R2\u2019s dead timer for R1', n, 40]]; };

    var detect = silent ? [
      { t: 0, title: 'Before the failure',
        text: 'Three routers, all Full, with a switch between R1 and R2. Traffic from R1 to ' + far + ' takes the direct path. The links are point-to-point, so there is no DR.',
        wait: 'trouble.' },
      { t: 0, title: 'The VLAN is removed from the switch',
        text: 'R1 and R2 can no longer reach each other, but both of their ports are still up. Neither router has noticed: the state is Full, the route is unchanged, and the traffic dies in the switch.',
        wait: 'the dead timers. Nothing else will reveal this.',
        timers: dead(40),
        change: function (n) { n.fault = 'switch'; n.flow = { path: ['R1', 'SW'], ok: false }; } },
      { t: 10, title: 'The first Hello goes missing',
        text: 'Each router keeps sending Hellos and neither hears one. A single missed Hello proves nothing, so OSPF keeps the neighbour and lets the timer run.',
        wait: 'the dead timers.', timers: dead(30), groups: lostHellos() },
      { t: 30, title: 'Three missed, and still Full',
        text: 'For half a minute both routers have called each other Full while every packet between them was lost. The databases match too, but they describe a link that no longer works.',
        wait: 'the last 10 seconds.',
        stuck: 'This is the case BFD exists for. At 300 ms with a multiplier of 3 it would have reported the failure in about 0.9 seconds.',
        timers: dead(10), groups: lostHellos() },
      { t: 40, title: 'The dead timer expires',
        text: 'Forty seconds without a Hello, so both routers go from Full straight to Down and delete the neighbour. Only now does OSPF start to repair the path.',
        wait: 'the news to reach everyone.', timers: dead(0),
        change: function (n) { both(n, 'Down'); } }
    ] : [
      { t: 0, title: 'Before the failure',
        text: 'Three routers, all Full. Traffic from R1 to ' + far + ' takes the direct link. The links are point-to-point, so there is no DR.',
        note: six && 'Each router fills two rows of the database below, one for links and one for addresses. Link LSAs are left out of the table, because they never leave their own link.',
        wait: 'trouble.' },
      { t: 0, title: 'The cable is cut',
        text: 'Both routers lose the signal, so both interfaces go down. OSPF doesn\u2019t wait for the dead timer: with the interface gone, the neighbour goes from Full straight to Down.',
        wait: 'the news to reach everyone.',
        change: function (n) { n.fault = 'cable'; n.flow = { path: ['R1', 'R2'], ok: false }; both(n, 'Down'); } }
    ];
    var rewrite = six
      ? (silent
        ? 'Each writes a new Router LSA without the lost link and floods it to R3. The LSA shrinks from ' + size + '.'
        : 'Each writes a new Router LSA without the lost link and a new Prefix LSA without its subnet, and floods both to R3. The Router LSA shrinks from ' + size + '.')
      : 'Each writes a new version of its Router LSA without the lost link and floods it to R3. The LSA shrinks from ' + size + (silent ? '. The subnet 10.0.12.0/24 is still listed, because the interface is still up.' : ', because the link and its subnet are both gone.');

    return expand({
      key: silent ? 'silent-failure' : 'cable-cut', tab: silent ? 'Silent failure' : 'Cable cut',
      layout: silent ? 'switched' : 'triangle', v: v,
      start: { nbr: { R1: 'Full', R2: 'Full' }, db: { R1: everything, R2: everything, R3: everything }, route: [own(v, 'R2', 'R1'), 1], flow: { path: ['R1', 'R2'], ok: true }, fault: null, role: null },
      steps: detect.concat([
        { t: T, title: 'R1 and R2 rewrite their LSAs', text: rewrite,
          note: six && (silent
            ? 'The Prefix LSAs don\u2019t change at all. The ports are still up, so their subnet is still valid, and only the shape of the network is different.'
            : 'The shape and the addresses both changed, so both LSAs need a new version. Compare this with the silent failure, where only one does.'),
          wait: 'R3 to pass them on.',
          groups: [[w.lsu('R1', 'R3', new1, T, 1, 'New version: I no longer have a link to 2.2.2.2.'), w.lsu('R2', 'R3', new2, T, 1, 'New version: I no longer have a link to 1.1.1.1.')]],
          change: function (n) { install(n, 'R1', new1); install(n, 'R2', new2); install(n, 'R3', new1.concat(new2)); } },
        { t: T, title: 'R3 checks the version, then floods',
          text: 'R3 holds sequence ' + hex(S, 8) + ' and receives ' + hex(S + 1, 8) + ', so the new ' + (several ? 'copies replace the old ones' : 'copy replaces the old one') + '. It sends each LSA on, but never back out of the interface it arrived on.',
          wait: 'SPF, which routers usually hold back for a moment so that several changes can share one run.',
          groups: [[w.lsu('R3', 'R2', new1, T, 2, 'R1 has a new version. Passing it on.'), w.lsu('R3', 'R1', new2, T, 2, 'R2 has a new version. Passing it on.')]],
          change: function (n) { install(n, 'R2', new1); install(n, 'R1', new2); } },
        { t: T + 0.2, title: 'SPF runs and the traffic moves',
          text: 'Every router recalculates from its own copy of the map. R1 now reaches ' + far + ' through R3 at cost 2. ' + (silent
            ? 'The outage lasted about 40 seconds, and nearly all of it was spent noticing.'
            : 'The outage lasted a fraction of a second.'),
          note: six && 'SPF works on router IDs and Interface IDs alone. The prefixes are attached to the finished tree afterwards.',
          wait: '',
          stuck: 'SPF uses a link only if both ends list it. Either router\u2019s new LSA would have been enough to take the link off the map.',
          change: function (n) { n.route = [own(v, 'R3', 'R1'), 2]; n.flow = { path: ['R1', 'R3', 'R2'], ok: true }; } },
        { t: T + 1, title: 'Every LSA is acknowledged',
          text: 'Routers may hold an acknowledgement briefly to group several, so these can arrive after the traffic has moved. An LSA that isn\u2019t acknowledged is sent again, typically after 5 seconds.',
          wait: 'the link to come back.',
          groups: [
            [w.ack('R3', 'R1', new1, T, 1, 'I have your new version.'), w.ack('R3', 'R2', new2, T, 1, 'I have your new version.')],
            [w.ack('R1', 'R3', new2, T, 2, 'I have R2\u2019s new version.'), w.ack('R2', 'R3', new1, T, 2, 'I have R1\u2019s new version.')]
          ] }
      ])
    });
  };

  var versions = {
    2: [adjacency(2), failure(false, 2), failure(true, 2)],
    3: [adjacency(3), failure(false, 3), failure(true, 3)]
  };

  // Used by the tests, which run this file without a page.
  if (typeof module !== 'undefined' && module.exports) { module.exports = versions; return; }

  /* ---------- Page ---------- */

  var LADDER = ['Down', 'Init', '2Way', 'ExStart', 'Exchange', 'Loading', 'Full'];
  var esc = P.esc;
  var text = P.text;
  var line = P.line;
  var between = P.between;
  var cross = P.cross;

  var view = function (ctx) {
    var $ = ctx.$;
    var ui = ctx.ui;
    var scen = ctx.scen;
    var before = ctx.before;
    var stage = ctx.stage;

    /* Stage */

    var geo = null;
    var layout = function () {
      var w = Math.max(300, stage.clientWidth);
      var x = Math.max(46, w * 0.13);
      var pair = scen().layout === 'pair';
      var y = pair ? 66 : 200;
      geo = { w: w, h: pair ? 122 : 256, r: 25, at: { R1: [x, y], R2: [w - x, y], R3: [w / 2, 42], SW: [w / 2, y] } };
    };
    var draw = function (s) {
      var g = geo.at;
      var kind = scen().layout;
      var cut = s.fault === 'cable';
      var mid = between(g.R1, g.R2, 0.5);
      var o = '';
      o += line(g.R1, g.R2, 'player-link' + (cut ? ' is-cut' : ''));
      if (kind !== 'pair') o += line(g.R1, g.R3, 'player-link') + line(g.R3, g.R2, 'player-link');
      if (s.flow) {
        o += '<polyline class="player-flow' + (s.flow.ok ? '' : ' is-lost') + '" points="' + s.flow.path.map(function (n) { return g[n].join(','); }).join(' ') + '"/>';
      }
      var y = g.R1[1];
      var e = geo.r + 7;
      // Each end shows what names it: the host part in v2, the Interface ID in v3.
      var end = function (a, b) { return ui.v === 3 ? 'intf ' + IFID[a + b] : '.' + a[1]; };
      o += text(g.R1[0] + e, y - 9, end('R1', 'R2'), 'player-if', 'start') + text(g.R2[0] - e, y - 9, end('R2', 'R1'), 'player-if', 'end');
      o += text(mid[0], y + (kind === 'switched' ? 34 : 22), subnet(ui.v, 'R1', 'R2'), 'player-if');
      if (kind !== 'pair') {
        [['R1', -1, 'end'], ['R2', 1, 'start']].forEach(function (c) {
          [[0.24, end(c[0], 'R3')], [0.54, subnet(ui.v, c[0], 'R3')], [0.8, end('R3', c[0])]].forEach(function (l) {
            var p = between(g[c[0]], g.R3, l[0]);
            o += text(p[0] + c[1] * 11, p[1] + 1, l[1], 'player-if', c[2]);
          });
        });
      }
      if (kind === 'switched') {
        o += '<rect class="player-node" x="' + (mid[0] - 25) + '" y="' + (y - 14) + '" width="50" height="28"/>' + text(mid[0], y + 5, 'SW1', 'player-name');
      }
      if (cut) o += cross(mid);
      if (s.fault === 'switch') o += cross([mid[0], y - 28]);
      Object.keys(s.db).forEach(function (r) {
        var p = g[r];
        o += '<circle class="player-node" cx="' + p[0] + '" cy="' + p[1] + '" r="' + geo.r + '"/>' + text(p[0], p[1] + 5, r, 'player-name');
        if (r === 'R3') o += text(p[0] + geo.r + 8, p[1] - 8, ID[r], 'player-id', 'start');
        else o += text(p[0], p[1] + geo.r + 17, ID[r], 'player-id');
        if (s.role) o += text(p[0], p[1] - geo.r - 9, s.role[r], 'player-role');
      });
      stage.innerHTML = '<svg viewBox="0 0 ' + geo.w + ' ' + geo.h + '" width="' + geo.w + '" height="' + geo.h + '" role="img" aria-label="' + esc(describe(s)) + '">' + o + '<g class="player-air"></g></svg>';
    };
    var describe = function (s) {
      var d = { pair: 'R1 and R2 on one Ethernet link.', triangle: 'R1, R2 and R3 connected in a triangle.', switched: 'R1, R2 and R3 in a triangle, with switch SW1 between R1 and R2.' }[scen().layout];
      if (s.fault === 'cable') d += ' The cable between R1 and R2 is cut.';
      if (s.fault === 'switch') d += ' The VLAN is missing on SW1.';
      if (s.flow) d += s.flow.ok ? ' Traffic flows ' + s.flow.path.join(' to ') + '.' : ' Traffic from R1 to R2 is lost.';
      return d;
    };

    // Packets in the air. f runs from 0 to 1 along the link; opposite directions
    // are offset so that they pass each other.
    var air = function (group, f) {
      var g = stage.querySelector('.player-air');
      if (!g) return;
      g.innerHTML = group.map(function (p) {
        var a = geo.at[p.from];
        var b = geo.at[p.to];
        var len = Math.hypot(b[0] - a[0], b[1] - a[1]);
        var edge = geo.r / len;
        var w = p.name.length * 7.2 + 14;
        // A lost packet stops at the switch, 25 px either side of the middle.
        var end = p.lost ? 0.5 - (29 + w / 2) / len : 1 - edge;
        var c = between(a, b, edge + (end - edge) * f);
        var side = !p.lost && group.some(function (q) { return q.from === p.to && q.to === p.from; }) ? 13 : 0;
        var x = c[0] + (b[1] - a[1]) / len * side;
        var y = c[1] - (b[0] - a[0]) / len * side;
        return '<g class="player-pkt' + (p.lost && f > 0.92 ? ' is-lost' : '') + '"><rect x="' + (x - w / 2) + '" y="' + (y - 11) + '" width="' + w + '" height="22" rx="2"/>' + text(x, y + 4, p.name, 'player-pkt-t') + '</g>';
      }).join('');
    };
    /* State ladder */

    var rail = $('.player-rail');
    var ladder = function (s) {
      ['R1', 'R2'].forEach(function (r) {
        var at = LADDER.indexOf(s.nbr[r]);
        var m = rail.querySelector('[data-r="' + r + '"]');
        m.style.setProperty('--at', at);
        m.setAttribute('aria-label', r + ' sees ' + (r === 'R1' ? 'R2' : 'R1') + ' as ' + LADDER[at].replace('2Way', '2-Way'));
        rail.querySelectorAll('.player-rung').forEach(function (b, i) { b.classList.toggle('is-' + r, i === at); });
      });
    };

    /* Database: one row per LSA, one column per router, showing the version held */

    var ORDER = ['Router', 'Network', 'Prefix', 'Link'];
    var held = function (s, r, k) { return s.db[r].filter(function (l) { return keyOf(l) === k; })[0]; };
    var database = function (s) {
      var routers = Object.keys(s.db);
      var rows = {};
      routers.forEach(function (r) {
        s.db[r].forEach(function (l) { var k = keyOf(l); if (!rows[k] || rows[k].seq < l.seq) rows[k] = l; });
      });
      var keys = Object.keys(rows).sort(function (a, b) {
        var x = rows[a];
        var y = rows[b];
        return ORDER.indexOf(KIND[x.type]) - ORDER.indexOf(KIND[y.type]) || ipNum(x.adv) - ipNum(y.adv) || ipNum(x.id) - ipNum(y.id);
      });
      $('.player-db').innerHTML = '<thead><tr><th>LSA</th>' + routers.map(function (r) { return '<th>' + r + '</th>'; }).join('') + '</tr></thead><tbody>' + keys.map(function (k) {
        var top = rows[k];
        return '<tr><td><b>' + KIND[top.type] + '</b> by R' + top.adv[0] + '<span class="player-tags">' + top.tells.map(function (t) { return '<span class="player-tag is-' + t[0] + '">' + esc(t[1]) + '</span>'; }).join('') + '</span></td>' + routers.map(function (r) {
          var l = held(s, r, k);
          var was = held(before(), r, k);
          var cls = !l ? 'is-none' : l.seq < top.seq ? 'is-old' : (!was || was.seq < l.seq) ? 'is-new' : '';
          return '<td class="' + cls + '"><span>' + (l ? (l.seq - 0x80000000) : '\u2013') + '</span></td>';
        }).join('') + '</tr>';
      }).join('') + '</tbody>';
      $('.player-route').innerHTML = '<b>R1\u2019s route to ' + loop(ui.v, 'R2') + ':</b> ' + (s.route ? 'next hop ' + s.route[0] + ', cost ' + s.route[1] : 'none yet');
    };

    rail.innerHTML = LADDER.map(function (s) { return '<button type="button" class="player-rung" data-state="' + s + '"><i></i><span>' + s.replace('2Way', '2-Way') + '</span></button>'; }).join('') +
      '<span class="player-mark" data-r="R1" role="img">R1</span><span class="player-mark" data-r="R2" role="img">R2</span>';

    return {
      layout: layout,
      draw: draw,
      air: function (group, f) { air(group, P.ease(f)); },
      rest: function (group) { air(group, 0.42); },
      panels: function (s) { ladder(s); database(s); },
      reaches: function (s, name) { return s.nbr.R1 === name || s.nbr.R2 === name; }
    };
  };

  P.start({ sets: versions, prefix: { 3: 'v3-' }, view: view });
})();
