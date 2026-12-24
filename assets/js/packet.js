// The life of a packet at chip level: a QFX5120 or EX4650 (Broadcom Trident 3),
// lookup by lookup. Every frame is built as real bytes, without padding or the
// frame check sequence.
(function () {
  'use strict';

  var P = typeof module !== 'undefined' && module.exports ? require('./player.js') : window.Protocol;
  var F = P.F;
  var hex = P.hex;

  /* ---------- Who is who ---------- */

  var MACS = { A: '00:00:5e:00:53:0a', B: '00:00:5e:00:53:0b', C: '00:00:5e:00:53:0c', D: '00:00:5e:00:53:0d', QFX: '00:00:5e:00:53:01', S1: '00:00:5e:00:53:f1', S2: '00:00:5e:00:53:f2', all: 'ff:ff:ff:ff:ff:ff', group: '01:00:5e:01:01:0a' };
  var IPS = { A: '10.0.10.11', B: '10.0.10.12', C: '10.0.20.30', D: '10.0.10.13', gw10: '10.0.10.1', gw20: '10.0.20.1', S1: '10.0.99.1', S2: '10.0.99.5', far: '198.51.100.7', group: '239.1.1.10', vtep: '192.0.2.1', vtep2: '192.0.2.2' };
  var PORT = { A: 'xe-0/0/1', B: 'xe-0/0/2', C: 'xe-0/0/3', SW2: 'ae0 (et-0/0/48)', S1: 'et-0/0/50', S2: 'et-0/0/51' };
  var OWNER = { all: 'everyone', group: 'the group', QFX: 'this switch', S1: 'spine S1', S2: 'spine S2', A: 'A', B: 'B', C: 'C', D: 'D' };
  var VNI = 10010;
  var short = function (k) { return k === 'all' ? 'ff:ff:ff:ff:ff:ff' : k === 'group' ? MACS.group : '\u2026' + MACS[k].slice(-5); };

  /* ---------- Hashing and buffer sums ---------- */

  // CRC-16 (CCITT). The chip's own hash (RTAG7) isn't public in full. This one
  // stands in for it: same inputs, same behaviour, different values.
  var crc16 = function (bytes) {
    var c = 0xffff;
    bytes.forEach(function (b) {
      c ^= b << 8;
      for (var i = 0; i < 8; i += 1) c = c & 0x8000 ? (c << 1 ^ 0x1021) & 0xffff : c << 1 & 0xffff;
    });
    return c;
  };
  var flowHash = function (from, to, proto, sport, dport) {
    var o = from.split('.').concat(to.split('.')).map(Number).concat(proto);
    return crc16(o.concat(sport >> 8, sport & 255, dport >> 8, dport & 255));
  };
  // ECMP and LAG read different bits of the same result.
  var ecmpBits = function (h) { return h & 255; };
  var lagBits = function (h) { return h >> 8; };

  // QFX5120 figures from Juniper's buffer architecture post, in KB.
  var CELL = 256;
  var META = 64;
  var SHARED = 27396;
  var ALPHA = [1 / 128, 1 / 64, 1 / 32, 1 / 16, 1 / 8, 1 / 4, 1 / 2, 1, 2, 4, 8];
  var cellsFor = function (bytes) { return bytes <= CELL - META ? 1 : 1 + Math.ceil((bytes - CELL + META) / CELL); };
  // The most shared buffer one congested queue may take.
  var limit = function (level, queues) { return SHARED * ALPHA[level] / (1 + ALPHA[level] * queues); };
  // Milliseconds to move kb kilobytes at gbps.
  var millis = function (kb, gbps) { return kb * 1024 * 8 / gbps / 1e6; };
  var num = function (n) { return String(Math.round(n)).replace(/\B(?=(\d{3})+(?!\d))/g, '\u202f'); };

  /* ---------- Frames ---------- */

  var mb = function (k) { return MACS[k].split(':').map(function (x) { return parseInt(x, 16); }); };
  var ib = function (a) { return a.split('.').map(Number); };
  var A = P.A;
  var ethernet = function (f) {
    var dst = {
      all: 'All ones: a broadcast. Every device in the VLAN must take it.',
      group: 'A multicast address, built from the group: 01:00:5e, then the last 23 bits of 239.1.1.10.',
      QFX: 'The switch\u2019s own address. A match in the my-station table sends the packet to the route lookup.'
    }[f.dst] || 'The next device on this link that should take the frame: ' + OWNER[f.dst] + '.';
    var type = f.arp ? 0x0806 : 0x0800;
    return [
      F(48, 'Destination MAC', 'Destination MAC address', mb(f.dst), MACS[f.dst], dst),
      F(48, 'Source MAC', 'Source MAC address', mb(f.src), MACS[f.src], 'Who sent the frame on this link: ' + OWNER[f.src] + '. The switch learns from this field.')
    ].concat(f.vlan ? [F(32, '802.1Q tag', '802.1Q VLAN tag', [0x81, 0, 0, f.vlan], 'VLAN ' + f.vlan, 'TPID 0x8100, then 3 bits of priority, 1 drop-eligible bit and 12 bits of VLAN ID.')] : [],
      [F(16, 'Type', 'EtherType', type, hex(type, 4), f.arp ? 'What follows: ARP.' : 'What follows: IPv4.')]);
  };
  var arpPart = function (a) {
    return [
      F(16, 'Hardware type', 'Hardware type', 1, '1', 'Ethernet.'), F(16, 'Protocol type', 'Protocol type', 0x0800, '0x0800', 'IPv4 addresses are being resolved.'),
      F(8, 'Hardware length', 'Hardware address length', 6, '6', 'A MAC address is 6 bytes.'), F(8, 'Protocol length', 'Protocol address length', 4, '4', 'An IPv4 address is 4 bytes.'),
      F(16, 'Operation', 'Operation', a.op, a.op === 1 ? '1, request' : '2, reply', a.op === 1 ? 'Request: who has this address?' : 'Reply: I do, and here is my MAC address.'),
      F(48, 'Sender MAC', 'Sender MAC address', mb(a.from), MACS[a.from], 'The sender\u2019s MAC address.'),
      A('Sender IP', 'Sender IP address', IPS[a.from], 'The sender\u2019s IP address. The receiver can store this pair straight away.'),
      F(48, 'Target MAC', 'Target MAC address', a.op === 1 ? [0, 0, 0, 0, 0, 0] : mb(a.to), a.op === 1 ? 'unknown' : MACS[a.to], a.op === 1 ? 'Empty: this is the question.' : 'The one who asked.'),
      A('Target IP', 'Target IP address', IPS[a.to], a.op === 1 ? 'The address being looked for.' : 'The one who asked.')
    ];
  };
  var PROTO = { icmp: 1, igmp: 2, udp: 17 };
  var ipHeader = function (p, bodyLen, alert) {
    var size = alert ? 24 : 20;
    var id = p.id || 4660;
    var f = [
      F(4, 'Ver', 'Version', 4, '4', 'IPv4.'), F(4, 'IHL', 'Header length', size / 4, size / 4, size / 4 + ' \u00d7 4 = ' + size + ' bytes.'),
      F(8, 'DSCP, ECN', 'Differentiated services', 0, '0', 'DSCP 0, best effort. A classifier on the port maps this value to a forwarding class, and the class to a queue.'),
      F(16, 'Total length', 'Total length', size + bodyLen, size + bodyLen, 'Bytes in the IP packet.'),
      F(16, 'Identification', 'Identification', id, id, 'Groups fragments of one packet.'), F(16, 'Flags, offset', 'Flags and fragment offset', 0, '0', 'Not a fragment.'),
      F(8, 'TTL', 'Time to live', p.ttl, p.ttl, 'Each router takes one away. A switch that only bridges the frame leaves it alone. At zero the packet is dropped.'),
      F(8, 'Protocol', 'Protocol', PROTO[p.kind], PROTO[p.kind], { icmp: 'ICMP.', igmp: 'IGMP.', udp: 'UDP.' }[p.kind]),
      F(16, 'Checksum', 'Header checksum', 0, '', 'Covers the IP header only. It must be recalculated when the TTL changes.'),
      A('Source', 'Source address', p.from, 'Who started it. It stays the same from end to end, unless NAT is involved.'),
      A('Destination', 'Destination address', p.to, 'Where it is going in the end. The route lookup uses this field.')
    ];
    if (alert) f.push(F(32, 'Router alert', 'Option: router alert', 0x94040000, 'router alert', 'Asks routers to look inside, even though the packet isn\u2019t addressed to them.'));
    f[8].value = P.sum16(P.toBytes(f));
    f[8].shown = hex(f[8].value, 4);
    return f;
  };
  var sealed = function (f, i, seed) {
    f[i].value = P.sum16((seed || []).concat(P.toBytes(f)));
    f[i].shown = hex(f[i].value, 4);
    return f;
  };
  var payload = function (p) {
    if (p.kind === 'igmp') return ['IGMP', sealed([
      F(8, 'Type', 'Type', 0x16, '0x16', 'Version 2 membership report: I want this group.'), F(8, 'Max response', 'Maximum response time', 0, '0', 'Used only in queries.'),
      F(16, 'Checksum', 'Checksum', 0, '', 'Covers the IGMP message.'), A('Group', 'Group address', p.to, 'The group B or C wants to receive.')
    ], 2)];
    if (p.kind === 'udp') {
      var ports = p.ports || (p.trace ? [40001, 33434] : [5004, 5004]);
      var data = [0, 1, 2, 3];
      var f = [
        F(16, 'Source port', 'Source port', ports[0], ports[0], 'Chosen by the sender.'), F(16, 'Destination port', 'Destination port', ports[1], ports[1], p.trace ? 'A port that nothing should be using, as traceroute does.' : p.ports ? 'QUIC, the transport under HTTP/3.' : 'The port the receivers listen on.'),
        F(16, 'Length', 'Length', 12, '12', 'UDP header and data.'), F(16, 'Checksum', 'Checksum', 0, '', 'Covers the UDP data and the IP addresses.'), F(32, 'Data', 'Data', data, '4 bytes', 'The data itself.')
      ];
      return ['UDP', sealed(f, 3, ib(p.from).concat(ib(p.to), [0, 17, 0, 12]))];
    }
    if (p.expired) {
      var was = p.expired;
      return ['ICMP', sealed([
        F(8, 'Type', 'Type', 11, '11', 'Time exceeded.'), F(8, 'Code', 'Code', 0, '0', 'The TTL ran out on the way.'), F(16, 'Checksum', 'Checksum', 0, '', 'Covers the ICMP message.'),
        F(32, 'Unused', 'Unused', 0, '0', 'Always zero.'),
        F(was.length * 8, 'Original packet', 'Start of the original packet', was, 'the first ' + was.length + ' bytes', 'The header of the packet that died and the first 8 bytes after it, so that A can tell which probe this answers.')
      ], 2)];
    }
    return ['ICMP', sealed([
      F(8, 'Type', 'Type', p.reply ? 0 : 8, p.reply ? '0' : '8', p.reply ? 'Echo reply.' : 'Echo request, better known as ping.'), F(8, 'Code', 'Code', 0, '0', 'No subtype.'), F(16, 'Checksum', 'Checksum', 0, '', 'Covers the ICMP message.'),
      F(16, 'Identifier', 'Identifier', 77, '77', 'Tells one ping program from another.'), F(16, 'Sequence', 'Sequence', 1, '1', 'Counts the pings.')
    ], 2)];
  };
  // spec: { dst, src, vlan, arp | ip, vx: { dst, src, from, to, sport } }
  var sectionsOf = function (f) {
    var inner = f.vx ? 'Inner ' : '';
    var s = [{ label: inner + 'Ethernet', fields: ethernet(f), pick: 0, list: true }];
    if (f.arp) s.push({ label: 'ARP', fields: arpPart(f.arp), pick: 4, list: true });
    else {
      var body = payload(f.ip);
      s.push({ label: inner + 'IPv4', fields: ipHeader(f.ip, P.toBytes(body[1]).length, f.ip.kind === 'igmp'), pick: f.ip.pick === undefined ? 10 : f.ip.pick }, { label: body[0], fields: body[1], pick: 0 });
    }
    if (!f.vx) return P.place(s);
    var len = P.toBytes(s.reduce(function (a, x) { return a.concat(x.fields); }, [])).length;
    var v = f.vx;
    var port = 'Not a real port. It is a hash of the inner packet, so that spines spread different flows over different links while they look only at the outer header.';
    return P.place([
      { label: 'Outer Ethernet', fields: ethernet({ dst: v.dst, src: v.src }), pick: 0, list: true },
      { label: 'Outer IPv4', fields: ipHeader({ from: v.from, to: v.to, ttl: 64, kind: 'udp', id: 1 }, len + 16), pick: 10 },
      { label: 'Outer UDP', pick: 0, fields: [F(16, 'Source port', 'Source port', v.sport, v.sport, port), F(16, 'Destination port', 'Destination port', 4789, '4789', 'VXLAN.'), F(16, 'Length', 'Length', len + 16, len + 16, 'UDP and VXLAN headers and the whole inner frame.'), F(16, 'Checksum', 'Checksum', 0, '0', 'Zero, which IPv4 allows. The inner packet has its own.')] },
      { label: 'VXLAN', pick: 2, fields: [F(8, 'Flags', 'Flags', 8, '0x08', 'The I bit: the VNI below is valid.'), F(24, 'Reserved', 'Reserved', 0, '0', 'Always zero.'), F(24, 'VNI', 'VXLAN network identifier', VNI, VNI, 'Which layer 2 segment the inner frame belongs to. 24 bits, so 16 million of them instead of 4094 VLANs.'), F(8, 'Reserved', 'Reserved', 0, '0', 'Always zero.')] }
    ].concat(s));
  };
  var bytesOf = function (s) { return P.toBytes(s.reduce(function (a, x) { return a.concat(x.fields); }, [])); };
  var send = function (from, to, name, spec, says, open) {
    var s = sectionsOf(spec);
    var far = from === 'QFX' ? to : from;
    return {
      from: from, to: to, name: name, says: says, sections: s, bytes: bytesOf(s), spec: spec, open: open || 0,
      ip: 'On the wire between ' + (from === 'QFX' ? 'the switch' : from) + ' and ' + (to === 'QFX' ? 'the switch' : to) + ', port ' + PORT[far]
    };
  };
  var change = function (spec, x) { return Object.assign({}, spec, x, spec.ip && x.ip ? { ip: Object.assign({}, spec.ip, x.ip) } : {}); };

  /* ---------- Tables on the chip ---------- */

  // kind: how the memory is searched. rows: arrays of cells; hit, fresh and also
  // are row numbers (match, just written, matches but loses). A row for a bars
  // table is [name, used, limit].
  // The first word is the memory: it picks the label that lights up in the drawing.
  var HASHED = 'CAM, exact match';
  var TCAM = 'TCAM, with wildcards';
  var LPM = 'TCAM, then SRAM';
  var INDEX = 'SRAM, read by number';
  var HOW = {};
  HOW[HASHED] = 'Every bit of the key must match. On this chip, a hash table in SRAM does the job of a CAM.';
  HOW[TCAM] = 'Some bits can be \u201cdon\u2019t care\u201d. All rows are compared at once, and the first match in a group wins.';
  HOW[LPM] = 'A small TCAM finds the right group of prefixes, and SRAM holds the prefixes themselves.';
  HOW[INDEX] = 'No search. The number is the row.';
  var T = function (title, kind, key, cols, rows, x) { return Object.assign({ title: title, kind: kind, key: key, cols: cols, rows: rows }, x); };
  var MAC = { A: ['10', short('A'), 'xe-0/0/1'], B: ['10', short('B'), 'xe-0/0/2'], C: ['20', short('C'), 'xe-0/0/3'], D: ['10', short('D'), 'VTEP 192.0.2.2'] };
  var macTable = function (keys, key, x) { return T('MAC table', HASHED, key, ['VLAN', 'MAC', 'Result'], keys.map(function (k) { return MAC[k]; }), x); };
  var myStation = function (hit) {
    return T('My-station table', TCAM, 'VLAN and destination MAC', ['VLAN', 'MAC', 'Result'], [['10', short('QFX'), 'route it (irb.10)'], ['20', short('QFX'), 'route it (irb.20)'], ['any', short('QFX'), 'route it (uplinks)']], { hit: hit });
  };
  var hostTable = function (key, x) { return T('Host table', HASHED, key, ['VRF', 'Address', 'Result'], [['0', '10.0.10.11/32', 'next hop 1011'], ['0', '10.0.20.30/32', 'next hop 1030'], ['0', '10.0.99.1/32', 'next hop 2001'], ['0', '10.0.99.5/32', 'next hop 2002']], x); };
  var lpmTable = function (key, x) { return T('Prefix table', LPM, key, ['VRF', 'Prefix', 'Result'], [['0', '10.0.10.0/24', 'resolve: to CPU'], ['0', '10.0.20.0/24', 'resolve: to CPU'], ['0', '198.51.100.0/24', 'ECMP group 7'], ['0', '0.0.0.0/0', 'ECMP group 7']], x); };
  var ecmpTable = function (key, hit) { return T('ECMP group 7', INDEX, key, ['Member', 'Next hop', 'Leads to'], [['0', '2001', 'S1, et-0/0/50'], ['1', '2002', 'S2, et-0/0/51']], { hit: [hit] }); };
  var nhTable = function (hit) {
    return T('Egress next hop table', INDEX, 'the next hop number', ['Number', 'New dest MAC', 'New source MAC', 'VLAN'], [['1030', short('C'), short('QFX'), '20'], ['2001', short('S1'), short('QFX'), 'none'], ['2002', short('S2'), short('QFX'), 'none']], { hit: [hit] });
  };
  var filterTable = function (rows, key, x) { return T('Ingress filter', TCAM, key, ['Group', 'Match', 'Action'], rows, x); };
  var bars = function (title, key, rows, x) { return T(title, 'counters', key, ['Limit', 'In use'], rows, Object.assign({ bars: true }, x)); };

  /* ---------- Scenarios ---------- */

  var copyState = function (s) { return Object.assign({}, s, { seen: s.seen.slice(), via: [], meta: Object.assign({}, s.meta) }); };
  var WHERE = { port: 'ingress', parser: 'ingress', vfp: 'ingress', vlan: 'ingress', mac: 'ingress', route: 'ingress', hash: 'ingress', ifp: 'ingress', admit: 'packet buffer', buffer: 'packet buffer', queue: 'packet buffer', header: 'egress', tag: 'egress', efp: 'egress', out: 'egress', cpu: 'in software' };
  // A step out on the cables. Decisions are forgotten when a new frame arrives.
  var wire = function (title, text, x) {
    x = x || {};
    return Object.assign({ at: 'on the wire', title: title, text: text, change: function (n) {
      n.view = 'map'; n.box = null; n.pos = null; n.seen = []; n.table = x.table || null; n.lit = x.lit || []; n.stop = false;
      if (x.frame) n.frame = x.frame;
      n.meta = x.meta || {};
    } }, x);
  };
  // A step on the chip. via: boxes passed on the way to this one. A background
  // step explains something beside the packet's path, so the packet (pos) stays put.
  var chip = function (box, title, text, x) {
    x = x || {};
    return Object.assign({ at: WHERE[box], title: title, text: text, moves: true, change: function (n) {
      n.via = x.via || [];
      if (!x.background) {
        n.seen = n.seen.concat(n.pos || [], n.via);
        n.pos = box;
      }
      n.view = 'chip'; n.box = box; n.table = x.table || null; n.stop = Boolean(x.stop);
      if (x.frame) n.frame = x.frame;
      Object.assign(n.meta, x.meta);
    } }, x);
  };
  var scenario = function (key, tab, frame, steps, more) {
    return P.expand(Object.assign({ key: key, tab: tab, start: { view: 'map', box: null, pos: null, seen: [], via: [], table: null, lit: [], frame: frame, stop: false, meta: {} }, steps: steps }, more), copyState);
  };
  var FRONT = ['port', 'parser', 'vfp', 'vlan'];
  var BUFFER = ['admit', 'buffer'];
  var sizeOf = function (spec) { return bytesOf(sectionsOf(spec)).length; };

  /* Switching */

  var ping = { dst: 'B', src: 'A', ip: { from: IPS.A, to: IPS.B, ttl: 64, kind: 'icmp' } };
  var switching = scenario('switching', 'Switching', ping, [
    wire('A pings B', 'Both hosts are in VLAN 10, on 10 Gb/s ports of a QFX5120-48Y. The EX4650 is the same design with the same chip, a Broadcom Trident 3. This first walk visits every stage. The other scenarios skip what doesn\u2019t change.', {
      groups: [[send('A', 'QFX', 'Ping', ping, 'B, are you there?')]], lit: ['A'], wait: 'the chip.' }),
    chip('port', 'From light to a frame', 'The port turns signal into bits and, on 25 and 100 Gb/s links, repairs errors with FEC. The MAC block finds the start of the frame and checks the frame check sequence. By default the whole frame must arrive before it can leave again: store and forward.', {
      meta: { 'In port': 'xe-0/0/1' }, note: 'In cut-through mode, sending can start after the first 256-byte cell. It works only when both ports run at the same speed and the output is free.',
      stuck: 'Frames that fail the check are dropped and counted here. In cut-through mode the frame is already leaving, so the error travels on and the next switch counts it too. The first switch in the path that reports CRC errors is the one next to the fault.' }),
    chip('parser', 'The header leaves the body', 'The parser reads roughly the first 128 bytes, finds each header, and copies the fields into a small record. Only that record goes through the pipeline. The packet itself waits in the buffer.', {
      table: T('Fields extracted', 'parser output', 'EtherType, then IP protocol', ['Field', 'Value'], [['Destination MAC', short('B')], ['Source MAC', short('A')], ['VLAN tag', 'none'], ['EtherType', '0x0800'], ['IP addresses', IPS.A + ' to ' + IPS.B], ['TTL, protocol', '64, ICMP']], { fresh: [0, 1, 2, 3, 4, 5], plain: true }),
      note: 'This is why the lookup rate doesn\u2019t depend on packet size. A 9000-byte frame costs the pipeline as much as a 64-byte one.' }),
    chip('vlan', 'Which VLAN, and may it enter?', 'First comes a small TCAM, the VLAN filter processor, which can override what follows. Then the frame needs a VLAN. It has no tag, so the port\u2019s own VLAN applies: 10. The VLAN table then gives everything that depends on the VLAN.', {
      via: ['vfp'], table: T('VLAN table', INDEX, 'VLAN 10', ['Property', 'Value'], [['Members', 'xe-0/0/1, xe-0/0/2, ae0, VNI 10010'], ['Spanning tree, this port', 'forwarding'], ['Learning', 'on'], ['VRF', '0, through irb.10']], { hit: [1] }),
      meta: { VLAN: '10', VRF: '0' }, note: 'Filter-based forwarding and dynamic VLAN assignment use that first TCAM, because they have to act before the VLAN and route are known.',
      stuck: 'A tagged frame in a VLAN the port doesn\u2019t carry stops here, and so does any frame on a port that spanning tree has blocked. Neither reaches the MAC table, so nothing is learned.' }),
    chip('mac', 'Source lookup: have I seen you here?', 'This is the table many people call the CAM table. The key is VLAN plus source MAC, 60 bits, turned into a table position by a hash. A is present, on this same port, so the chip only marks the entry as active. A missing or moved address would be reported to software.', {
      table: macTable(['A', 'B', 'C'], 'VLAN 10 and the source MAC', { hit: [0] }),
      note: 'The active mark is how ageing works. Software clears it, and an entry that stays clear for 300 seconds is removed.',
      stuck: 'A hash can send too many addresses to the same small bucket. Then a new address can\u2019t be stored although the table is far from full, and its traffic is flooded.' }),
    chip('mac', 'Destination lookup: two questions', 'Is this address mine? The my-station table, a small TCAM, says no, so the packet is bridged, not routed. Where does it live, then? The same MAC table, now with the destination address, answers xe-0/0/2.', {
      table: macTable(['A', 'B', 'C'], 'VLAN 10 and the destination MAC', { hit: [1] }), meta: { Routed: 'no', 'Goes to': 'xe-0/0/2' },
      note: 'IP was parsed but plays no part. The VLAN and one MAC address have decided everything.' }),
    chip('ifp', 'The filter has the last word', 'Every filter term is stored in TCAM and compared at the same moment, whatever the length of the filter. Port, VLAN and router filters sit in separate groups. This happens after the lookups, so a filter can use their results.', {
      via: ['route', 'hash'], table: filterTable([['port', 'any', 'accept'], ['VLAN', 'source 10.0.10.99', 'discard'], ['VLAN', 'any', 'accept, count']], 'the parsed fields', { hit: [0, 2] }), meta: { Filter: 'accept' },
      note: 'Because the filter comes this late, the MAC address of a blocked host is still learned.',
      stuck: 'TCAM is scarce and is handed out in slices of 256 entries, each holding one filter type in one direction. A single extra term can claim a whole new slice, and when none is left the filter isn\u2019t installed.' }),
    chip('admit', 'Is there room?', 'Now the packet has to be admitted to the shared packet memory: 32 MB for all ports, cut into cells of 256 bytes. The chip checks two budgets, one for the port it came from and one for the queue it is going to. Both must have room.', {
      table: bars('Buffer accounting', 'in port and out queue', [['Ingress, xe-0/0/1', 0.02, 'far below its limit'], ['Egress, xe-0/0/2 queue 0', 0.02, 'far below its limit']]),
      meta: { Queue: '0, best effort', Cells: '1' }, note: 'This frame is ' + sizeOf(ping) + ' bytes and fits in one cell. The first cell gives up 64 bytes to the packet\u2019s record, so a 1518-byte frame takes ' + cellsFor(1518) + ' cells.' }),
    chip('queue', 'Eight queues, one wire', 'The packet stays where it is in memory. Only a pointer joins queue 0 of xe-0/0/2. The scheduler decides which queue sends next: strict-priority queues first, then the rest by their weights.', {
      via: ['buffer'], table: T('Queues on xe-0/0/2', 'scheduler', 'forwarding class', ['Queue', 'Class', 'Waiting'], [['0', 'best effort', 'this packet'], ['3, 4', 'lossless classes', 'nothing'], ['7', 'network control', 'nothing'], ['8', 'multidestination', 'nothing']], { hit: [0] }),
      note: 'Broadcast, unknown unicast and multicast have queues of their own, so a flood can\u2019t fill the unicast ones.' }),
    chip('out', 'Nothing to change', 'All edits happen on the way out, in the egress pipeline. A bridged frame needs none: no new header, no tag on an access port. An egress filter is checked, a new frame check sequence is calculated, and the frame leaves.', {
      via: ['header', 'tag', 'efp'], note: 'Every lookup is made on the way in, and every change on the way out.' }),
    wire('B receives A\u2019s frame', 'Same addresses, same TTL. The whole trip through the chip takes well under a microsecond when no queue has built up.', {
      groups: [[send('QFX', 'B', 'Ping', ping, 'B, are you there?')]], lit: ['B'] })
  ]);

  /* Flooding */

  var ask = { dst: 'all', src: 'A', arp: { op: 1, from: 'A', to: 'B' } };
  var reply = { dst: 'A', src: 'B', arp: { op: 2, from: 'B', to: 'A' } };
  var unknown = change(ping, {});
  var flooding = scenario('flooding', 'Flooding', ask, [
    wire('A looks for B', 'A knows B\u2019s IP address but not its MAC address, so it sends an ARP request to everyone in VLAN 10. The switch has just restarted, and its MAC table is empty.', {
      groups: [[send('A', 'QFX', 'ARP', ask, 'Who has 10.0.10.12? Tell 10.0.10.11.', 1)]], lit: ['A'] }),
    chip('mac', 'Source miss: something new', 'VLAN 10 with A\u2019s address isn\u2019t in the table. The chip tells software, where the layer 2 learning process, l2ald, keeps the master copy. The entry points to xe-0/0/1. The packet doesn\u2019t wait for any of this.', {
      via: FRONT, table: macTable(['A'], 'VLAN 10 and the source MAC', { fresh: [0] }), meta: { 'In port': 'xe-0/0/1', VLAN: '10', VRF: '0' },
      stuck: 'If the address keeps appearing on two ports, each move is reported. That is a loop, or two hosts with the same MAC address.' }),
    chip('mac', 'Destination: a list, not a port', 'All ones can\u2019t be in the table. The VLAN has a flood group instead: a list of outputs prepared in advance. The port the frame came in on is left out when the copies are made.', {
      table: T('Flood group for VLAN 10', INDEX, 'the VLAN', ['Output', 'Kind', 'Copy?'], [['xe-0/0/1', 'access', 'no, source port'], ['xe-0/0/2', 'access', 'yes'], ['ae0', 'LAG', 'yes, one member'], ['CPU', 'irb.10 is here', 'yes'], ['VTEP 192.0.2.2', 'VXLAN', 'yes, by tunnel']], { hit: [1, 2, 3, 4] }), meta: { Routed: 'no', 'Goes to': 'flood group' },
      note: 'Broadcast, unknown unicast and multicast without snooping all end in this list.' }),
    chip('hash', 'One copy per LAG, not one per cable', 'ae0 is two cables, et-0/0/48 and et-0/0/49. The other switch must get the frame once, so a hash picks a member. For flooded frames, the inputs are the two MAC addresses and the port it came in on.', {
      via: ['route'], table: T('Members of ae0', INDEX, 'MACs and in port, hashed', ['Member', 'Port', 'Chosen'], [['0', 'et-0/0/48', 'yes'], ['1', 'et-0/0/49', 'no']], { hit: [0] }),
      stuck: 'If a member is up but not really passing traffic, only the flows hashed to it fail. That is what \u201cone host in ten can\u2019t connect\u201d looks like. LACP exists to remove such a member.' }),
    chip('buffer', 'Stored once, queued many times', 'The packet is written to memory a single time. Each copy is just an entry that points to it, in the queue for multidestination traffic. The cells are freed when the last copy has left.', {
      via: ['ifp', 'admit'], table: bars('Multidestination budget', 'copies and cells', [['Copies, of 24\u202f576 entries', 0.01, '4 in use'], ['Buffer, of 5\u202f205 KB', 0.01, '1 cell in use']]), meta: { Filter: 'accept', Queue: '8, multidestination', Cells: '1', Copies: '4' },
      note: 'Small packets with many copies run out of entries first. Large packets with few copies run out of memory first.' }),
    chip('out', 'Each copy gets its own edits', 'The copies go through the egress pipeline one by one. The one for xe-0/0/2 leaves as it came. The one for ae0 gets an 802.1Q tag, because that port is a trunk. The tunnel copy gets a VXLAN header.', {
      via: ['queue', 'header', 'tag', 'efp'], table: T('Egress VLAN settings', INDEX, 'out port and VLAN 10', ['Port', 'Leaves as'], [['xe-0/0/2', 'untagged'], ['ae0', 'tagged, VLAN 10']], { hit: [0, 1] }) }),
    wire('B, the other switch, and the far leaf', 'C, in VLAN 20, hears nothing. The CPU copy matters too: if the question had been about 10.0.10.1, the switch itself would have to answer.', {
      groups: [[send('QFX', 'B', 'ARP', ask, 'Who has 10.0.10.12?', 1), send('QFX', 'SW2', 'ARP', change(ask, { vlan: 10 }), 'Who has 10.0.10.12? This is for VLAN 10.')]], lit: ['B', 'SW2'], frame: change(ask, { vlan: 10 }),
      stuck: 'A broadcast has no TTL. In a loop it circles for ever and multiplies. Storm control on the port is the last defence, when spanning tree or EVPN has failed to prevent the loop.' }),
    wire('B answers, and teaches the switch', 'The reply goes straight to A. On its way in, the source lookup misses and B is learned. The destination lookup hits, because A was learned a moment ago.', {
      groups: [[send('B', 'QFX', 'ARP', reply, '10.0.10.12 is me, and this is my MAC address.', 1)], [send('QFX', 'A', 'ARP', reply, '10.0.10.12 is at \u202653:0b.', 1)]], lit: ['A', 'B'], frame: reply,
      table: macTable(['A', 'B'], 'source to learn, destination to forward', { hit: [0], fresh: [1] }) }),
    chip('mac', 'Five quiet minutes later', 'B says nothing for 300 seconds and its entry is removed. A still remembers B and sends a normal unicast frame. The destination lookup misses, and a miss is treated like a broadcast: flood the VLAN.', {
      via: FRONT, table: macTable(['A'], 'VLAN 10 and the destination MAC', { miss: 'miss: use the flood group' }), frame: unknown, meta: { 'In port': 'xe-0/0/1', VLAN: '10', VRF: '0', Routed: 'no', 'Goes to': 'flood group' },
      stuck: 'The classic cause of constant flooding is asymmetric routing: this switch sends to B but never sees B\u2019s replies, so it can\u2019t learn. ARP entries last longer than MAC entries, and nobody asks again. Setting the two timers equal cures it.' })
  ]);

  /* Between VLANs */

  var over = { dst: 'QFX', src: 'A', ip: { from: IPS.A, to: IPS.C, ttl: 64, kind: 'icmp' } };
  var overOut = { dst: 'C', src: 'QFX', ip: { from: IPS.A, to: IPS.C, ttl: 63, kind: 'icmp' } };
  var between = scenario('between-vlans', 'Between VLANs', over, [
    wire('A pings C, in VLAN 20', 'C is outside A\u2019s subnet, so A sends the packet to its gateway. The gateway is irb.10, a layer 3 interface inside this switch, and the frame carries the switch\u2019s MAC address.', {
      groups: [[send('A', 'QFX', 'Ping', over, 'C, are you there? Gateway, please pass this on.')]], lit: ['A'] }),
    chip('mac', 'My-station hit: route it', 'VLAN and source lookup are as before. Then the destination MAC matches the my-station table, a small TCAM. That sets a flag, and from here the packet is routed. The VLAN\u2019s VRF becomes part of every later key.', {
      via: FRONT, table: myStation([0]), meta: { 'In port': 'xe-0/0/1', VLAN: '10', VRF: '0', Routed: 'yes' },
      stuck: 'Wrong gateway MAC, no routing. After a gateway moves, hosts with an old ARP entry send to an address this table doesn\u2019t have, and the switch bridges or floods the packet instead.' }),
    chip('route', 'An exact match beats any prefix', 'Route lookup asks two tables. The host table, CAM-style, holds single addresses: every resolved ARP entry and every /32. The prefix table, which starts in TCAM, holds the rest. C is in the host table, so its answer is used and the /24 isn\u2019t needed.', {
      table: hostTable('VRF 0 and the destination, 10.0.20.30', { hit: [1] }), meta: { 'Goes to': 'next hop 1030, xe-0/0/3' },
      note: 'Host table, MAC table and most of the prefix table share the same memory, the unified forwarding table. A profile decides how it is divided, and changing the profile restarts forwarding.' }),
    chip('ifp', 'Three filters, one moment', 'A routed packet can match a port filter, a VLAN filter and a router filter on irb.10, in that order. The chip also checks that the TTL is above 1.', {
      via: ['hash'], table: filterTable([['port', 'any', 'accept'], ['VLAN 10', 'any', 'accept, count'], ['router irb.10', 'to 10.0.20.0/24', 'accept']], 'the parsed fields and the results so far', { hit: [0, 1, 2] }), meta: { Filter: 'accept' },
      stuck: 'Traffic that stays inside VLAN 10 never meets the router filter. To control hosts within a VLAN, use a VLAN or port filter.' }),
    chip('header', 'One number becomes a new header', 'The packet waited its turn in the buffer, unchanged. Now the next hop number is read a second time, in the egress tables, and gives everything the new header needs. The TTL drops by one, and the IP checksum is adjusted to match.', {
      via: BUFFER.concat('queue'), table: nhTable(0), frame: overOut, meta: { Queue: '0, best effort', Cells: '1' },
      note: 'There is no second MAC lookup here. Software has already combined the ARP table and the MAC table, and stored the final port with the next hop.',
      stuck: 'That shortcut has a price. When C moves to another port, software must notice and rewrite the next hop. If the two ever disagree, bridged traffic to C works and routed traffic doesn\u2019t.' }),
    wire('Delivered to C', 'C sees the switch\u2019s MAC address and A\u2019s IP address, with a TTL of 63.', {
      groups: [[send('QFX', 'C', 'Ping', overOut, 'C, are you there?')]], lit: ['C'], frame: overOut }),
    chip('cpu', 'And if C had been silent?', 'Then the host table has no entry for C. The connected prefix 10.0.20.0/24 matches instead, and its result is \u201cresolve\u201d: hand the packet to the CPU. Software sends an ARP request into VLAN 20, and the answer creates the host entry.', {
      via: FRONT.concat('mac', 'route', 'ifp', 'admit', 'queue'), table: lpmTable('VRF 0 and the destination, 10.0.20.30', { hit: [1], also: [3] }), frame: over, meta: { 'In port': 'xe-0/0/1', VLAN: '10', VRF: '0', Routed: 'yes', 'Goes to': 'CPU, to resolve' },
      stuck: 'Someone scanning an empty subnet makes the CPU send ARP for every address. These packets are rate limited, and a real host can lose its first packets in the crowd.' })
  ]);

  /* Routing and ECMP */

  var QUIC = [49152, 443];
  var h7 = flowHash(IPS.A, IPS.far, 17, QUIC[0], QUIC[1]);
  var pick = ecmpBits(h7) % 2;
  var spine = pick ? 'S2' : 'S1';
  var flow = function (dst, src, ttl) { return { dst: dst, src: src, ip: { from: IPS.A, to: IPS.far, ttl: ttl, kind: 'udp', ports: QUIC } }; };
  var away = flow('QFX', 'A', 64);
  var awayOut = flow(spine, 'QFX', 63);
  var routing = scenario('routing', 'Routing, ECMP', away, [
    wire('A talks to a server far away', 'A opens a QUIC session to 198.51.100.7. The switch has two uplinks, to spines S1 and S2, and both lead there at equal cost.', {
      groups: [[send('A', 'QFX', 'Data', away, 'First packet of a new session.', 1)]], lit: ['A'] }),
    chip('route', 'The longest match wins', 'The host table needs an exact match and has no 198.51.100.7, so the prefix table answers. Two entries match, and the /24 beats the default route. The result isn\u2019t a next hop but a group: two next hops of equal cost.', {
      via: FRONT.concat('mac'), table: lpmTable('VRF 0 and the destination, 198.51.100.7', { hit: [2], also: [3] }), meta: { 'In port': 'xe-0/0/1', VLAN: '10', VRF: '0', Routed: 'yes', 'Goes to': 'ECMP group 7' },
      note: 'Thousands of prefixes can point to the same group. When an uplink fails, software rewrites one group instead of thousands of routes.' }),
    chip('cpu', 'How the entry got there', 'OSPF and BGP put routes in the routing table on the Routing Engine. The best ones go to the kernel\u2019s forwarding table, from there to the forwarding software, and finally into the chip. This packet doesn\u2019t come here. It uses what was prepared.', {
      table: T('From protocol to chip', 'four copies', '198.51.100.0/24', ['Copy', 'Kept by', 'Holds'], [['Routing table', 'rpd', 'every route heard'], ['Forwarding table', 'kernel', 'best routes'], ['Forwarding software', 'PFE process', 'the same, as chip entries'], ['Prefix table', 'the chip', 'what packets use']], { hit: [3] }), background: true,
      stuck: 'Each copy can be right while the next is wrong. When a route looks perfect and traffic still goes elsewhere, compare them in this order. A full hardware table shows up as a route that exists in the first two and not in the last.' }),
    chip('hash', 'Which of the two?', 'Sending packets of one session over both links could reorder them. So the chip hashes the fields that stay the same for the whole session: source and destination address, protocol, and both ports. The result, modulo the group size, is the member.', {
      table: ecmpTable('hash ' + hex(h7, 4) + ', low bits modulo 2 = ' + pick, pick), meta: { Hash: hex(h7, 4), 'Goes to': 'next hop ' + (pick ? 2002 : 2001) + ', ' + PORT[spine] },
      note: 'Up to 64 members fit in a group. The hash value here comes from a stand-in function, because the chip\u2019s own isn\u2019t published in full.',
      stuck: 'The choice ignores load. Two large sessions can land on the same link while the other is idle, and one session never gets more than one link\u2019s speed.' }),
    chip('header', 'The next hop\u2019s address, not the server\u2019s', 'After the filter, the buffer and the queue, next hop ' + (pick ? 2002 : 2001) + ' supplies the MAC address of ' + spine + '. The uplinks are routed ports, so there is no VLAN. The IP addresses stay as they are.', {
      via: ['ifp'].concat(BUFFER, 'queue'), table: nhTable(pick ? 2 : 1), frame: awayOut, meta: { Filter: 'accept', Queue: '0, best effort', Cells: '1' } }),
    wire('On to ' + spine, 'The spine does all of this again with its own tables: my-station, prefix, group, hash, new header.', {
      groups: [[send('QFX', spine, 'Data', awayOut, 'Session 49152 to 443. Always on this link.')]], lit: [spine], frame: awayOut }),
    chip('hash', 'When two switches think alike', 'Suppose the spine used exactly the same hash. Every session it receives from this uplink has already given the result ' + pick + ', so it would give ' + pick + ' again. The spine would send everything one way and leave its other links empty.', {
      table: T('The spine\u2019s choice for our sessions', 'polarisation', 'the same five fields', ['Spine\u2019s hash', 'Link 0', 'Link 1'], [['same as ours', pick ? '0%' : '100%', pick ? '100%' : '0%'], ['different', 'about 50%', 'about 50%']], { hit: [1] }), background: true,
      note: 'Inside one switch, LAG and ECMP read different parts of the hash for the same reason. A LAG behind an ECMP group would otherwise polarise too.' })
  ]);

  /* Multicast */

  var join = { dst: 'group', src: 'B', ip: { from: IPS.B, to: IPS.group, ttl: 1, kind: 'igmp', pick: 6 } };
  var joinC = { dst: 'group', src: 'C', ip: { from: IPS.C, to: IPS.group, ttl: 1, kind: 'igmp', pick: 6 } };
  var stream = { dst: 'group', src: 'A', ip: { from: IPS.A, to: IPS.group, ttl: 16, kind: 'udp', pick: 6 } };
  var streamOut = { dst: 'group', src: 'QFX', ip: { from: IPS.A, to: IPS.group, ttl: 15, kind: 'udp', pick: 6 } };
  var l2mc = function (rows, key, x) { return T('Snooping entries', HASHED, key, ['VLAN', 'Group', 'Port list'], rows, x); };
  var multicast = scenario('multicast', 'Multicast', join, [
    wire('B joins a group', 'A is about to stream to 239.1.1.10. B wants it and sends an IGMP report to say so.', {
      groups: [[send('B', 'QFX', 'IGMP', join, 'I want to receive 239.1.1.10.', 1)]], lit: ['B'] }),
    chip('cpu', 'The report is trapped', 'With snooping on, IGMP isn\u2019t forwarded like other multicast. The chip recognises protocol 2 and sends the packet to the CPU. Software adds xe-0/0/2 to the port list for this VLAN and group, and writes the list back into the chip.', {
      via: FRONT.concat('mac', 'ifp', 'admit', 'queue'), table: l2mc([['10', '239.1.1.10', 'xe-0/0/2']], 'VLAN 10 and the group', { fresh: [0] }), meta: { 'In port': 'xe-0/0/2', VLAN: '10', VRF: '0', 'Goes to': 'CPU, IGMP' },
      stuck: 'Reports are sent in answer to a querier. With snooping but no querier in the VLAN, entries expire after a few minutes and the stream stops for everyone.' }),
    wire('C joins from VLAN 20', 'The switch routes multicast between VLANs with PIM. C\u2019s report therefore does two things: a snooping entry in VLAN 20, and irb.20 as an outgoing interface for the group.', {
      groups: [[send('C', 'QFX', 'IGMP', joinC, 'I want to receive 239.1.1.10.', 1)]], lit: ['C'], frame: joinC,
      table: l2mc([['10', '239.1.1.10', 'xe-0/0/2'], ['20', '239.1.1.10', 'xe-0/0/3']], 'VLAN and group', { hit: [0], fresh: [1] }) }),
    wire('A sends one packet', 'There is no ARP for a group. The MAC address comes from the IP address: 01:00:5e and the last 23 bits. 5 bits are lost on the way, so 32 groups share each MAC address.', {
      groups: [[send('A', 'QFX', 'Video', stream, 'One packet for whoever is listening.', 1)]], lit: ['A'], frame: stream }),
    chip('route', 'Source, group, and the way in', 'The multicast entry is keyed by source and group, and it names the VLAN the packet must arrive on. That is the reverse path check: is this the interface I would use to reach A? It is irb.10, so the packet is accepted.', {
      via: FRONT.concat('mac'), table: T('Multicast table', HASHED, 'VRF, source and group', ['Source, group', 'Must enter by', 'Result'], [['10.0.10.11, 239.1.1.10', 'VLAN 10', 'list 40']], { hit: [0] }), meta: { 'In port': 'xe-0/0/1', VLAN: '10', VRF: '0', Routed: 'also', 'Goes to': 'multicast list 40' },
      note: 'These entries use the host table\u2019s memory, and each takes more space than a unicast host.',
      stuck: 'The first packet of a new source has no entry and goes to the CPU, which builds one. A packet that arrives on the wrong interface is dropped, even if a receiver is waiting.' }),
    chip('buffer', 'Written once, copied by pointer', 'List 40 has two parts: a port to bridge to in VLAN 10, and a port to route to in VLAN 20. The packet is in memory once, with two queue entries pointing at it.', {
      via: ['hash', 'ifp', 'admit'], table: T('Multicast list 40', INDEX, 'the list number', ['VLAN', 'Port', 'Treatment'], [['10', 'xe-0/0/2', 'bridge, no change'], ['20', 'xe-0/0/3', 'route, new header']], { hit: [0, 1] }), meta: { Filter: 'accept', Queue: '8, multidestination', Cells: '1', Copies: '2' },
      stuck: 'If the port of one receiver is congested, its copy keeps the cells occupied after the others have gone. A single slow receiver can use up the multidestination budget.' }),
    chip('header', 'Only the routed copy changes', 'The VLAN 20 copy gets the switch\u2019s MAC address as source and a TTL one lower. The destination MAC address stays, because it follows from the group and not from a next hop.', {
      via: ['queue'], frame: streamOut, note: 'So there is no ARP entry and no next hop number in multicast routing. The outgoing interface is enough.' }),
    wire('Two copies, two treatments', 'B gets A\u2019s frame untouched, with TTL 16. C gets the routed copy, with TTL 15.', {
      groups: [[send('QFX', 'B', 'Video', stream, 'The copy bridged in VLAN 10.', 1), send('QFX', 'C', 'Video', streamOut, 'The copy routed to VLAN 20.', 1)]], lit: ['B', 'C'], frame: streamOut,
      stuck: 'Many applications send multicast with a TTL of 1. It then works inside one VLAN and never crosses to the next, with nothing wrong in the network.' })
  ]);

  /* VXLAN */

  var toD = { dst: 'D', src: 'A', ip: { from: IPS.A, to: IPS.D, ttl: 64, kind: 'icmp' } };
  var hv = flowHash(IPS.A, IPS.D, 1, 0, 0);
  var vpick = ecmpBits(hv) % 2;
  var vspine = vpick ? 'S2' : 'S1';
  var entropy = 49152 + (hv & 16383);
  var tunnel = change(toD, { vx: { dst: vspine, src: 'QFX', from: IPS.vtep, to: IPS.vtep2, sport: entropy } });
  var back = { dst: 'A', src: 'D', ip: { from: IPS.D, to: IPS.A, ttl: 64, kind: 'icmp', reply: true } };
  var backHash = flowHash(IPS.D, IPS.A, 1, 0, 0);
  var tunnelBack = change(back, { vx: { dst: 'QFX', src: 'S1', from: IPS.vtep2, to: IPS.vtep, sport: 49152 + (backHash & 16383) } });
  var vxlan = scenario('vxlan', 'VXLAN', toD, [
    wire('A pings D, on another switch', 'D is in the same subnet and VLAN as A, but behind Leaf 2. Between them is a routed network, with no VLAN across it. A sends an ordinary frame to D\u2019s MAC address and knows nothing about that.', {
      groups: [[send('A', 'QFX', 'Ping', toD, 'D, are you there?')]], lit: ['A'] }),
    chip('cpu', 'How this switch heard of D', 'Leaf 2 learned D on its own port and announced it with BGP, as an EVPN type 2 route: this MAC address, in this segment, is behind my tunnel endpoint. Software here wrote it into the MAC table. No flooding was needed.', {
      table: T('EVPN type 2 route', 'BGP', 'from Leaf 2', ['Field', 'Value'], [['MAC and IP', short('D') + ', ' + IPS.D], ['Segment (VNI)', String(VNI)], ['Next hop (VTEP)', IPS.vtep2]], { fresh: [0, 1, 2], plain: true }), background: true,
      stuck: 'Remote addresses come from BGP and local ones from traffic. If D is missing here, look at the BGP session and at Leaf 2, not at this switch\u2019s ports.' }),
    chip('mac', 'The answer is a tunnel, not a port', 'The usual lookup, VLAN 10 and D\u2019s address. This time the result is a virtual port: the tunnel to 192.0.2.2. The VLAN also maps to a segment number, VNI 10010.', {
      via: FRONT, table: macTable(['A', 'B', 'D'], 'VLAN 10 and the destination MAC', { hit: [2] }), meta: { 'In port': 'xe-0/0/1', VLAN: '10', VRF: '0', Routed: 'no', 'Goes to': 'tunnel to 192.0.2.2' },
      note: 'On older QFX5000 models, the chip stores one tunnel per remote MAC address. If D were connected to two leaves, all traffic to D would use one of them, and other hosts could use the other.' }),
    chip('hash', 'One hash, used twice', 'The tunnel leads to an ECMP group, the two uplinks. The chip hashes the inner packet and picks ' + vspine + '. It keeps the same hash to fill in the outer UDP source port, ' + entropy + '.', {
      via: ['route'], table: ecmpTable('inner hash ' + hex(hv, 4) + ', modulo 2 = ' + vpick, vpick), meta: { Hash: hex(hv, 4), 'Goes to': 'tunnel, by ' + PORT[vspine] },
      note: 'Spines see only the outer header, and between two leaves its addresses are always the same. The source port is what lets them tell sessions apart.' }),
    chip('header', 'Fifty bytes in front', 'On the way out the chip adds four headers: outer Ethernet (14 bytes), outer IP (20), UDP (8) and VXLAN (8). The original frame, MAC addresses included, is now cargo. Its TTL is untouched, because for A and D this is still switching.', {
      via: ['ifp'].concat(BUFFER, 'queue'), table: T('Tunnel headers', INDEX, 'the tunnel and next hop numbers', ['Header', 'From', 'To'], [['Outer Ethernet', short('QFX'), short(vspine) + ', ' + vspine], ['Outer IP', IPS.vtep, IPS.vtep2], ['UDP', String(entropy), '4789'], ['VXLAN', 'VNI ' + VNI, '']], { fresh: [0, 1, 2, 3], plain: true }), frame: tunnel, meta: { Filter: 'accept', Queue: '0, best effort', Cells: '1' },
      stuck: 'A full 1500-byte packet becomes a 1550-byte outer packet. If one link in the middle has an MTU of 1500, pings work and large transfers hang. Set the underlay MTU to 9000 or more.' }),
    wire('The spine sees only the outside', 'To ' + vspine + ' this is a UDP packet from one loopback address to another. It has no idea that VLAN 10, A or D exist.', {
      groups: [[send('QFX', vspine, 'VXLAN', tunnel, 'UDP from 192.0.2.1 to 192.0.2.2. Cargo inside.', 3)]], lit: [vspine], frame: tunnel }),
    wire('D\u2019s answer arrives', 'Leaf 2 did the same in the other direction. The reply reaches this switch through S1, wrapped in the same four headers.', {
      groups: [[send('S1', 'QFX', 'VXLAN', tunnelBack, 'UDP from 192.0.2.2 to 192.0.2.1. Cargo inside.', 3)]], lit: ['S1'], frame: tunnelBack }),
    chip('vlan', 'Unwrapping comes first', 'The outer destination MAC is the switch, the outer IP address is its own tunnel endpoint, and the UDP port is 4789. Three matches end the tunnel. The VNI maps back to VLAN 10, and from here on the lookups use the inner headers.', {
      via: ['port', 'parser', 'vfp'], table: T('Tunnel end', HASHED, 'outer IP, UDP port and VNI', ['Outer IP to', 'UDP', 'VNI', 'Result'], [[IPS.vtep, '4789', String(VNI), 'VLAN 10']], { hit: [0] }), meta: { 'In port': 'et-0/0/50', VLAN: '10', VRF: '0', Tunnel: 'from 192.0.2.2' },
      note: 'The parser had to reach the inner headers for this, about 90 bytes into the frame.' }),
    chip('mac', 'Then an ordinary lookup', 'The inner destination is A, in VLAN 10, on xe-0/0/1. The outer headers are simply not sent on. D\u2019s address isn\u2019t learned from this packet, because EVPN has already said where D is.', {
      table: macTable(['A', 'B', 'D'], 'VLAN 10 and the inner destination MAC', { hit: [0] }), meta: { Routed: 'no', 'Goes to': 'xe-0/0/1' },
      note: 'A flooded frame that came out of a tunnel is never sent into another tunnel. That rule, split horizon, is what keeps a full mesh of tunnels free of loops.' }),
    wire('A sees a neighbour', 'A receives a plain frame from D, with the TTL unchanged. From where A sits, D could be on the next port.', {
      groups: [[send('QFX', 'A', 'Reply', back, 'Yes, I\u2019m here.')]], lit: ['A'], frame: back })
  ], { far: true });

  /* Congestion */

  var one = limit(7, 1);
  var two = limit(7, 2);
  var burst = { dst: 'B', src: 'A', ip: { from: IPS.A, to: IPS.B, ttl: 64, kind: 'udp', ports: QUIC } };
  var burst2 = { dst: 'B', src: 'D', vlan: 10, ip: { from: '10.0.10.21', to: IPS.B, ttl: 64, kind: 'udp', ports: QUIC } };
  var congestion = scenario('congestion', 'Congestion', burst, [
    wire('Two senders, one receiver', 'A sends to B at 10 Gb/s. A host behind the other switch starts doing the same. B\u2019s port can carry 10 Gb/s, and 20 are arriving. Every lookup will be right, and packets will still be lost.', {
      groups: [[send('A', 'QFX', 'Data', burst, 'Part of a transfer at 10 Gb/s.', 1), send('SW2', 'QFX', 'Data', burst2, 'Another 10 Gb/s for the same port.', 2)]], lit: ['A', 'SW2'] }),
    chip('admit', 'Reserved memory goes first', 'Queue 0 of xe-0/0/2 starts to grow. Each queue has a small reserve that nobody else can use, a few tens of kilobytes. At this rate it is gone in well under a tenth of a millisecond.', {
      via: FRONT.concat('mac', 'route', 'hash', 'ifp'), table: bars('Buffer accounting', 'xe-0/0/2, queue 0', [['Reserved for this queue', 1, 'full'], ['Shared, of ' + num(SHARED) + ' KB', 0.01, 'just started']]), meta: { 'In port': 'xe-0/0/1, ae0', VLAN: '10', Routed: 'no', 'Goes to': 'xe-0/0/2', Filter: 'accept', Queue: '0, best effort' } }),
    chip('buffer', 'Then the shared pool, up to a moving limit', 'After that the queue borrows from memory that all ports share. How much depends on a setting called alpha and on how many queues are asking. With alpha 1 and a single congested queue, the limit is half of the pool: ' + num(one) + ' KB.', {
      table: bars('Shared pool, ' + num(SHARED) + ' KB', 'pool \u00d7 alpha \u00f7 (1 + alpha \u00d7 queues)', [['xe-0/0/2 queue 0', one / SHARED, num(one) + ' KB'], ['Free', 1 - one / SHARED, num(SHARED - one) + ' KB']]),
      note: 'The limit is never the whole pool, so there is always something left for the next port that needs it.' }),
    chip('buffer', 'A second queue changes the limit for the first', 'Another port becomes congested. The same formula now gives each queue a third, ' + num(two) + ' KB. The first queue is suddenly above its limit. It isn\u2019t cut back, but it can\u2019t take anything new until it has drained.', {
      table: bars('Shared pool, ' + num(SHARED) + ' KB', 'pool \u00d7 alpha \u00f7 (1 + alpha \u00d7 queues)', [['xe-0/0/2 queue 0', two / SHARED, num(two) + ' KB'], ['xe-0/0/3 queue 0', two / SHARED, num(two) + ' KB'], ['Free', 1 - 2 * two / SHARED, num(SHARED - 2 * two) + ' KB']]),
      stuck: 'So a port can begin to drop because of traffic on a different port. Look at the whole switch when drops appear on a link that isn\u2019t busier than usual.' }),
    chip('admit', 'Tail drop', 'The limit is reached, and the next packet for this queue isn\u2019t admitted. It is dropped before it is stored, after a full set of successful lookups. The sender finds out only when TCP misses an acknowledgement.', {
      stop: true, table: bars('Buffer accounting', 'xe-0/0/2, queue 0', [['Reserved for this queue', 1, 'full'], ['Shared, this queue\u2019s limit', 1, 'full: drop']]), meta: { Dropped: 'tail drop, queue 0' },
      note: 'Dropping by the output queue is deliberate. If the input side ran out first, packets for idle ports would be lost along with the ones for the busy port.',
      stuck: 'Look for these as output drops on the port that is overloaded, not on the port where the traffic came in.' }),
    chip('queue', 'Who gets to leave first', 'While data waits in queue 0, an OSPF Hello arrives in queue 7 and goes ahead of it. Weights divide what is left between the other queues. Priority doesn\u2019t create bandwidth. It decides who waits.', {
      table: T('Queues on xe-0/0/2', 'scheduler', 'forwarding class', ['Queue', 'Class', 'Waiting'], [['0', 'best effort', num(two) + ' KB'], ['7', 'network control', 'one Hello, next to go']], { hit: [1], also: [] }),
      note: 'With ECN switched on, the chip marks packets once the queue passes a threshold, and TCP slows down before anything has to be dropped.' }),
    wire('How long did it take?', 'The queue filled at 10 Gb/s, the difference between what came in and what could leave. ' + num(one) + ' KB last ' + millis(one, 10).toFixed(0) + ' milliseconds. A five-minute traffic graph shows nothing at all.', {
      groups: [[send('QFX', 'B', 'Data', burst, 'I waited in line for this.', 1)]], lit: ['B'],
      stuck: 'Drops on a port that averages 20% are usually bursts like this one. Try the calculator below to see how quickly a buffer disappears.' })
  ]);

  /* To the CPU */

  var probe = { dst: 'QFX', src: 'A', ip: { from: IPS.A, to: IPS.far, ttl: 1, kind: 'udp', trace: true, pick: 6 } };
  var probeBytes = (function () { var s = sectionsOf(probe); return P.toBytes(s[1].fields.concat(s[2].fields)).slice(0, 28); })();
  var expired = { dst: 'A', src: 'QFX', ip: { from: IPS.gw10, to: IPS.A, ttl: 64, kind: 'icmp', expired: probeBytes, pick: 9 } };
  var toCpu = scenario('to-the-cpu', 'To the CPU', probe, [
    wire('A runs a traceroute', 'A sends a packet to 198.51.100.7 with a TTL of 1. It is meant to die here, so that A learns who is on the path.', {
      groups: [[send('A', 'QFX', 'Probe', probe, 'Let\u2019s see who drops this one.', 1)]], lit: ['A'] }),
    chip('route', 'A route, but no time left', 'My-station matches and the prefix lookup finds a good route. But the TTL is 1, and routing would make it zero. The chip can\u2019t write an explanation to A, so it marks the packet as an exception.', {
      via: FRONT.concat('mac'), table: lpmTable('VRF 0 and the destination, 198.51.100.7', { hit: [2], also: [3] }), stop: true, meta: { 'In port': 'xe-0/0/1', VLAN: '10', VRF: '0', Routed: 'yes', 'Goes to': 'CPU, TTL expired' } }),
    chip('ifp', 'Guards on the way to the CPU', 'The filter on lo0 is applied here, in hardware, before anything reaches the Routing Engine. Then each kind of exception gets its own rate limit.', {
      via: ['hash'], table: T('Reasons to go to the CPU', 'exceptions', 'why this packet is special', ['Reason', 'Example'], [['TTL expired', 'traceroute'], ['For the switch itself', 'SSH, SNMP, BGP'], ['Control protocols', 'OSPF, LACP, spanning tree'], ['Needs resolving', 'ARP for a silent host'], ['Trapped', 'IGMP with snooping']], { hit: [0] }), meta: { Filter: 'lo0 accept' },
      stuck: 'By default the lo0 filter gets only a few hundred hardware entries. A long list of management prefixes can exceed that, so check that the filter was really installed.' }),
    chip('cpu', 'The CPU is just another port', 'To the chip, the CPU is an output port with queues of its own. The packet is buffered and scheduled like any other, then crosses an internal link to the Routing Engine. That link carries a tiny fraction of what the front ports can.', {
      via: BUFFER.concat('queue'), table: T('Queues to the CPU', 'scheduler', 'reason', ['Traffic', 'Priority'], [['LACP, spanning tree, OSPF, BGP', 'high'], ['ARP, IGMP', 'middle'], ['TTL expired, resolve', 'low']], { hit: [2] }), meta: { Queue: 'to CPU, low', Cells: '1' },
      stuck: 'Without separate queues, a traceroute storm could push out LACP and OSPF packets, and healthy links would go down.' }),
    chip('header', 'The answer is a new packet', 'The kernel writes an ICMP time exceeded message with the start of A\u2019s probe inside, from 10.0.10.1 to A. Software already knows the port and the MAC address, so the packet goes straight to a queue and out.', {
      via: ['queue'], frame: expired, meta: { 'In port': 'CPU', 'Goes to': 'xe-0/0/1', Queue: 'network control', Filter: 'not applied' } }),
    wire('Hop 1 has a name', 'The answer comes from 10.0.10.1. The next probe, with TTL 2, will name the spine.', {
      groups: [[send('QFX', 'A', 'ICMP', expired, 'Your packet died here. I\u2019m 10.0.10.1.', 1)]], lit: ['A'], frame: expired,
      stuck: 'Loss or delay shown at a middle hop usually means its rate limit was reached, or its CPU was busy. Transit traffic never sees that CPU. If the last hop is clean, the path is clean.' })
  ]);

  var scenarios = [switching, flooding, between, routing, multicast, vxlan, congestion, toCpu];
  if (typeof module !== 'undefined' && module.exports) { module.exports = { scenarios: scenarios, crc16: crc16, flowHash: flowHash, limit: limit, millis: millis, cellsFor: cellsFor }; return; }

  /* ---------- Page ---------- */

  var esc = P.esc;
  var text = P.text;
  var line = P.line;
  // Box: key, two label lines, first and last column (of 8), lane.
  var BOXES = [
    ['port', 'Port', 'in', 0, 0, 0], ['parser', 'Parser', '', 1, 1, 0], ['vfp', 'Filter', 'VFP', 2, 2, 0], ['vlan', 'VLAN', '', 3, 3, 0], ['mac', 'MAC', 'table', 4, 4, 0], ['route', 'Route', 'tables', 5, 5, 0], ['hash', 'Hash', '', 6, 6, 0], ['ifp', 'Filter', 'IFP', 7, 7, 0],
    ['cpu', 'CPU', '', 0, 1, 1], ['queue', 'Queues', '', 3, 4, 1], ['buffer', 'Memory', '', 5, 6, 1], ['admit', 'Room?', '', 7, 7, 1],
    ['header', 'New', 'header', 3, 3, 2], ['tag', 'VLAN', 'tag', 4, 4, 2], ['efp', 'Filter', 'EFP', 5, 5, 2], ['out', 'Port', 'out', 6, 7, 2]
  ];
  // Memories behind each box, top to bottom.
  var MEM = { vfp: ['TCAM'], vlan: ['SRAM'], mac: ['CAM', 'TCAM'], route: ['CAM', 'TCAM'], hash: ['SRAM'], ifp: ['TCAM'], buffer: ['SRAM'], header: ['SRAM'], tag: ['SRAM'], efp: ['TCAM'] };
  var ROWS = [42, 129, 206];
  var LANES = ['Ingress pipeline: every lookup', 'Packet buffer', 'Egress pipeline: every change'];
  var KNOWS = ['In port', 'Tunnel', 'VLAN', 'VRF', 'Routed', 'Hash', 'Goes to', 'Filter', 'Queue', 'Cells', 'Copies', 'Dropped'];

  var view = function (ctx) {
    var $ = ctx.$;
    var stage = ctx.stage;
    var g = {};

    var layout = function () {
      var w = Math.max(300, stage.clientWidth);
      var m = w < 500 ? 8 : 20;
      var gap = w < 500 ? 5 : 12;
      var bw = (w - 2 * m - 7 * gap) / 8;
      g = { w: w, h: 246, m: m, box: {} };
      BOXES.forEach(function (b) {
        var x0 = m + b[3] * (bw + gap);
        var x1 = m + b[4] * (bw + gap) + bw;
        g.box[b[0]] = { x: (x0 + x1) / 2, y: ROWS[b[5]], w: x1 - x0, h: 38, t: b };
      });
      var far = ctx.scen().far;
      g.at = {
        QFX: [w / 2, 122], S1: [w * (far ? 0.26 : 0.33), 24], S2: [w * (far ? 0.54 : 0.67), 24],
        A: [w * 0.13, 208], B: [w * 0.37, 208], C: [w * 0.62, 208], SW2: [w * 0.87, 208], Leaf2: [w - 44, 78]
      };
    };
    var svg = function (label, body) {
      stage.innerHTML = '<svg viewBox="0 0 ' + g.w + ' ' + g.h + '" width="' + g.w + '" height="' + g.h + '" role="img" aria-label="' + esc(label) + '">' + body + '<g class="player-air"></g></svg>';
    };

    var map = function (s) {
      var a = g.at;
      var far = ctx.scen().far;
      var o = '';
      if (far) o += line(a.S1, a.Leaf2, 'player-link') + line(a.S2, a.Leaf2, 'player-link');
      ['S1', 'S2', 'A', 'B', 'C'].forEach(function (n) { o += line(a.QFX, a[n], 'player-link'); });
      o += line([a.QFX[0] - 3, a.QFX[1] + 3], [a.SW2[0] - 3, a.SW2[1] + 3], 'player-link') + line([a.QFX[0] + 3, a.QFX[1] - 3], [a.SW2[0] + 3, a.SW2[1] - 3], 'player-link');
      [['S1', 'et-50'], ['S2', 'et-51'], ['A', 'xe-1'], ['B', 'xe-2'], ['C', 'xe-3'], ['SW2', 'ae0']].forEach(function (l) {
        var p = P.between(a.QFX, a[l[0]], 0.56);
        o += text(p[0], p[1] + 4, l[1], 'pkt-port');
      });
      var node = function (n, name, sub, up) {
        var p = a[n];
        var round = n === 'S1' || n === 'S2' ? 13 : n === 'SW2' || n === 'Leaf2' ? 0 : 5;
        return '<rect class="player-node' + (s.lit.indexOf(n) >= 0 ? ' is-lit' : '') + '" x="' + (p[0] - 27) + '" y="' + (p[1] - 13) + '" width="54" height="26" rx="' + round + '"/>' + text(p[0], p[1] + 5, name, 'player-name') + (sub ? text(p[0], up ? p[1] - 18 : p[1] + 26, sub, 'player-if') : '');
      };
      o += node('S1', 'S1') + node('S2', 'S2') + node('A', 'A', 'VLAN 10') + node('B', 'B', 'VLAN 10') + node('C', 'C', 'VLAN 20') + node('SW2', 'SW2', 'trunk');
      if (far) o += node('Leaf2', 'Leaf2', 'host D');
      o += '<rect class="pkt-ex" x="' + (a.QFX[0] - 42) + '" y="' + (a.QFX[1] - 16) + '" width="84" height="32"/>' + text(a.QFX[0], a.QFX[1] + 5, 'QFX5120', 'pkt-ex-t');
      svg('A QFX5120 with hosts A and B in VLAN 10, C in VLAN 20, a second switch on a two-port LAG, and uplinks to two spines.' + (far ? ' Behind the spines, Leaf 2 with host D.' : ''), o);
    };

    var internals = function (s, moving) {
      var b = g.box;
      var join = function (p, q) { return line(p, q, 'pkt-path'); };
      var o = LANES.map(function (t, i) { return text(g.m, ROWS[i] - 26, t, 'pkt-lane', 'start'); }).join('');
      var row = function (keys) { return keys.slice(1).map(function (k, i) { var u = b[keys[i]]; var v = b[k]; var d = v.x > u.x ? 1 : -1; return join([u.x + d * u.w / 2, u.y], [v.x - d * v.w / 2, v.y]); }).join(''); };
      o += row(['port', 'parser', 'vfp', 'vlan', 'mac', 'route', 'hash', 'ifp']) + row(['admit', 'buffer', 'queue', 'cpu']) + row(['header', 'tag', 'efp', 'out']);
      o += join([b.ifp.x, 79], [b.ifp.x, 110]) + join([b.header.x, 148], [b.header.x, 187]);
      BOXES.forEach(function (d) {
        var x = b[d[0]];
        var here = !moving && d[0] === s.box;
        var cls = here ? (s.stop ? ' is-stop' : ' is-here') : s.seen.indexOf(d[0]) >= 0 || (!here && d[0] === s.pos) ? ' is-seen' : '';
        o += '<g class="pkt-box' + cls + '"><rect x="' + (x.x - x.w / 2) + '" y="' + (x.y - x.h / 2) + '" width="' + x.w + '" height="' + x.h + '" rx="3"/>' +
          (d[2] ? text(x.x, x.y - 2.5, d[1], 'pkt-t') + text(x.x, x.y + 11, d[2], 'pkt-t') : text(x.x, x.y + 4.5, d[1], 'pkt-t')) + '</g>';
        (MEM[d[0]] || []).forEach(function (m, i) {
          var used = here && s.table && s.table.kind.indexOf(m + ',') === 0;
          o += '<g class="pkt-mem is-' + m.toLowerCase() + (used ? ' is-used' : '') + '"><rect x="' + (x.x - 16) + '" y="' + (x.y + 23 + i * 16) + '" width="32" height="14" rx="2"/>' + text(x.x, x.y + 33.5 + i * 16, m, 'pkt-mem-t') + '</g>';
        });
      });
      svg('Inside the chip. The packet is at: ' + (s.box ? b[s.box].t.slice(1, 3).join(' ') : 'the port') + '.', o);
    };

    // Whether this step carries on from the box of the step before it.
    var follows = function () { var was = ctx.before(); return was.view === 'chip' && was.pos && ctx.step().state.via[0] !== 'port'; };
    var token = function (f) {
      var s = ctx.step().state;
      if (ctx.step().background) return;
      var stops = [follows() ? ctx.before().pos : null].concat(s.via, s.box);
      var pts = stops.map(function (k) { return k ? [g.box[k].x, g.box[k].y] : [-10, 42]; });
      var pos = P.ease(f) * (pts.length - 1);
      var i = Math.min(pts.length - 2, Math.floor(pos));
      var p = P.between(pts[i], pts[i + 1], pos - i);
      stage.querySelector('.player-air').innerHTML = '<circle class="pkt-dot" cx="' + p[0] + '" cy="' + p[1] + '" r="9"/>';
    };
    var air = function (group, f) {
      var s = ctx.step().state;
      if (s.view === 'chip') {
        if (!stage.querySelector('.pkt-box') || f === 0) internals(Object.assign({}, s, { seen: follows() ? ctx.before().seen : [], box: follows() ? ctx.before().pos : null }), true);
        return token(f);
      }
      if (!stage.querySelector('.pkt-ex')) map(s);
      stage.querySelector('.player-air').innerHTML = group.map(function (p) {
        var a = g.at[p.from];
        var b = g.at[p.to];
        var c = P.between(a, b, 0.24 + 0.52 * P.ease(f));
        var wide = p.name.length * 7.2 + 14;
        return '<g class="player-pkt"><rect x="' + (c[0] - wide / 2) + '" y="' + (c[1] - 11) + '" width="' + wide + '" height="22" rx="2"/>' + text(c[0], c[1] + 4, p.name, 'player-pkt-t') + '</g>';
      }).join('');
    };

    var cellsOf = function (f) {
      var mac = function (k) { return short(k) + (k === 'all' ? '' : ', ' + OWNER[k]); };
      var o = f.vx ? [['Outer MACs', short(f.vx.src) + ' to ' + short(f.vx.dst)], ['Outer IPs', f.vx.from + ' to ' + f.vx.to], ['UDP', f.vx.sport + ' to 4789'], ['VNI', String(VNI)]] : [];
      o.push([(f.vx ? 'Inner to' : 'To MAC'), mac(f.dst)], [(f.vx ? 'Inner from' : 'From MAC'), mac(f.src)]);
      if (f.vlan) o.push(['Tag', 'VLAN ' + f.vlan]);
      if (f.arp) o.push(['ARP', f.arp.op === 1 ? 'who has ' + IPS[f.arp.to] + '?' : IPS[f.arp.from] + ' is ' + short(f.arp.from)]);
      else o.push(['From IP', f.ip.from], ['To IP', f.ip.to], ['TTL', String(f.ip.ttl)], ['Carries', f.ip.kind === 'igmp' ? 'IGMP report' : f.ip.kind === 'udp' ? 'UDP' + (f.ip.ports ? ' ' + f.ip.ports.join(' to ') : '') : f.ip.expired ? 'ICMP time exceeded' : f.ip.reply ? 'ICMP reply' : 'ICMP ping']);
      o.push(['Size', sizeOf(f) + ' bytes']);
      return o;
    };
    var list = function (box, now, old, fresh) {
      box.innerHTML = now.map(function (c) { return '<div class="' + (fresh && old[c[0]] !== c[1] ? 'is-new' : '') + '"><dt>' + c[0] + '</dt><dd>' + c[1] + '</dd></div>'; }).join('');
    };
    var tableHtml = function (t) {
      var has = function (l, i) { return l && l.indexOf(i) >= 0; };
      var o = '<p><b>' + t.title + '</b><i' + (HOW[t.kind] ? ' class="mem is-' + t.kind.split(',')[0].toLowerCase() + '"' : '') + '>' + t.kind + '</i><span>' + (t.bars ? '' : 'Key: ') + t.key + '</span>' + (HOW[t.kind] ? '<span>' + HOW[t.kind] + '</span>' : '') + '</p>';
      if (t.bars) return o + '<ul>' + t.rows.map(function (r) { return '<li><span>' + r[0] + '</span><b>' + r[2] + '</b><i class="' + (r[1] >= 1 ? 'is-full' : '') + '"><u style="width:' + Math.min(100, r[1] * 100).toFixed(1) + '%"></u></i></li>'; }).join('') + '</ul>';
      return o + '<table><thead><tr>' + t.cols.map(function (c) { return '<th>' + c + '</th>'; }).join('') + '</tr></thead><tbody>' + t.rows.map(function (r, i) {
        var c = has(t.hit, i) ? 'is-hit' : has(t.fresh, i) ? (t.plain ? '' : 'is-new') : has(t.also, i) ? 'is-also' : '';
        return '<tr class="' + c + '">' + r.map(function (x, j) { return '<td>' + x + (j === r.length - 1 && c && c !== 'is-hit' ? ' <em>' + (c === 'is-new' ? 'new' : 'also matches') + '</em>' : '') + '</td>'; }).join('') + '</tr>';
      }).join('') + (t.miss ? '<tr class="is-miss"><td colspan="' + t.cols.length + '">' + t.miss + '</td></tr>' : '') + '</tbody></table>';
    };
    var panels = function (s) {
      var box = $('.pkt-table');
      $('.mem-key').hidden = s.view !== 'chip';
      box.hidden = !s.table;
      if (s.table) box.innerHTML = tableHtml(s.table);
      var was = ctx.before();
      var known = KNOWS.filter(function (k) { return s.meta[k] !== undefined; }).map(function (k) { return [k, s.meta[k]]; });
      $('.pkt-knows').hidden = !known.length;
      list($('.pkt-meta'), known, was.meta, true);
      var old = {};
      cellsOf(was.frame).forEach(function (c) { old[c[0]] = c[1]; });
      list($('.pkt-now'), cellsOf(s.frame), old, ctx.ui.i > 0);
    };

    return {
      layout: layout,
      draw: function (s, done) {
        // While a step plays, show where it is going, not where the last one ended.
        var now = ctx.step().state;
        if (!done) { if (now.view === 'chip') return air([], 0); return map(Object.assign({}, s, { lit: [] })); }
        if (s.view === 'chip') internals(s, false); else map(s);
      },
      air: function (group, f) { air(group, f); },
      rest: function (group) { air(group, 0.5); },
      panels: panels,
      reaches: function () { return false; }
    };
  };

  P.start({ sets: { 1: scenarios }, view: view, flight: 1300 });

  /* ---------- Tools under the player ---------- */

  // Wires a group of buttons that act as one choice. pick(name) reads it.
  var choices = function (root, update) {
    root.addEventListener('click', function (e) {
      var b = e.target.closest('[data-set]');
      if (!b) return;
      root.querySelectorAll('[data-set="' + b.dataset.set + '"]').forEach(function (x) { x.setAttribute('aria-pressed', x === b ? 'true' : 'false'); });
      update();
    });
    return function (name) { return root.querySelector('[data-set="' + name + '"][aria-pressed="true"]').dataset.value; };
  };

  var lookup = document.querySelector('.tool-mem');
  if (lookup) {
    var HOSTS = [['10.0.10.11', 1011], ['10.0.20.30', 1030], ['10.0.99.1', 2001], ['10.0.99.5', 2002]];
    // Longest first, as they are stored. x is a byte the TCAM doesn't look at.
    var PREFIXES = [['10.0.10.x', 1], ['10.0.20.x', 1], ['198.51.100.x', 7], ['x.x.x.x', 7]];
    var NUMBERS = { 1: 'send to the CPU, to resolve', 7: 'ECMP group: next hops 2001 and 2002', 1011: 'to A, VLAN 10', 1030: 'to C, VLAN 20', 2001: 'to spine S1', 2002: 'to spine S2' };
    var part = function (n, name, mem, say, rows) {
      return '<div class="mem-part"><p class="tool-label"><b class="mem is-' + mem.toLowerCase() + '">' + mem + '</b> ' + n + '. ' + name + '</p><ul>' + rows.map(function (x) {
        return '<li class="' + x[2] + '"><span>' + x[0].replace(/x/g, '<u>x</u>') + '</span><b>' + x[1] + '</b></li>';
      }).join('') + '</ul><p>' + say + '</p></div>';
    };
    var drawMem = function () {
      var to = asked('to');
      var host = HOSTS.filter(function (x) { return x[0] === to; })[0];
      var fits = PREFIXES.filter(function (x) { return x[0].split('.').every(function (o, i) { return o === 'x' || o === to.split('.')[i]; }); });
      var number = host ? host[1] : fits[0][1];
      lookup.querySelector('.mem-parts').innerHTML =
        part(1, 'Host table', 'CAM', host ? 'All 32 bits match. The answer is number ' + number + '.' : 'No row is exactly ' + to + ', so this is a miss. A near miss counts for nothing.', HOSTS.map(function (x) { return [x[0], x[1], x === host ? 'is-hit' : '']; })) +
        part(2, 'Prefix table', 'TCAM', host ? 'Not needed, because the host table has already answered. Rows that would match are outlined.' : (fits.length > 1 ? 'Two rows match. The longer prefix is stored higher up, so it wins. ' : 'Only the default route matches, because all of it is \u201cdon\u2019t care\u201d. ') + 'The answer is number ' + number + '.', PREFIXES.map(function (x) { return [x[0], x[1], fits.indexOf(x) < 0 ? '' : x === fits[0] && !host ? 'is-hit' : 'is-also']; })) +
        part(3, 'Next hops and groups', 'SRAM', 'Nothing is searched here. The chip reads row ' + number + '.', Object.keys(NUMBERS).map(function (k) { return [k, NUMBERS[k], Number(k) === number ? 'is-hit' : '']; }));
    };
    var asked = choices(lookup, drawMem);
    drawMem();
  }

  var spread = document.querySelector('.tool-hash');
  if (spread) {
    // Deterministic made-up sessions, so that the picture is the same for everyone.
    var sessions = function (kind) {
      if (kind === 'one') return [flowHash(IPS.A, IPS.far, 17, QUIC[0], QUIC[1])];
      var out = [];
      for (var i = 0; i < 400; i += 1) {
        var r = (i * 7919 + 104729) % 65521;
        out.push(kind === 'blind' ? flowHash(IPS.vtep, IPS.vtep2, 17, 49152, 4789) : flowHash('10.0.' + (10 + i % 3) + '.' + (11 + r % 200), '198.51.100.' + (1 + i * 31 % 250), 6, 32768 + r % 28000, 443));
      }
      return out;
    };
    var bar = function (name, share) { return '<li><span>' + name + '</span><i><u style="width:' + (share * 100).toFixed(1) + '%"></u></i><b>' + Math.round(share * 100) + '%</b></li>'; };
    var count = function (hashes, n, f) { var c = new Array(n).fill(0); hashes.forEach(function (h) { c[f(h) % n] += 1; }); return c.map(function (x) { return hashes.length ? x / hashes.length : 0; }); };
    var drawHash = function () {
      var n = Number(chosen('links'));
      var kind = chosen('traffic');
      var same = chosen('second') === 'same';
      var all = sessions(kind);
      var first = count(all, n, ecmpBits);
      var busiest = first.indexOf(Math.max.apply(null, first));
      var there = all.filter(function (h) { return ecmpBits(h) % n === busiest; });
      var second = count(there, n, same ? ecmpBits : lagBits);
      spread.querySelector('.hash-one').innerHTML = first.map(function (x, i) { return bar('Link ' + i, x); }).join('');
      spread.querySelector('.hash-two').innerHTML = second.map(function (x, i) { return bar('Link ' + i, x); }).join('');
      spread.querySelector('.hash-from').textContent = 'The next switch, for what it gets on link ' + busiest;
      spread.querySelector('.tool-say').textContent = kind === 'one' ? 'One session has one set of addresses and ports, so it has one hash and one link. More links don\u2019t make it faster.'
        : kind === 'blind' ? 'Every packet has the same outer addresses and ports, so every packet takes the same link. This is a tunnel whose source port doesn\u2019t change with the cargo.'
        : same ? 'The first switch spreads the sessions well. The next one repeats the same sum on sessions that all gave the same answer, so it uses only one of its links.'
        : 'Both switches spread the sessions well. The shares are never exactly equal, because the hash counts sessions, not bytes.';
    };
    var chosen = choices(spread, drawHash);
    drawHash();
  }

  var pool = document.querySelector('.tool-buffer');
  if (pool) {
    var QUEUES = [1, 2, 3, 4, 6, 8, 12, 16, 24, 32];
    var SPEEDS = [1, 10, 25, 100];
    var OVER = [1.1, 1.25, 1.5, 2, 4, 10];
    var ALPHAS = ['1/128', '1/64', '1/32', '1/16', '1/8', '1/4', '1/2', '1', '2', '4', '8'];
    var knob = function (k) { return Number(pool.querySelector('#buf-' + k).value); };
    var span = function (ms) { return ms >= 10 ? Math.round(ms) + ' ms' : ms >= 1 ? ms.toFixed(1) + ' ms' : Math.round(ms * 1000) + ' \u00b5s'; };
    var drawBuffer = function () {
      var q = QUEUES[knob('queues')];
      var level = knob('alpha');
      var speed = SPEEDS[knob('speed')];
      var over = OVER[knob('over')];
      var kb = limit(level, q);
      var show = { queues: q, alpha: ALPHAS[level] + (level === 7 ? ', the default' : ''), speed: speed + ' Gb/s', over: over + ' times the port\u2019s speed' };
      Object.keys(show).forEach(function (k) { pool.querySelector('[data-out="' + k + '"]').textContent = show[k]; pool.querySelector('#buf-' + k).setAttribute('aria-valuetext', show[k]); });
      pool.querySelector('.tune-rate').innerHTML = 'Full after <b>' + span(millis(kb, speed * (over - 1))) + '</b>';
      pool.querySelector('.tune-pipe b').style.width = (q * kb / SHARED * 100).toFixed(1) + '%';
      pool.querySelector('.tune-pipe span').textContent = 'Each queue may take ' + num(kb) + ' KB. Together they use ' + Math.round(q * kb / SHARED * 100) + '% of the shared pool.';
      pool.querySelector('.tool-say').textContent = 'A packet that joins a full queue waits ' + span(millis(kb, speed)) + ' before it leaves. A bigger buffer loses fewer packets in a burst, and makes the rest wait longer.';
    };
    ['queues', 'alpha', 'speed', 'over'].forEach(function (k) { pool.querySelector('#buf-' + k).addEventListener('input', drawBuffer); });
    drawBuffer();
  }
})();
