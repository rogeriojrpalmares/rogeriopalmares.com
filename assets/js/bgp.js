// BGP, message by message: a session, route reflection, best path selection and
// a lost link. Every message is built as real bytes (RFC 4271, RFC 4456, RFC 5492
// and RFC 6793 formats). TCP is reduced to its bare header.
(function () {
  'use strict';

  var P = typeof module !== 'undefined' && module.exports ? require('./player.js') : window.Protocol;
  var F = P.F;
  var hex = P.hex;

  /* ---------- Messages ---------- */

  var ipb = function (a) { return a.split('.').map(Number); };
  var u16 = function (n) { return [n >> 8 & 255, n & 255]; };
  var u32 = function (n) { return [Math.floor(n / 16777216) & 255, n >> 16 & 255, n >> 8 & 255, n & 255]; };
  // A field given as whole bytes, for the variable-length parts.
  var B = function (short, name, bytes, shown, desc) { return F(bytes.length * 8, short, name, bytes, shown, desc); };
  var NET = '203.0.113.0/24';
  var nlri = function (p) {
    var a = p.split('/');
    var n = Math.ceil(Number(a[1]) / 8);
    return [Number(a[1])].concat(ipb(a[0]).slice(0, n));
  };

  var TYPES = { 1: 'OPEN', 2: 'UPDATE', 3: 'NOTIFICATION', 4: 'KEEPALIVE' };
  // o: from, to, src, dst, ebgp, says, and optionally drop. client: who opened TCP.
  var message = function (type, body, o) {
    var len = 19 + P.toBytes(body).length;
    var marker = [];
    for (var i = 0; i < 16; i += 1) marker.push(255);
    var head = [
      B('Marker', 'Marker', marker, 'all ones', 'Sixteen bytes of 0xff. TCP is a stream with no message boundaries, so this helps a receiver confirm where a message starts.'),
      F(16, 'Length', 'Length', len, len, 'Bytes in the whole message, this 19-byte header included.'),
      F(8, 'Type', 'Type', type, type, 'Type ' + type + ': ' + TYPES[type] + '. The original four types are OPEN, UPDATE, NOTIFICATION and KEEPALIVE. ROUTE-REFRESH was added later.')
    ];
    var sections = [{ label: 'BGP header', fields: head, pick: 2, list: true }];
    if (body.length) sections.push({ label: TYPES[type], fields: body, pick: o.pick || 0, list: true });
    P.place(sections);
    var opener = o.opener === o.from;
    return {
      from: o.from, to: o.to, says: o.says, drop: o.drop, name: TYPES[type], sections: sections, bytes: P.toBytes(head.concat(body)), open: body.length ? 1 : 0,
      ip: 'In TCP: ' + o.src + (opener ? '' : ' port 179') + ' \u2192 ' + o.dst + (opener ? ' port 179' : '') + (o.ebgp ? '. IP TTL 1, so it can\u2019t leave the link' : '. Sent between loopback addresses')
    };
  };
  var openMsg = function (as, hold, id, o) {
    return message(1, [
      F(8, 'Version', 'Version', 4, '4', 'BGP-4.'),
      F(16, 'My AS', 'My autonomous system', as, as, 'The sender\u2019s AS number. If it isn\u2019t the one configured for this neighbour, the session is refused. Larger AS numbers go in the capability below.'),
      F(16, 'Hold time', 'Hold time', hold, hold + ' s', 'Seconds of silence before the session is declared dead. The lower of the two offers is used.'),
      B('BGP identifier', 'BGP identifier', ipb(id), id, 'The router ID. It must be unique, and it breaks ties when choosing routes.'),
      F(8, 'Parameters length', 'Optional parameters length', 20, '20', 'Bytes of optional parameters that follow. These carry the capabilities.'),
      B('Capability', 'Capability: multiprotocol', [2, 6, 1, 4, 0, 1, 0, 1], 'IPv4 unicast', 'Which kinds of route this session will carry. IPv6, VPN and EVPN routes each need their own entry, and both sides must list it.'),
      B('Capability', 'Capability: route refresh', [2, 2, 2, 0], 'route refresh', 'Lets either side ask for all routes again after a policy change, without resetting the session.'),
      B('Capability', 'Capability: four-byte AS numbers', [2, 6, 65, 4].concat(u32(as)), as, 'The AS number again, in 32 bits. AS paths on this session then use four bytes per AS.')
    ], Object.assign({ pick: 1 }, o));
  };
  var ATTR = {
    origin: function () { return B('ORIGIN', 'ORIGIN (type 1)', [0x40, 1, 1, 0], 'IGP', 'How the route first entered BGP. IGP beats EGP, which beats incomplete.'); },
    path: function (list) {
      return B('AS_PATH', 'AS_PATH (type 2)', [0x40, 2, 2 + list.length * 4, 2, list.length].concat(list.reduce(function (o, n) { return o.concat(u32(n)); }, [])), list.join(' '), 'Every AS the route has crossed, nearest first. A router that finds its own AS here rejects the route, which is how BGP avoids loops between networks. It only grows when a route leaves an AS.');
    },
    hop: function (a) { return B('NEXT_HOP', 'NEXT_HOP (type 3)', [0x40, 3, 4].concat(ipb(a)), a, 'Where to send the traffic. The receiver must already know how to reach this address, or it can\u2019t use the route.'); },
    pref: function (n) { return B('LOCAL_PREF', 'LOCAL_PREF (type 5)', [0x40, 5, 4].concat(u32(n)), n, 'This AS\u2019s own preference for the route. Higher wins. It is shared over iBGP and never sent to another AS.'); },
    originator: function (a) { return B('ORIGINATOR_ID', 'ORIGINATOR_ID (type 9)', [0x80, 9, 4].concat(ipb(a)), a, 'The router ID of the router that brought the route into this AS. The first reflector adds it. A router that sees its own ID here ignores the route.'); },
    cluster: function (a) { return B('CLUSTER_LIST', 'CLUSTER_LIST (type 10)', [0x80, 10, 4].concat(ipb(a)), a, 'The cluster IDs of the reflectors the route has passed through. A reflector that finds its own cluster ID here ignores the route.'); }
  };
  var update = function (withdrawn, attrs, routes, o) {
    var w = withdrawn.reduce(function (a, p) { return a.concat(nlri(p)); }, []);
    var aLen = P.toBytes(attrs).length;
    var f = [F(16, 'Withdrawn length', 'Withdrawn routes length', w.length, w.length, w.length ? 'Bytes of withdrawn prefixes that follow.' : 'Zero: nothing is being withdrawn.')];
    withdrawn.forEach(function (p) { f.push(B('Withdrawn', 'Withdrawn route', nlri(p), p, 'I can no longer reach this. A withdrawal needs no attributes, only the prefix.')); });
    f.push(F(16, 'Attributes length', 'Total path attribute length', aLen, aLen, aLen ? 'Bytes of attributes that follow. They describe every prefix in this message.' : 'Zero: this message only withdraws.'));
    f = f.concat(attrs);
    routes.forEach(function (p) { f.push(B('Prefix', 'Network layer reachability information', nlri(p), p, 'The prefix being announced: a length, then only the bytes that matter.')); });
    return message(2, f, Object.assign({ pick: 1 }, o));
  };
  var keepalive = function (o) { return message(4, [], o); };
  var notification = function (code, sub, data, names, desc, o) {
    return message(3, [
      F(8, 'Error code', 'Error code', code, code + ', ' + names[0], desc),
      F(8, 'Subcode', 'Error subcode', sub, sub + (names[1] ? ', ' + names[1] : ''), names[1] ? 'Narrows down the error code.' : 'This error has no subcodes.')
    ].concat(data ? [B('Data', 'Data', data.bytes, data.shown, data.desc)] : []), o);
  };
  // TCP reduced to the 20-byte header.
  var tcp = function (o) {
    var up = o.opener === o.from;
    var ports = up ? [51240, 179] : [179, 51240];
    var bits = { SYN: 2, 'SYN ACK': 18, ACK: 16, 'RST ACK': 20 }[o.flags];
    var f = [
      F(16, 'Source port', 'Source port', ports[0], ports[0], up ? 'A temporary port on the router that opens the session.' : 'BGP listens on 179.'),
      F(16, 'Destination port', 'Destination port', ports[1], ports[1], up ? 'BGP listens on 179.' : 'Back to the port that asked.'),
      F(32, 'Sequence number', 'Sequence number', o.seq, o.seq, 'TCP\u2019s own numbering. BGP relies on it for order and resending.'),
      F(32, 'Acknowledgement number', 'Acknowledgement number', o.ack, o.ack, 'The next byte expected.'),
      F(4, 'Offset', 'Data offset', 5, '5', '5 \u00d7 4 = 20 bytes of header. The options are left out here.'), F(4, 'Rsvd', 'Reserved', 0, '0', 'Always zero.'),
      F(8, 'Flags', 'Flags', bits, o.flags, o.flags === 'RST ACK' ? 'RST: nothing is listening on this port. R2 has no BGP neighbour configured yet.' : 'The ordinary TCP handshake. The TCP page takes it apart.'),
      F(16, 'Window', 'Window', o.flags === 'RST ACK' ? 0 : 16384, o.flags === 'RST ACK' ? '0' : '16384', 'Flow control.'),
      F(16, 'Checksum', 'Checksum', 0, '', 'Covers the segment and the IP addresses.'), F(16, 'Urgent pointer', 'Urgent pointer', 0, '0', 'Unused.')
    ];
    f[8].value = P.sum16(ipb(o.src).concat(ipb(o.dst), [0, 6, 0, 20], P.toBytes(f)));
    f[8].shown = hex(f[8].value, 4);
    var s = P.place([{ label: 'TCP header', fields: f, pick: 6 }]);
    return { from: o.from, to: o.to, says: o.says, name: o.flags, sections: s, bytes: P.toBytes(f), open: 0, src: o.src, dst: o.dst, tcp: true, ip: 'In IPv4: ' + o.src + ' \u2192 ' + o.dst + ', protocol 6, TTL 1' };
  };

  /* ---------- Scenarios ---------- */

  var copyState = function (s) {
    var n = Object.assign({}, s);
    n.rib = (s.rib || []).map(function (r) { return Object.assign({}, r); });
    return n;
  };
  // One route in a router's table.
  var route = function (at, path, hop, from, best, prefix) { return { at: at, path: path, hop: hop, from: from, best: best, prefix: prefix || NET }; };

  var session = function () {
    var A1 = '192.0.2.1';
    var A2 = '192.0.2.2';
    var m = function (from, says, x) {
      return Object.assign({ from: from, to: from === 'R1' ? 'R2' : 'R1', src: from === 'R1' ? A1 : A2, dst: from === 'R1' ? A2 : A1, opener: 'R1', ebgp: true, says: says }, x);
    };
    var mine = '198.51.100.0/24';
    return P.expand({
      key: 'session', tab: 'The session', stage: 'session',
      start: { R1: 'Idle', R2: 'Idle', rib: [route('R1', [], 'local', 'itself', true), route('R2', [], 'local', 'itself', true, mine)] },
      steps: [
        { at: '0 s', title: 'Two networks, no trust yet',
          text: 'R1 belongs to AS 65001 and R2 to AS 65002. Unlike OSPF, BGP finds no neighbours by itself: each side must be told the other\u2019s address and AS number. So far only R1 has been configured.',
          wait: 'R1 to try.' },
        { at: '0 s', title: 'No answer: Active',
          text: 'R1 moves to Connect and opens TCP to port 179. R2 isn\u2019t expecting BGP, so it resets the connection. R1 moves to Active: it keeps listening and tries again when its retry timer ends.',
          note: 'No BGP message has been sent. In Connect and Active there is only TCP.',
          wait: 'R2 to be configured.',
          stuck: 'Active sounds healthy and isn\u2019t. TCP can\u2019t be established. Check that the other side is configured with your address, that a route to it exists, and that nothing blocks port 179.',
          groups: [[tcp(m('R1', 'Can we open TCP on port 179?', { flags: 'SYN', seq: 1000, ack: 0 }))], [tcp(m('R2', 'Nothing is listening here.', { flags: 'RST ACK', seq: 0, ack: 1001 }))]],
          change: function (n) { n.R1 = 'Active'; } },
        { at: '32 s', title: 'TCP connects',
          text: 'R2 is now configured. This time the handshake completes. Each side sends an OPEN as soon as TCP is up, and that puts both in OpenSent.',
          note: 'BGP leaves ordering, resending and flow control to TCP. OSPF had to build its own.',
          wait: 'the other side\u2019s OPEN.',
          groups: [[tcp(m('R1', 'Can we open TCP on port 179?', { flags: 'SYN', seq: 5000, ack: 0 }))], [tcp(m('R2', 'Yes.', { flags: 'SYN ACK', seq: 9000, ack: 5001 }))], [tcp(m('R1', 'We\u2019re connected.', { flags: 'ACK', seq: 5001, ack: 9001 }))]],
          change: function (n) { n.R1 = 'OpenSent'; n.R2 = 'OpenSent'; } },
        { at: '32 s', title: 'OPEN: who are you, and what can you do?',
          text: 'Each OPEN gives an AS number, a router ID, a hold time and a list of capabilities. Each side checks the AS number against its configuration. Both match, so both move to OpenConfirm.',
          note: 'The two sides offer 90 and 180 seconds of hold time. The lower one wins, so both use 90.',
          wait: 'a KEEPALIVE that confirms the OPEN.',
          groups: [[openMsg(65001, 90, '10.0.0.1', m('R1', 'I\u2019m AS 65001, router 10.0.0.1. Hold time 90.')), openMsg(65002, 180, '10.0.0.2', m('R2', 'I\u2019m AS 65002, router 10.0.0.2. Hold time 180.'))]],
          change: function (n) { n.R1 = 'OpenConfirm'; n.R2 = 'OpenConfirm'; } },
        { at: '32 s', title: 'KEEPALIVE: agreed',
          text: 'A KEEPALIVE is a bare 19-byte header. Here it means \u201cyour OPEN is fine\u201d. When it arrives, the session is Established, the only state in which routes are exchanged.',
          wait: 'routes.',
          groups: [[keepalive(m('R1', 'Your OPEN is fine.')), keepalive(m('R2', 'So is yours.'))]],
          change: function (n) { n.R1 = 'Established'; n.R2 = 'Established'; } },
        { at: '33 s', title: 'UPDATE: here is what I can reach',
          text: 'Each router announces its prefix with a set of attributes. R2 receives the AS path 65001 and the next hop 192.0.2.1, and now knows both where the prefix came from and where to send traffic.',
          note: 'AS_PATH says which networks the route crossed. NEXT_HOP says where to send the packets. The rest of BGP is mostly choosing between these.',
          wait: '',
          stuck: 'Established but no routes? On eBGP sessions many routers now send and accept nothing until a policy allows it. Look at the policies before the session.',
          groups: [[
            update([], [ATTR.origin(), ATTR.path([65001]), ATTR.hop(A1)], [NET], m('R1', 'You can reach 203.0.113.0/24 through me.', { pick: 3 })),
            update([], [ATTR.origin(), ATTR.path([65002]), ATTR.hop(A2)], [mine], m('R2', 'You can reach 198.51.100.0/24 through me.', { pick: 3 }))
          ]],
          change: function (n) { n.rib.push(route('R1', [65002], A2, 'R2', true, mine), route('R2', [65001], A1, 'R1', true)); } },
        { at: '62 s', title: 'Then silence, apart from keepalives',
          text: 'BGP never repeats a route. It sends changes only, so a stable session is almost silent. A KEEPALIVE every 30 seconds, a third of the hold time, shows that the other side is still there.',
          wait: 'a change.',
          timers: [['R1\u2019s hold timer', 90, 90], ['R2\u2019s hold timer', 90, 90]],
          groups: [[keepalive(m('R1', 'Still here.')), keepalive(m('R2', 'Still here.'))]] },
        { at: 'another day', title: 'If the AS number were wrong',
          text: 'Suppose R2 had been told to expect AS 65009. It would refuse R1\u2019s OPEN with a NOTIFICATION, and both would fall back to Idle. A NOTIFICATION always ends the session.',
          note: 'The error code says what went wrong, and the data field carries the AS number that wasn\u2019t accepted.',
          wait: '',
          stuck: 'A session that goes round Idle, Connect and OpenSent again and again has working TCP and a disagreement in the OPEN. The logged NOTIFICATION usually names it.',
          groups: [[openMsg(65001, 90, '10.0.0.1', m('R1', 'I\u2019m AS 65001.'))], [notification(2, 2, { bytes: u16(65001), shown: '65001', desc: 'The AS number that was refused.' }, ['OPEN error', 'bad peer AS'], 'Code 2: something in the OPEN wasn\u2019t acceptable.', m('R2', 'That isn\u2019t the AS I was told to expect. Goodbye.', { pick: 1 }))]],
          change: function (n) { n.R1 = 'Idle'; n.R2 = 'Idle'; n.rib = n.rib.filter(function (r) { return r.from === 'itself'; }); } }
      ]
    }, copyState);
  };

  var LOOP = { C1: '10.0.0.1', C2: '10.0.0.2', RR1: '10.0.0.11', RR2: '10.0.0.12' };
  var CLUSTER = '10.0.0.100';
  var reflector = function () {
    var i = function (from, to, says, x) { return Object.assign({ from: from, to: to, src: LOOP[from], dst: LOOP[to], opener: from, says: says }, x); };
    var plain = function () { return [ATTR.origin(), ATTR.path([65001]), ATTR.hop(LOOP.C1), ATTR.pref(100)]; };
    var reflected = function () { return plain().concat(ATTR.originator(LOOP.C1), ATTR.cluster(CLUSTER)); };
    var copyTo = function (from, to, drop) {
      return update([], reflected(), [NET], i(from, to, drop ? '203.0.113.0/24, reflected by cluster 10.0.0.100.' : '203.0.113.0/24, brought in by 10.0.0.1. I only reflected it.', { pick: drop ? 7 : 6, drop: drop }));
    };
    return P.expand({
      key: 'route-reflector', tab: 'Route reflector', stage: 'rr',
      start: { rib: [], flow: null },
      steps: [
        { at: 'before', title: 'The rule that makes reflectors necessary',
          text: 'C1, C2, RR1 and RR2 are all in AS 65000 and speak iBGP. A router never passes a route learned from one iBGP peer to another. The AS path doesn\u2019t change inside an AS, so it couldn\u2019t reveal a loop.',
          stuck: 'Without reflectors, every router must peer with every other. Four routers need 6 sessions and a hundred need 4950. The lines here are BGP sessions, not cables.',
          wait: 'a route from outside.' },
        { at: '0 ms', title: 'A route arrives from AS 65001',
          text: 'E, in the neighbouring network, announces 203.0.113.0/24 to C1 over eBGP. A route learned from eBGP may be passed to every iBGP peer.',
          wait: 'C1 to tell its own network.',
          groups: [[update([], [ATTR.origin(), ATTR.path([65001]), ATTR.hop('192.0.2.1')], [NET], { from: 'E', to: 'C1', src: '192.0.2.1', dst: '192.0.2.2', opener: 'E', ebgp: true, says: 'You can reach 203.0.113.0/24 through me.', pick: 3 })]],
          change: function (n) { n.rib.push(route('C1', [65001], '192.0.2.1', 'E', true)); } },
        { at: '5 ms', title: 'C1 tells both reflectors',
          text: 'C1 peers only with RR1 and RR2. It puts its own loopback, 10.0.0.1, in the next hop, so the others don\u2019t need a route to E\u2019s link. The AS path stays as it was.',
          note: 'LOCAL_PREF appears because this is iBGP. Changing the next hop is a policy choice (next-hop self), not automatic.',
          wait: 'the reflectors.',
          stuck: 'The most common iBGP fault is here. If C1 leaves E\u2019s address as the next hop and nobody else can reach it, the others receive the route but can\u2019t use it.',
          groups: [[update([], plain(), [NET], i('C1', 'RR1', 'You can reach 203.0.113.0/24 through me.', { pick: 4 })), update([], plain(), [NET], i('C1', 'RR2', 'You can reach 203.0.113.0/24 through me.', { pick: 4 }))]],
          change: function (n) { n.rib.push(route('RR1', [65001], LOOP.C1, 'C1', true), route('RR2', [65001], LOOP.C1, 'C1', true)); } },
        { at: '5 ms', title: 'An ordinary router would stop here',
          text: 'RR1 learned this over iBGP, so the normal rule says to keep it to itself, and C2 would never hear of it. A route reflector is allowed to break that rule for peers configured as its clients.',
          wait: 'the reflection.' },
        { at: '10 ms', title: 'The reflectors reflect',
          text: 'A route from a client goes to all other clients and to all non-clients. RR1 and RR2 each send it to C2. C2 is an ordinary router: it has no idea that its peers are reflectors.',
          note: 'Two attributes are added to stop loops: ORIGINATOR_ID, who brought the route in, and CLUSTER_LIST, which reflectors it has passed. Next hop, AS path and local preference must stay untouched.',
          wait: '',
          groups: [[copyTo('RR1', 'C2'), copyTo('RR2', 'C2')]],
          change: function (n) { n.rib.push(route('C2', [65001], LOOP.C1, 'RR1', true), route('C2', [65001], LOOP.C1, 'RR2', false)); } },
        { at: '10 ms', title: 'The loop check at work',
          text: 'The two reflectors peer with each other as non-clients, so each reflects the route to the other as well. Both use the cluster ID 10.0.0.100. Each finds its own ID in the list and ignores the copy.',
          note: 'CLUSTER_LIST does inside an AS what AS_PATH does between them. If I\u2019m already on the list, this has looped.',
          wait: '',
          stuck: 'Should redundant reflectors share a cluster ID? Sharing saves memory. Separate IDs let each keep the other\u2019s copy as a backup, which helps when a reflector and a client lose their session.',
          groups: [[copyTo('RR1', 'RR2', true), copyTo('RR2', 'RR1', true)]] },
        { at: '11 ms', title: 'C2 has two copies and picks one',
          text: 'Everything is equal: preference, AS path, next hop, originator and the length of the cluster list. The last tie-break decides, the lowest peer address, so C2 uses the copy from RR1.',
          wait: 'traffic.' },
        { at: 'later', title: 'Traffic doesn\u2019t go through the reflectors',
          text: 'C2 sends packets to the next hop, 10.0.0.1, which is C1. The reflectors handle routes, not traffic, so they can sit off the path and don\u2019t need fast ports.',
          wait: '',
          change: function (n) { n.flow = ['C2', 'C1', 'E']; } },
        { at: 'later', title: 'What it costs',
          text: 'A reflector passes on only its own best path. If two exits exist, clients hear about the one nearest to the reflector, which may be far from them, and they have no backup ready when it fails.',
          note: 'The ADD-PATH extension lets a reflector send several paths for one prefix. Optimal route reflection makes it choose from the client\u2019s position instead of its own.',
          wait: '' }
      ]
    }, copyState);
  };

  // Candidate paths for the best path contest.
  var CANDS = [
    { id: 'A', hop: 'no route', pref: 200, path: [65001], med: 0, kind: 'eBGP' },
    { id: 'B', hop: 'ok', pref: 90, path: [65001], med: 0, kind: 'eBGP' },
    { id: 'C', hop: 'ok', pref: 100, path: [65020, 65030, 65001], med: 0, kind: 'eBGP' },
    { id: 'D', hop: 'ok', pref: 100, path: [65010, 65001], med: 50, kind: 'eBGP' },
    { id: 'E', hop: 'ok', pref: 100, path: [65010, 65001], med: 10, kind: 'iBGP' },
    { id: 'F', hop: 'ok', pref: 100, path: [65010, 65001], med: 10, kind: 'eBGP' }
  ];
  var best = function () {
    var out = function (id) { return function (n) { n.out = n.out.concat(id); }; };
    return P.expand({
      key: 'best-path', tab: 'Best path', stage: 'best',
      start: { out: [], rib: [] },
      steps: [
        { at: 'six candidates', title: 'Six ways to reach one prefix',
          text: 'A router in AS 65000 has heard of 203.0.113.0/24 from six peers. BGP compares them one rule at a time. A path that loses at any rule is out, however good it looks on the rest.',
          wait: 'the first rule.' },
        { at: 'rule 1', col: 'hop', title: 'Can I reach the next hop?',
          text: 'Path A has the highest preference and the shortest path, but the router has no route to its next hop. It can\u2019t be used at all, so it isn\u2019t even compared.',
          wait: '', stuck: 'A route that was received but is never used almost always fails here.', change: out('A') },
        { at: 'rule 2', col: 'pref', title: 'Highest local preference',
          text: 'B is one AS away, closer than any other, and still loses. Local preference comes first: it is how a network says \u201cuse this provider, whatever the distance\u201d.',
          note: 'LOCAL_PREF controls traffic leaving your network. It is set where the route arrives and shared with every iBGP peer.', wait: '', change: out('B') },
        { at: 'rule 3', col: 'path', title: 'Shortest AS path',
          text: 'C crosses three networks and the others two. BGP counts networks, not kilometres or bandwidth, so a short AS path can still be the slower one.',
          note: 'A network can repeat its own AS number to make a path look longer (prepending). That is a hint to others about traffic coming in.', wait: '', change: out('C') },
        { at: 'rule 4', title: 'Lowest origin: a tie',
          text: 'Origin IGP beats EGP, which beats incomplete. All three remaining paths have origin IGP, so nothing changes. Most of the time this rule decides nothing.', wait: '' },
        { at: 'rule 5', col: 'med', title: 'Lowest MED, from the same neighbour',
          text: 'D, E and F all come from AS 65010, so their MEDs can be compared. D\u2019s is higher, and it is out. The neighbour is saying which of its entrances it would like you to use.',
          note: 'By default MED is compared only between paths from the same neighbouring AS. A missing MED counts as zero, the best value.', wait: '', change: out('D') },
        { at: 'rule 6', col: 'kind', title: 'eBGP before iBGP',
          text: 'E was heard from a router in our own network and F directly from the neighbour. Leaving through your own exit is better than carrying the traffic to someone else\u2019s. F wins.', wait: '', change: out('E') },
        { at: 'the tie-breaks', title: 'If two were still equal',
          text: 'Next comes the lowest IGP cost to the next hop. Between two external paths, Junos then keeps the one already in use. After that: lowest router ID, shortest cluster list, lowest peer address.',
          wait: '', stuck: 'The rules shown follow Junos. Cisco has a rule of its own before all of these, weight, which stays on one router. The full order can differ slightly between vendors.' },
        { at: 'the result', title: 'One winner, and only one is announced',
          text: 'F goes into the forwarding table and is the only path announced to other peers. The losers stay in memory. If F is withdrawn, the contest runs again without waiting for anyone.', wait: '' }
      ]
    }, copyState);
  };

  var failure = function () {
    var ADDR = { R1R2: '192.0.2.1', R2R1: '192.0.2.2', R1R3: '192.0.2.5', R3R1: '192.0.2.6', R2R3: '192.0.2.9', R3R2: '192.0.2.10' };
    var m = function (from, to, says, x) { return Object.assign({ from: from, to: to, src: ADDR[from + to], dst: ADDR[to + from], opener: from, ebgp: true, says: says }, x); };
    var gone = function (n, at, from) { n.rib = n.rib.filter(function (r) { return !(r.at === at && r.from === from); }); };
    return P.expand({
      key: 'link-failure', tab: 'Losing a link', stage: 'triangle',
      start: {
        cut: null, silent: null, flow: ['R3', 'R1'],
        rib: [route('R1', [], 'local', 'itself', true), route('R2', [65001], ADDR.R1R2, 'R1', true), route('R2', [65003, 65001], ADDR.R3R2, 'R3', false), route('R3', [65001], ADDR.R1R3, 'R1', true), route('R3', [65002, 65001], ADDR.R2R3, 'R2', false)]
      },
      steps: [
        { at: 'before', title: 'Three networks, two paths each',
          text: 'R1 announces 203.0.113.0/24 to both neighbours, and they announce it to each other. R3 uses the direct path because its AS path is shorter, and keeps the longer one in reserve.',
          wait: 'trouble.' },
        { at: '0 s', title: 'The cable between R1 and R3 is cut',
          text: 'The interface goes down. For a directly connected eBGP peer, most routers then end the session at once instead of waiting for the hold timer. R3 forgets everything R1 told it.',
          wait: 'R3 to choose again.',
          change: function (n) { n.cut = 'R1R3'; gone(n, 'R3', 'R1'); n.flow = null; } },
        { at: 'moments later', title: 'The reserve path takes over',
          text: 'R3 already has the path through R2, so it needs no messages from anyone. It puts that path into its forwarding table and traffic flows again.',
          wait: '',
          stuck: 'This is quick for one prefix. With a full internet table, updating hundreds of thousands of entries one by one can take many seconds, unless the router shares next hops between prefixes.',
          change: function (n) { n.rib.forEach(function (r) { if (r.at === 'R3') r.best = true; }); n.flow = ['R3', 'R2', 'R1']; } },
        { at: 'moments later', title: 'R3 takes back its offer',
          text: 'R3 had told R2 \u201cyou can reach it through me\u201d. Its only path now goes through R2 itself, so the offer is worthless, and R3 withdraws it.',
          note: 'A withdrawal is an UPDATE with the prefix in the first part and no attributes. It says what is gone, not why.',
          wait: '',
          groups: [[update([NET], [], [], m('R3', 'R2', 'I can no longer offer you 203.0.113.0/24.'))]],
          change: function (n) { gone(n, 'R2', 'R3'); } },
        { at: 'an hour later', title: 'R1 withdraws the prefix itself',
          text: 'R1 stops announcing 203.0.113.0/24. The news has to travel from network to network, each one updating its table before it tells the next.',
          wait: '',
          stuck: 'In a denser network, routers try longer and longer leftover paths before they give up. This path hunting is why a withdrawal can take minutes to settle across the internet, while a new route spreads in seconds.',
          groups: [[update([NET], [], [], m('R1', 'R2', '203.0.113.0/24 is gone.'))], [update([NET], [], [], m('R2', 'R3', '203.0.113.0/24 is gone.'))]],
          change: function (n) { n.rib = []; n.flow = null; } },
        { at: 'after 90 s of silence', title: 'If a link fails without going down',
          text: 'Now the path between R2 and R3 breaks somewhere in the middle and both ports stay up. No keepalive arrives, but neither router reacts until the hold timer runs out.',
          note: 'Error code 4, hold timer expired. The message is sent even though it will probably never arrive.',
          wait: '',
          stuck: 'Until then every route from that peer is still used, and the traffic is lost. BFD between the two routers cuts 90 seconds to less than one.',
          timers: [['R2\u2019s hold timer for R3', 0, 90], ['R3\u2019s hold timer for R2', 0, 90]],
          groups: [[Object.assign(notification(4, 0, null, ['hold timer expired'], 'Code 4: nothing was heard for the whole hold time.', m('R2', 'R3', 'I haven\u2019t heard from you for 90 seconds. Goodbye.')), { lost: true })]],
          change: function (n) { n.silent = 'R2R3'; } }
      ]
    }, copyState);
  };

  var scenarios = [session(), reflector(), best(), failure()];
  if (typeof module !== 'undefined' && module.exports) { module.exports = { scenarios: scenarios, cands: CANDS }; return; }

  /* ---------- Page ---------- */

  var esc = P.esc;
  var text = P.text;
  var line = P.line;
  // State, meaning, column and row in the picture.
  var MACHINE = [
    ['Idle', 'not trying', 0, 0], ['Connect', 'opening TCP', 1, 0], ['Active', 'retrying TCP', 2, 0],
    ['Established', 'routes flow', 0, 1], ['OpenConfirm', 'OPEN accepted', 1, 1], ['OpenSent', 'OPEN sent', 2, 1]
  ];
  var EDGES = [['Idle', 'Connect'], ['Connect', 'Active'], ['Active', 'OpenSent'], ['Connect', 'OpenSent'], ['OpenSent', 'OpenConfirm'], ['OpenConfirm', 'Established'], ['Established', 'Idle', 'back']];

  var view = function (ctx) {
    var $ = ctx.$;
    var stage = ctx.stage;
    var g = {};

    var layout = function () {
      var w = Math.max(300, stage.clientWidth);
      var kind = ctx.scen().stage;
      var e = Math.max(44, w * 0.11);
      g = { w: w, kind: kind, r: 23 };
      if (kind === 'session') { g.h = 280; g.at = { R1: [e + 20, 58], R2: [w - e - 20, 58] }; }
      else if (kind === 'rr') {
        var l = Math.max(142, w * 0.38);
        g.h = 266;
        g.at = { E: [36, 196], C1: [l, 196], C2: [w - 48, 196], RR1: [l, 66], RR2: [w - 48, 66] };
      } else { g.h = 252; g.at = { R1: [e + 14, 186], R3: [w - e - 14, 186], R2: [w / 2, 54] }; }
    };
    var zone = function (x, y, w, h, label, anchor, low) {
      return '<rect class="bgp-as" x="' + x + '" y="' + y + '" width="' + w + '" height="' + h + '" rx="8"/>' + text(anchor === 'end' ? x + w - 8 : x + 8, low ? y + h - 8 : y + 15, label, 'bgp-as-name', anchor || 'start');
    };
    var node = function (n, id, up) {
      var p = g.at[n];
      return '<circle class="player-node' + (n.slice(0, 2) === 'RR' ? ' is-rr' : '') + '" cx="' + p[0] + '" cy="' + p[1] + '" r="' + g.r + '"/>' + text(p[0], p[1] + 5, n, 'player-name') + (id ? text(p[0], up ? p[1] - g.r - 7 : p[1] + g.r + 15, id, 'player-if') : '');
    };

    var machine = function (s) {
      var pw = Math.min(104, g.w * 0.265);
      var X = function (c) { return g.w * [0.17, 0.5, 0.83][c]; };
      var Y = function (r) { return 146 + r * 88; };
      var pos = {};
      MACHINE.forEach(function (m) { pos[m[0]] = [X(m[2]), Y(m[3])]; });
      var o = EDGES.map(function (e) {
        var a = pos[e[0]];
        var b = pos[e[1]];
        var v = a[0] === b[0];
        var h = a[1] === b[1];
        var dx = Math.sign(b[0] - a[0]);
        var dy = Math.sign(b[1] - a[1]);
        var p = h ? [a[0] + dx * pw / 2, a[1]] : v ? [a[0], a[1] + dy * (dy > 0 ? 32 : 17)] : [a[0] + pw * 0.36, a[1] + 32];
        var q = h ? [b[0] - dx * (pw / 2 + 2), b[1]] : v ? [b[0], b[1] - dy * (dy > 0 ? 18 : 33)] : [b[0] - pw * 0.4, b[1] - 18];
        var ang = Math.atan2(q[1] - p[1], q[0] - p[0]) * 180 / Math.PI;
        return line(p, q, 'bgp-edge' + (e[2] ? ' is-back' : '')) + '<path class="bgp-tip" transform="translate(' + q[0] + ' ' + q[1] + ') rotate(' + ang + ')" d="M0 0l-8 -4v8z"/>';
      }).join('');
      return o + MACHINE.map(function (m) {
        var p = pos[m[0]];
        var here = ['R1', 'R2'].filter(function (r) { return s[r] === m[0]; });
        return '<g data-state="' + m[0] + '" class="bgp-state' + (here.length ? ' is-on' : '') + '"><rect x="' + (p[0] - pw / 2) + '" y="' + (p[1] - 16) + '" width="' + pw + '" height="32" rx="4"/>' + text(p[0], p[1] + 4.5, m[0], 'bgp-state-name') + '</g>' +
          text(p[0], p[1] + 28, m[1], 'player-if') +
          here.map(function (r, i) { var x = p[0] - pw / 2 + 13 + i * 26; return '<rect class="bgp-tag" x="' + (x - 12) + '" y="' + (p[1] - 29) + '" width="24" height="15" rx="2"/>' + text(x, p[1] - 17.5, r, 'bgp-tag-t'); }).join('');
      }).join('');
    };

    var table = function (s) {
      var col = ctx.step().col;
      var th = function (k, t) { return '<th class="' + (k === col ? 'is-col' : '') + '">' + t + '</th>'; };
      var won = s.out.length === CANDS.length - 1;
      stage.innerHTML = '<div class="bgp-best"><table><thead><tr><th></th>' + th('hop', 'Next hop') + th('pref', 'Local pref') + th('path', 'AS path') + th('med', 'MED') + th('kind', 'Heard by') + '</tr></thead><tbody>' + CANDS.map(function (c) {
        var out = s.out.indexOf(c.id) >= 0;
        var td = function (k, v) { return '<td class="' + (k === col ? 'is-col' : '') + '">' + v + '</td>'; };
        return '<tr class="' + (out ? 'is-out' : won ? 'is-won' : '') + '"><th scope="row">' + c.id + '</th>' + td('hop', c.hop) + td('pref', c.pref) + td('path', c.path.join(' ')) + td('med', c.med) + td('kind', c.kind) + '</tr>';
      }).join('') + '</tbody></table></div>';
    };

    var LINKS = {
      session: [['R1', 'R2']], rr: [['E', 'C1'], ['C1', 'RR1'], ['C1', 'RR2'], ['C2', 'RR1'], ['C2', 'RR2'], ['RR1', 'RR2']], triangle: [['R1', 'R3'], ['R1', 'R2'], ['R2', 'R3']]
    };
    var draw = function (s) {
      if (g.kind === 'best') return table(s);
      var o = '';
      var w = g.w;
      var at = g.at;
      if (g.kind === 'session') {
        o += zone(6, 6, w * 0.36, 100, 'AS 65001') + zone(w - 6 - w * 0.36, 6, w * 0.36, 100, 'AS 65002', 'end');
      } else if (g.kind === 'rr') {
        o += zone(6, 142, 62, 112, '65001') + zone(at.C1[0] - 42, 6, w - at.C1[0] + 36, 248, 'AS 65000');
      } else {
        ['R1', 'R2', 'R3'].forEach(function (n, i) { o += zone(at[n][0] - 45, at[n][1] - 46, 90, 98, 'AS 6500' + (i + 1), 'start', n !== 'R2'); });
      }
      LINKS[g.kind].forEach(function (l) {
        var k = l.join('');
        o += line(at[l[0]], at[l[1]], 'player-link' + (s.cut === k ? ' is-cut' : ''));
        if (s.cut === k || s.silent === k) o += P.cross(P.between(at[l[0]], at[l[1]], 0.5));
      });
      if (s.flow) o += '<polyline class="player-flow" points="' + s.flow.map(function (n) { return at[n].join(','); }).join(' ') + '"/>';
      if (g.kind === 'session') o += node('R1', '192.0.2.1') + node('R2', '192.0.2.2') + (s.R1 === 'Established' ? text(w / 2, 50, 'eBGP', 'player-role') : '') + machine(s);
      else if (g.kind === 'rr') {
        o += node('E') + node('C1', LOOP.C1) + node('C2', LOOP.C2) + node('RR1', LOOP.RR1, true) + node('RR2', LOOP.RR2, true);
        if (s.flow) o += text((at.C1[0] + at.C2[0]) / 2, at.C1[1] - 9, 'traffic', 'player-role');
      } else o += node('R1') + node('R2') + node('R3');
      stage.innerHTML = '<svg viewBox="0 0 ' + w + ' ' + g.h + '" width="' + w + '" height="' + g.h + '" role="img" aria-label="' + esc(describe(s)) + '">' + o + '<g class="player-air"></g></svg>';
    };
    var describe = function (s) {
      if (g.kind === 'session') return 'R1 is ' + s.R1 + ' and R2 is ' + s.R2 + '.';
      if (g.kind === 'rr') return 'AS 65000: clients C1 and C2, each with a session to reflectors RR1 and RR2. E in AS 65001 peers with C1.' + (s.flow ? ' Traffic goes from C2 to C1 to E.' : '');
      return 'R1, R2 and R3 in three networks, connected in a triangle.' + (s.cut ? ' The link between R1 and R3 is cut.' : '') + (s.flow ? ' Traffic goes ' + s.flow.join(' to ') + '.' : '');
    };
    var air = function (group, f) {
      var box = stage.querySelector('.player-air');
      if (!box) return;
      box.innerHTML = group.map(function (p) {
        var a = g.at[p.from];
        var b = g.at[p.to];
        var len = Math.hypot(b[0] - a[0], b[1] - a[1]);
        var edge = (g.r + 4) / len;
        var both = group.some(function (q) { return q.from === p.to && q.to === p.from; });
        var end = p.lost ? 0.42 : 1 - edge;
        var c = P.between(a, b, edge + (end - edge) * f);
        var side = both ? 13 : 0;
        var name = p.name === 'NOTIFICATION' ? 'NOTIFY' : p.name;
        var wide = name.length * 6.9 + 12;
        var x = Math.max(wide / 2 + 2, Math.min(g.w - wide / 2 - 2, c[0] + (b[1] - a[1]) / len * side));
        var y = c[1] - (b[0] - a[0]) / len * side;
        return '<g class="player-pkt' + ((p.drop || p.lost) && f > 0.9 ? ' is-lost' : '') + '"><rect x="' + (x - wide / 2) + '" y="' + (y - 11) + '" width="' + wide + '" height="22" rx="2"/>' + text(x, y + 4, name, 'player-pkt-t') + '</g>';
      }).join('');
    };

    var idOf = function (r) { return [r.at, r.prefix, r.path.join(' '), r.from, r.best].join('|'); };
    var panels = function (s) {
      var part = $('.bgp-rib');
      part.hidden = g.kind === 'best';
      if (part.hidden) return;
      var old = {};
      ctx.before().rib.forEach(function (r) { old[idOf(r)] = 1; });
      var names = Object.keys(g.at).filter(function (n) { return n !== 'E'; });
      $('.bgp-routes').innerHTML = names.map(function (n) {
        var mine = s.rib.filter(function (r) { return r.at === n; });
        return '<div class="bgp-router"><b>' + n + '</b><div>' + (mine.length ? mine.map(function (r) {
          return '<p class="' + (r.best ? 'is-best' : '') + (old[idOf(r)] ? '' : ' is-new') + '"><span>' + r.prefix + '</span><span>' + (r.path.length ? 'AS path ' + r.path.join(' ') : 'its own') + '</span>' + (r.path.length ? '<span>next hop ' + r.hop + '</span><span>from ' + r.from + '</span>' : '') + '</p>';
        }).join('') : '<p class="is-none">no route</p>') + '</div></div>';
      }).join('');
    };

    return {
      layout: layout, draw: draw, panels: panels,
      air: function (group, f) { air(group, P.ease(f)); },
      rest: function (group) { air(group, 0.45); },
      reaches: function (s, name) { return s.R1 === name || s.R2 === name; }
    };
  };

  P.start({ sets: { 1: scenarios }, view: view });
})();
