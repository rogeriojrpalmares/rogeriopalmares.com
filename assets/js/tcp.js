// TCP, step by step: opening and closing, a lost segment, flow control and
// congestion control. Every segment is built as real bytes (RFC 9293 header,
// RFC 7323 and RFC 2018 options, checksum included).
(function () {
  'use strict';

  var P = typeof module !== 'undefined' && module.exports ? require('./player.js') : window.Protocol;
  var F = P.F;
  var hex = P.hex;

  /* ---------- Segments ---------- */

  var HOST = {
    Client: { ip: '192.0.2.10', port: 50514 },
    Server: { ip: '198.51.100.20', port: 80 }
  };
  // With timestamps in every segment, 12 of the 1460 bytes go to options.
  var MSS = 1460;
  var FULL = 1448;
  var BITS = { CWR: 128, ECE: 64, URG: 32, ACK: 16, PSH: 8, RST: 4, SYN: 2, FIN: 1 };
  var ipBytes = function (a) { return a.split('.').map(Number); };
  var u32 = function (n) { return ((n % 4294967296) + 4294967296) % 4294967296; };
  var num = function (n) { return String(n).replace(/\B(?=(\d{3})+(?!\d))/g, '\u202f'); };

  // One connection: starting sequence numbers, clocks and window scale.
  // The returned function builds a segment. Sequence numbers go in and are
  // labelled relative to the start, as packet analysers show them.
  //   from, flags, seq, ack, says; optional: len or data, win, sack, t and echo
  //   (ms on the sender's and the peer's clock), lost, again, label, ecn
  var connection = function (c) {
    return function (o) {
      var to = o.from === 'Client' ? 'Server' : 'Client';
      var mine = o.from === 'Client' ? c.client : c.server;
      var theirs = o.from === 'Client' ? c.server : c.client;
      var has = function (f) { return o.flags.indexOf(f) >= 0; };
      var syn = has('SYN');
      var data = o.data ? o.data.split('').map(function (ch) { return ch.charCodeAt(0); }) : [];
      if (o.len) for (var i = 0; i < o.len; i += 1) data.push(97 + i % 26);
      var seq = u32(mine.isn + o.seq);
      var ack = has('ACK') ? u32(theirs.isn + o.ack) : 0;
      var win = syn ? o.win : Math.floor(o.win / Math.pow(2, c.shift));
      var flagBits = o.flags.reduce(function (n, f) { return n + BITS[f]; }, 0);
      var flagText = o.flags.join(' ');

      var opts = [];
      var nop = function () { return F(8, 'NOP', 'Option: no-operation', 1, '1', 'Kind 1. One byte of padding, so that the next option lines up.'); };
      var stamps = function () {
        return [
          F(16, 'Timestamps', 'Option: timestamps', 0x080a, 'kind 8', 'Kind 8, length 10. The next two words are a timestamp and an echo of the other side\u2019s.'),
          F(32, 'TSval', 'Timestamp value', u32(mine.clock + o.t), num(u32(mine.clock + o.t)), 'The sender\u2019s clock, in milliseconds here. The other side echoes it back.'),
          F(32, 'TSecr', 'Timestamp echo reply', o.echo === undefined ? 0 : u32(theirs.clock + o.echo), o.echo === undefined ? '0' : num(u32(theirs.clock + o.echo)), o.echo === undefined ? 'Zero, because nothing has been received yet.' : 'The latest in-order timestamp from the other side. Subtracting it from the clock gives the round-trip time, which sets the retransmission timer.')
        ];
      };
      if (syn) {
        opts.push(
          F(32, 'MSS', 'Option: maximum segment size', 0x02040000 + MSS, '1460', 'Kind 2. The largest segment this side wants to receive: a 1500-byte MTU minus 20 bytes of IP and 20 of TCP. Each direction has its own value.'),
          F(16, 'SACK permitted', 'Option: SACK permitted', 0x0402, 'kind 4', 'This side understands selective acknowledgements. Both must offer it, and only in a SYN.')
        );
        opts = opts.concat(stamps());
        opts.push(nop(), F(24, 'Window scale', 'Option: window scale', 0x030300 + c.shift, String(c.shift), 'Kind 3. Multiply every later window from this side by ' + Math.pow(2, c.shift) + '. It can only be agreed in the SYNs, so a device that strips it here limits the whole connection to 64 KB.'));
      } else {
        opts.push(nop(), nop());
        opts = opts.concat(stamps());
        if (o.sack) {
          opts.push(nop(), nop(), F(16, 'SACK', 'Option: SACK', 0x050a, 'kind 5', 'Selective acknowledgement: a block of bytes that arrived out of order, after the gap.'),
            F(32, 'Left edge', 'SACK left edge', u32(theirs.isn + o.sack[0]), num(u32(theirs.isn + o.sack[0])), 'The first byte held. Relative number ' + o.sack[0] + '.'),
            F(32, 'Right edge', 'SACK right edge', u32(theirs.isn + o.sack[1]), num(u32(theirs.isn + o.sack[1])), 'The byte after the last one held. Relative number ' + o.sack[1] + '. The gap is everything from the acknowledgement number up to the left edge.'));
        }
      }
      var optLen = P.toBytes(opts).length;
      var flagDesc = {
        SYN: 'SYN: here is my starting sequence number.', ACK: 'ACK: the acknowledgement number is valid. Set on everything after the first SYN.',
        PSH: 'PSH: hand this to the application now.', FIN: 'FIN: I have nothing more to send.', RST: 'RST: drop this connection now.',
        ECE: 'ECE: a router marked your data as having met congestion.', CWR: 'CWR: understood, I have cut my congestion window.'
      };
      var head = [
        F(16, 'Source port', 'Source port', HOST[o.from].port, HOST[o.from].port, o.from === 'Client' ? 'A temporary port the client\u2019s operating system picked for this connection.' : 'Port 80, the service the client asked for.'),
        F(16, 'Destination port', 'Destination port', HOST[to].port, HOST[to].port, 'Together, the two addresses and two ports identify the connection.'),
        F(32, 'Sequence number', 'Sequence number', seq, num(seq), (syn ? 'A random starting number. ' : 'The number of the first byte in this segment. ') + 'Relative number ' + o.seq + '. ' + (syn || has('FIN') ? 'A ' + (syn ? 'SYN' : 'FIN') + ' uses up one number, as if it were a byte.' : data.length ? 'The next segment starts at ' + (o.seq + data.length) + '.' : 'With no data to carry, it uses up no numbers.')),
        F(32, 'Acknowledgement number', 'Acknowledgement number', ack, num(ack), has('ACK') ? 'The next byte this side expects, so everything before it has arrived. Relative number ' + o.ack + '.' : 'Not used yet, because the ACK flag is off.'),
        F(4, 'Offset', 'Data offset', (20 + optLen) / 4, (20 + optLen) / 4, 'Header length in 32-bit words: ' + (20 + optLen) / 4 + ' \u00d7 4 = ' + (20 + optLen) + ' bytes, ' + optLen + ' of them options.'),
        F(4, 'Rsvd', 'Reserved', 0, '0', 'Reserved for future use. Must be zero.'),
        F(8, 'Flags', 'Flags', flagBits, flagText, o.flags.map(function (f) { return flagDesc[f]; }).join(' ')),
        F(16, 'Window', 'Window', win, num(win), syn ? 'How many bytes this side can take right now. The window in a SYN is never scaled.' : win === 0 ? 'Zero: the buffer is full. Send nothing until this changes.' : 'Flow control. ' + num(win) + ' \u00d7 ' + Math.pow(2, c.shift) + ' = ' + num(win * Math.pow(2, c.shift)) + ' bytes that this side has room for, counted from the acknowledgement number.'),
        F(16, 'Checksum', 'Checksum', 0, '', 'Covers the TCP header, the data, and the IP addresses, protocol and length.'),
        F(16, 'Urgent pointer', 'Urgent pointer', 0, '0', 'Only meaningful with the URG flag, which modern applications almost never set.')
      ];
      var body = data.length ? [F(data.length * 8, 'Data', 'Data', data, o.data ? o.data.split('\r\n')[0] : num(data.length) + ' bytes', o.data ? data.length + ' bytes of HTTP. Look at the bytes below: they are readable text.' : num(data.length) + ' bytes: the 1460 of the MSS, minus 12 for the timestamps option.')] : [];
      if (body.length) body[0].rows = 2;
      var src = HOST[o.from].ip;
      var dst = HOST[to].ip;
      var len = 20 + optLen + data.length;
      var pseudo = ipBytes(src).concat(ipBytes(dst), [0, 6, len >> 8, len & 255]);
      var all = head.concat(opts, body);
      var sum = P.sum16(pseudo.concat(P.toBytes(all)));
      head[8].value = sum;
      head[8].shown = hex(sum, 4);
      var sections = [{ label: 'TCP header', fields: head, pick: o.pick === undefined ? 6 : o.pick }, { label: 'Options', fields: opts, pick: syn ? 6 : o.sack ? 9 : 4 }];
      if (body.length) sections.push({ label: 'Data', fields: body, pick: 0 });
      P.place(sections);
      return {
        from: o.from, to: to, src: src, dst: dst, says: o.says, lost: o.lost, again: o.again, sections: sections, bytes: P.toBytes(all), dump: 96, open: o.open || 0,
        name: o.name || (data.length ? 'Data' : flagText),
        label: o.label || flagText + (data.length || syn || has('FIN') ? ' seq ' + o.seq : '') + (has('ACK') && !data.length ? ' ack ' + o.ack : ''),
        ip: 'In IPv4: ' + src + ' \u2192 ' + dst + ', protocol 6' + (o.ecn ? '. ECN field: ' + o.ecn : '')
      };
    };
  };

  /* ---------- Scenarios ---------- */

  var copyState = function (s) {
    var n = {};
    Object.keys(s).forEach(function (k) { n[k] = Array.isArray(s[k]) ? s[k].slice() : s[k]; });
    return n;
  };
  var at = function (n) { return 1 + (n - 1) * FULL; };   // relative number of the first byte of segment n
  var range = function (a, b) { var o = []; for (var i = a; i <= b; i += 1) o.push(i); return o; };
  var fill = function (list, from, to, v) { range(from, to).forEach(function (i) { list[i - 1] = v; }); };

  var openClose = function () {
    var seg = connection({ client: { isn: 2147301964, clock: 731904200 }, server: { isn: 918273645, clock: 3120044870 }, shift: 7 });
    var get = 'GET / HTTP/1.1\r\nHost: example.com\r\n\r\n';
    var ok = 'HTTP/1.1 200 OK\r\nContent-Length: 6\r\n\r\nHello\n';
    var c = 1 + get.length;
    var s = 1 + ok.length;
    return P.expand({
      key: 'open-close', tab: 'Open and close', stage: 'ladder', panel: 'none',
      start: { client: 'CLOSED', server: 'LISTEN' },
      steps: [
        { at: '0 ms', title: 'The server is listening',
          text: 'A server program has opened port 80 and is waiting. The client has nothing yet. The path between them has a round-trip time of 40 ms.',
          wait: 'the client to start.' },
        { at: '0 ms', title: 'SYN: can we talk?',
          text: 'The client picks a random starting sequence number and sends it with the SYN flag. It also lists what it supports: segment size, selective acknowledgements, timestamps and window scaling.',
          note: 'The SYN flag opens the connection. The options matter just as much, because most of them can be agreed only now.',
          wait: 'the server\u2019s answer.',
          stuck: 'No answer at all usually means a firewall is dropping the SYN. An immediate RST means the host was reached but nothing is listening on that port, or a firewall rejected it.',
          groups: [[seg({ from: 'Client', flags: ['SYN'], seq: 0, win: 64240, t: 0, says: 'I\u2019d like to connect. My numbering starts here.' })]],
          change: function (n) { n.client = 'SYN-SENT'; n.server = 'SYN-RECEIVED'; } },
        { at: '20 ms', title: 'SYN-ACK: yes, and here is my number',
          text: 'The server does two jobs in one segment. It acknowledges the client\u2019s number and sends its own. When this arrives, the client knows that both directions work.',
          note: 'The acknowledgement number is the client\u2019s starting number plus one, because the SYN uses up one number.',
          wait: 'the client to confirm.',
          stuck: 'Many connections in SYN-RECEIVED means clients aren\u2019t finishing the handshake: a SYN flood, or a return path that loses the SYN-ACK.',
          groups: [[seg({ from: 'Server', flags: ['SYN', 'ACK'], seq: 0, ack: 1, win: 65160, t: 20, echo: 0, says: 'Received. My numbering starts here.' })]],
          change: function (n) { n.client = 'ESTABLISHED'; } },
        { at: '40 ms', title: 'ACK: the connection is open',
          text: 'The third segment gives the server the same proof. The handshake cost one full round trip before any data could move, which is why distance alone makes new connections feel slow.',
          note: 'From here on the ACK flag is always set, and the window is multiplied by the scale agreed in the SYNs.',
          wait: 'data.',
          groups: [[seg({ from: 'Client', flags: ['ACK'], seq: 1, ack: 1, win: 64256, t: 40, echo: 20, says: 'Received. We\u2019re connected.' })]],
          change: function (n) { n.server = 'ESTABLISHED'; } },
        { at: '40 ms', title: 'The client asks for a page',
          text: 'TCP numbers bytes, not segments. This request is ' + get.length + ' bytes long, so the server acknowledges by asking for byte ' + c + ', the next one it expects.',
          note: 'Sequence number: where this data belongs. Acknowledgement number: the next byte wanted. PSH: pass it to the application now.',
          wait: 'the answer.',
          groups: [
            [seg({ from: 'Client', flags: ['PSH', 'ACK'], seq: 1, ack: 1, data: get, win: 64256, t: 40, echo: 20, label: 'Data seq 1, ' + get.length + ' bytes', open: 2, says: 'Please send me the page.' })],
            [seg({ from: 'Server', flags: ['ACK'], seq: 1, ack: c, win: 65152, t: 60, echo: 40, pick: 3, says: 'Got it. I expect byte ' + c + ' next.' })]
          ] },
        { at: '62 ms', title: 'The server answers',
          text: 'Data flows the other way with its own sequence numbers. Every connection is two independent byte streams, one in each direction.',
          note: 'Both numbers are always present, so a segment can carry data one way and acknowledge the other way at once.',
          wait: 'either side to finish.',
          groups: [
            [seg({ from: 'Server', flags: ['PSH', 'ACK'], seq: 1, ack: c, data: ok, win: 65152, t: 62, echo: 40, label: 'Data seq 1, ' + ok.length + ' bytes', open: 2, says: 'Here is the page.' })],
            [seg({ from: 'Client', flags: ['ACK'], seq: c, ack: s, win: 64256, t: 82, echo: 62, pick: 3, says: 'Got it. I expect byte ' + s + ' next.' })]
          ] },
        { at: '90 ms', title: 'The client has finished sending',
          text: 'A FIN closes one direction only. The client will send no more data but can still receive, and the server\u2019s operating system tells its program that the client is done.',
          note: 'The FIN flag, like the SYN, uses up one sequence number so that it can be acknowledged.',
          wait: 'the server to acknowledge the FIN.',
          groups: [[seg({ from: 'Client', flags: ['FIN', 'ACK'], seq: c, ack: s, win: 64256, t: 90, echo: 62, says: 'That\u2019s all from me.' })]],
          change: function (n) { n.client = 'FIN-WAIT-1'; n.server = 'CLOSE-WAIT'; } },
        { at: '110 ms', title: 'The server acknowledges, but may keep talking',
          text: 'The connection is half closed. The server could still send data here. It stays in CLOSE-WAIT until its own program closes the connection.',
          wait: 'the server\u2019s program to close.',
          stuck: 'Connections piling up in CLOSE-WAIT are a bug in the application on that host. The other side has gone, and the program never closed its end. The network isn\u2019t involved.',
          groups: [[seg({ from: 'Server', flags: ['ACK'], seq: s, ack: c + 1, win: 65152, t: 110, echo: 90, pick: 3, says: 'Noted. You\u2019re finished.' })]],
          change: function (n) { n.client = 'FIN-WAIT-2'; } },
        { at: '112 ms', title: 'The server finishes too',
          text: 'The server\u2019s program closes, so the server sends its own FIN. When it arrives, the client moves to TIME-WAIT.',
          wait: 'the last acknowledgement.',
          groups: [[seg({ from: 'Server', flags: ['FIN', 'ACK'], seq: s, ack: c + 1, win: 65152, t: 112, echo: 90, says: 'That\u2019s all from me too.' })]],
          change: function (n) { n.server = 'LAST-ACK'; n.client = 'TIME-WAIT'; } },
        { at: '132 ms', title: 'The last ACK',
          text: 'The server receives it and forgets the connection. The client can\u2019t know that the ACK arrived, so it has to stay a while in case the server sends its FIN again.',
          wait: 'the TIME-WAIT timer.',
          timers: [['Client\u2019s TIME-WAIT', 60, 60]],
          groups: [[seg({ from: 'Client', flags: ['ACK'], seq: c + 1, ack: s + 1, win: 64256, t: 132, echo: 112, pick: 3, says: 'Noted. Goodbye.' })]],
          change: function (n) { n.server = 'CLOSED'; } },
        { at: '60 s', title: 'TIME-WAIT ends',
          text: 'The wait also lets stray old segments die, so they can\u2019t land in a new connection that uses the same ports. The standard says 4 minutes. Linux uses 60 seconds.',
          stuck: 'Many connections in TIME-WAIT is normal on whichever side closes first. It only hurts when that side opens so many connections to one server that it runs out of ports.',
          timers: [['Client\u2019s TIME-WAIT', 0, 60]],
          change: function (n) { n.client = 'CLOSED'; } }
      ]
    }, copyState);
  };

  var lostSegment = function () {
    var seg = connection({ client: { isn: 3301876512, clock: 94022310 }, server: { isn: 1200457789, clock: 660912345 }, shift: 7 });
    var data = function (n, t, x) {
      x = x || {};
      return seg({ from: 'Client', flags: ['ACK'], seq: at(n), ack: 1, len: FULL, win: 64256, t: t, echo: x.echo || 0, lost: x.lost, again: x.again, pick: 2,
        label: (x.again ? 'again: ' : '') + '#' + n + ' seq ' + at(n), says: x.says || 'Segment ' + n + ': bytes ' + at(n) + ' to ' + (at(n + 1) - 1) + '.' });
    };
    var ack = function (n, t, echo, sack, says) {
      return seg({ from: 'Server', flags: ['ACK'], seq: 1, ack: at(n), win: 64256, t: t, echo: echo, pick: 3, open: sack ? 1 : 0, sack: sack && [at(sack[0]), at(sack[1] + 1)],
        label: 'ack ' + at(n) + (sack ? ' SACK ' + (sack[0] === sack[1] ? '#' + sack[0] : '#' + sack[0] + '\u2013' + sack[1]) : ''), says: says });
    };
    return P.expand({
      key: 'lost-segment', tab: 'Lost segment', stage: 'ladder', panel: 'loss',
      start: { client: 'sending', server: 'receiving', sent: range(1, 7).map(function () { return 'wait'; }), got: range(1, 7).map(function () { return 'none'; }) },
      steps: [
        { at: '0 ms', title: 'Seven segments to send',
          text: 'The connection is open and the client is uploading a file. Each full segment carries 1448 bytes. IP makes no promise to deliver any of them, so TCP has to notice what is missing.',
          note: 'Two fields do most of the work: the sequence number says which bytes these are, and the acknowledgement number says which byte is wanted next.',
          wait: 'the first segments.' },
        { at: '0 ms', title: 'Five go out, and one is lost',
          text: 'The client sends five segments without waiting for an answer to each. A router on the way drops the second. Neither end knows yet.',
          wait: 'the acknowledgements.',
          groups: [range(1, 5).map(function (n) { return data(n, n - 1, n === 2 ? { lost: true } : null); })],
          change: function (n) { fill(n.sent, 1, 5, 'flight'); n.got = ['in', 'none', 'held', 'held', 'held', 'none', 'none']; } },
        { at: '20 ms', title: 'The server keeps asking for the same byte',
          text: 'Segment 1 is acknowledged. Then 3, 4 and 5 arrive, but the server can\u2019t skip the gap, so it keeps asking for byte 1449. These repeats are duplicate ACKs.',
          note: 'The acknowledgement number stays at 1449. The SACK option adds what did arrive after the gap, so the client knows that only segment 2 is missing.',
          wait: 'the third duplicate.',
          groups: [[
            ack(2, 20, 0, null, 'I have everything up to byte 1448. Next, please send 1449.'),
            ack(2, 22, 0, [3, 3], 'Still waiting for 1449, but I\u2019m holding segment 3.'),
            ack(2, 23, 0, [3, 4], 'Still waiting for 1449. I\u2019m holding 3 and 4.'),
            ack(2, 24, 0, [3, 5], 'Still waiting for 1449. I\u2019m holding 3, 4 and 5.')
          ]],
          change: function (n) { n.sent = ['acked', 'lost', 'sacked', 'sacked', 'sacked', 'wait', 'wait']; } },
        { at: '44 ms', title: 'Fast retransmit',
          text: 'One duplicate could be segments arriving out of order. Three is taken as proof of loss, so the client sends segment 2 again at once, without waiting for a timer.',
          note: 'Nothing marks a retransmission. It has the same sequence number as before, and only the timestamp is new.',
          wait: 'the gap to be filled.',
          stuck: 'Loss is also read as a sign of congestion, so the client slows down here as well. The Congestion tab shows how much.',
          groups: [[data(2, 44, { again: true, echo: 20, says: 'Segment 2 again: bytes 1449 to 2896.' })]],
          change: function (n) { n.sent[1] = 'flight'; fill(n.got, 1, 5, 'in'); } },
        { at: '64 ms', title: 'One ACK covers everything',
          text: 'With the gap filled, the server passes segments 2 to 5 to the application together. Its acknowledgement jumps from 1449 to ' + at(6) + '. The repair took about one round trip.',
          note: 'Acknowledgements are cumulative: this one number confirms every byte before it.',
          wait: 'the rest of the file.',
          groups: [[ack(6, 64, 44, null, 'I have everything up to byte ' + (at(6) - 1) + '.')]],
          change: function (n) { fill(n.sent, 1, 5, 'acked'); } },
        { at: '84 ms', title: 'The very last segment is lost',
          text: 'The client sends the final two segments, and the last one disappears. This is the awkward case: nothing follows it, so nothing can trigger duplicate ACKs.',
          wait: 'an acknowledgement for segment 7 that will never come.',
          groups: [[data(6, 84, { echo: 64 }), data(7, 85, { lost: true, echo: 64 })], [ack(7, 104, 84, null, 'I have everything up to byte ' + (at(7) - 1) + '.')]],
          change: function (n) { n.sent[5] = 'acked'; n.sent[6] = 'flight'; n.got[5] = 'in'; } },
        { at: '325 ms', title: 'Silence, until the timer runs out',
          text: 'The retransmission timeout (RTO) is the last resort. It is worked out from measured round-trip times, with a safety margin and a minimum. Here it is 240 ms, six times the round trip.',
          note: 'The timestamps option gives TCP a clean round-trip measurement from each new acknowledgement.',
          wait: 'nothing more. The client has to act on its own.',
          stuck: 'The standard sets the minimum at 1 second, and Linux uses 200 ms. Newer stacks avoid most of this wait by probing after about two round trips (Tail Loss Probe).',
          gap: '240 ms of silence',
          timers: [['Client\u2019s retransmission timer', 0, 240, '0 ms']],
          change: function (n) { n.sent[6] = 'lost'; } },
        { at: '325 ms', title: 'Timeout: start again carefully',
          text: 'The client resends segment 7. It also cuts its congestion window to a single segment, because total silence is a worse sign than duplicate ACKs. If this copy is lost too, the wait doubles.',
          groups: [[data(7, 325, { again: true, echo: 104, says: 'Segment 7 again: bytes ' + at(7) + ' to ' + (at(8) - 1) + '.' })], [ack(8, 345, 325, null, 'I have everything up to byte ' + (at(8) - 1) + '.')]],
          change: function (n) { n.sent[6] = 'acked'; n.got[6] = 'in'; } }
      ]
    }, copyState);
  };

  var flowControl = function () {
    var seg = connection({ client: { isn: 1650032118, clock: 512009321 }, server: { isn: 2899140031, clock: 1402331200 }, shift: 3 });
    var data = function (n, t, echo) {
      return seg({ from: 'Client', flags: ['ACK'], seq: at(n), ack: 1, len: FULL, win: 64256, t: t, echo: echo, pick: 2, label: '#' + n + ' seq ' + at(n), says: 'Segment ' + n + '.' });
    };
    var ack = function (n, room, t, echo, says) {
      return seg({ from: 'Server', flags: ['ACK'], seq: 1, ack: at(n), win: room * FULL, t: t, echo: echo, pick: 7, label: 'ack ' + at(n) + ' win ' + room * FULL, says: says });
    };
    return P.expand({
      key: 'flow-control', tab: 'Flow control', stage: 'ladder', panel: 'flow',
      start: { client: 'sending', server: 'receiving', sent: range(1, 12).map(function (n) { return n <= 8 ? 'open' : 'wait'; }), buffer: [], room: 8 },
      steps: [
        { at: '0 ms', title: 'The server has room for eight segments',
          text: 'Data waits in a receive buffer until the program reads it. This buffer holds 11\u202f584 bytes, or eight full segments, and the server has told the client so.',
          note: 'The Window field is flow control. It always describes the free space of whoever sent the segment.',
          wait: 'data.' },
        { at: '0 ms', title: 'Four arrive, and nobody reads them',
          text: 'The program on the server is busy, perhaps waiting for a disk. TCP accepts the data and acknowledges it, but the free space shrinks to four segments, and so does the window.',
          note: 'Acknowledged means \u201creceived by TCP\u201d, not \u201cread by the application\u201d. The Window field shows the difference.',
          wait: 'the program to read.',
          groups: [range(1, 4).map(function (n) { return data(n, n - 1, 0); }), [ack(5, 4, 23, 3, 'I have the first four. I have room for four more.')]],
          change: function (n) { fill(n.sent, 1, 4, 'acked'); n.buffer = [1, 2, 3, 4]; n.room = 4; } },
        { at: '43 ms', title: 'Window zero: stop',
          text: 'The client uses the last of the space it was given. The buffer is full, so the server advertises a window of zero.',
          note: 'Window = 0. The acknowledgement still moves forward, so nothing is lost and nothing needs resending.',
          wait: 'a window that isn\u2019t zero.',
          stuck: 'Zero windows in a capture point at the host that sent them. Its program can\u2019t keep up, and a faster network won\u2019t help.',
          groups: [range(5, 8).map(function (n) { return data(n, 38 + n, 23); }), [ack(9, 0, 66, 46, 'I have all eight. No more room.')]],
          change: function (n) { fill(n.sent, 5, 8, 'acked'); n.buffer = range(1, 8); n.room = 0; } },
        { at: '86 ms', title: 'The client has more, and must wait',
          text: 'The network is idle and the congestion window would allow more, but the receiver\u2019s window doesn\u2019t. The sender always obeys the smaller of the two.',
          wait: 'the server to announce some room.',
          timers: [['Client\u2019s persist timer', 240, 240, '240 ms']] },
        { at: '326 ms', title: 'Is there room yet?',
          text: 'If the update announcing new space were lost, both sides would wait for ever. So the client sends a small window probe from time to time, and the server must answer with its current window.',
          note: 'This probe carries an old sequence number, one below what the server expects. That forces an ACK without delivering anything.',
          wait: 'the program to read.',
          timers: [['Client\u2019s persist timer', 0, 240, '0 ms']],
          gap: '240 ms with a closed window',
          groups: [[seg({ from: 'Client', flags: ['ACK'], seq: at(9) - 1, ack: 1, win: 64256, t: 326, echo: 66, pick: 2, name: 'Probe', label: 'probe seq ' + (at(9) - 1), says: 'Any room now?' })], [ack(9, 0, 346, 46, 'Not yet.')]] },
        { at: '400 ms', title: 'The program reads, and the window opens',
          text: 'The program wakes up and reads six segments. The server announces the space with a window update, which is an ordinary ACK with the same acknowledgement number and a new window.',
          note: 'Only the Window field has changed: 0 is now ' + 6 * FULL + ' bytes.',
          wait: 'the client to continue.',
          stuck: 'The server waits until it can offer a useful amount. Announcing every few bytes would fill the network with tiny segments, which is called silly window syndrome.',
          groups: [[ack(9, 6, 400, 46, 'I have room for six segments now.')]],
          change: function (n) { n.buffer = [7, 8]; n.room = 6; fill(n.sent, 9, 12, 'open'); } },
        { at: '420 ms', title: 'Sending resumes',
          text: 'The client sends the last four segments. The program now keeps up and empties the buffer as data arrives, so the window returns to its full size.',
          groups: [range(9, 12).map(function (n) { return data(n, 411 + n, 400); }), [ack(13, 8, 443, 423, 'I have everything, and my buffer is empty.')]],
          change: function (n) { fill(n.sent, 9, 12, 'acked'); n.buffer = []; n.room = 8; } }
      ]
    }, copyState);
  };

  var PIPE = 40;
  var QUEUE = 20;
  var congestion = function () {
    var seg = connection({ client: { isn: 77120345, clock: 2210034100 }, server: { isn: 3456780012, clock: 88123400 }, shift: 7 });
    var far = 1200;
    var grow = function (n, points) { n.line = n.line.concat(points); n.cwnd = points[points.length - 1][1]; };
    var climb = function (fromRtt, fromCwnd, rounds) { return range(1, rounds).map(function (i) { return [fromRtt + i, fromCwnd + i]; }); };
    return P.expand({
      key: 'congestion', tab: 'Congestion', stage: 'pipe', panel: 'numbers',
      start: { cwnd: 10, ss: null, line: [[0, 10]], mark: null },
      steps: [
        { at: '0 round trips', title: 'A new connection knows nothing about the path',
          text: 'The receiver has plenty of room, but what about the network? This path holds 40 segments in flight, and the slowest router can queue 20 more. The sender doesn\u2019t know either number.',
          note: 'There is no field for this. The congestion window (cwnd) is the sender\u2019s own guess, and it never appears in the header.',
          wait: 'the first acknowledgements.' },
        { at: '1 round trip', title: 'Slow start: double every round trip', moves: true,
          text: 'The sender starts with 10 segments. Each one acknowledged adds one more to the window, so 10 becomes 20. It starts slow, but nothing about the growth is slow.',
          note: 'Arriving acknowledgements are the signal. Each one means that something has left the network, so something new may enter.',
          change: function (n) { grow(n, [[1, 20]]); } },
        { at: '2 round trips', title: 'The pipe is full', moves: true,
          text: 'At 40 segments the path is exactly full. This is the bandwidth-delay product: link speed multiplied by round-trip time. A larger window can\u2019t make the transfer any faster.',
          change: function (n) { grow(n, [[2, 40]]); } },
        { at: '3 round trips', title: 'Past full, the extra only waits in line', moves: true,
          text: 'The sender can\u2019t see that the pipe is full, so it keeps growing. The extra segments sit in the router\u2019s queue. Throughput stays the same, while the round trip grows from 40 to 60 ms.',
          stuck: 'This is bufferbloat. A router with a very large queue hides congestion from TCP, and everyone sharing the link gets the delay.',
          change: function (n) { grow(n, [[3, 60]]); } },
        { at: '4 round trips', title: 'The queue overflows: cut in half', moves: true,
          text: 'The queue is full and the router starts dropping. Duplicate ACKs tell the sender, which halves its window to 30. That number becomes the slow start threshold (ssthresh).',
          note: 'Duplicate acknowledgement numbers and SACK blocks carry the news. The header has no flag that says \u201closs\u201d.',
          change: function (n) { n.ss = 30; grow(n, [[4, 30]]); n.mark = [3, 'loss']; } },
        { at: '34 round trips', title: 'Congestion avoidance: one more at a time', moves: true,
          text: 'Above the threshold, the sender adds only one segment per round trip. It is looking for the limit again, gently this time, and needs 30 round trips to find it.',
          change: function (n) { grow(n, climb(4, 30, 30)); } },
        { at: '65 round trips', title: 'The sawtooth', moves: true,
          text: 'Another loss, another cut, another climb. A long transfer spends its life on this pattern. When several connections share a link, it pushes them towards equal shares.',
          stuck: 'After each cut the window is 30 and the pipe holds 40, so the link runs partly empty for a while. A queue as large as the pipe would hide the dip, at the price of delay.',
          change: function (n) { n.mark = [34, 'loss']; grow(n, [[35, 30]].concat(climb(35, 30, 30))); } },
        { at: '66 round trips', title: 'ECN: a warning instead of a loss', moves: true,
          text: 'If both ends agreed to it in their SYNs, a router can mark a packet instead of dropping it. The sender slows down as it would for a loss, but nothing has to be sent again.',
          note: 'The only two congestion flags. The router marks the IP header, the receiver repeats the news with ECE, and the sender confirms with CWR.',
          groups: [
            [seg({ from: 'Client', flags: ['ACK'], seq: at(far), ack: 1, len: FULL, win: 64256, t: 3900, echo: 3840, ecn: 'capable when sent, marked \u201ccongestion experienced\u201d by the router', says: 'Ordinary data. The router marks it on the way.' })],
            [seg({ from: 'Server', flags: ['ECE', 'ACK'], seq: 1, ack: at(far + 1), win: 64256, t: 3930, echo: 3900, says: 'Received, but your data met congestion.' })],
            [seg({ from: 'Client', flags: ['CWR', 'ACK'], seq: at(far + 1), ack: 1, len: FULL, win: 64256, t: 3960, echo: 3930, ecn: 'capable', says: 'Understood. I have cut my window.' })]
          ],
          change: function (n) { n.mark = [65, 'mark']; grow(n, [[66, 30]]); } },
        { at: '81 round trips', title: 'A timeout starts from one', moves: true,
          text: 'If acknowledgements stop altogether, the sender assumes the worst. The window drops to a single segment, doubles up to half its old size, and then climbs one at a time again.',
          stuck: 'One timeout costs far more than one fast retransmit. If a capture shows repeated timeouts, look for the cause before you tune anything.',
          change: function (n) { grow(n, climb(66, 30, 9).concat([[76, 1], [77, 2], [78, 4], [79, 8], [80, 16], [81, 19]])); n.ss = 19; n.mark = [75, 'timeout']; } },
        { at: '81 round trips', title: 'What your computer runs today',
          text: 'These are the classic rules, called Reno. Linux, Windows and Apple systems now use CUBIC, which cuts to 70% rather than half and returns to its old maximum faster on long, fast paths. BBR goes further: it measures bandwidth and round-trip time and doesn\u2019t treat every loss as congestion.',
          note: 'All of them live entirely in the sender. That is why a server can switch algorithm without changing anything on the client.' }
      ]
    }, copyState);
  };

  var scenarios = [openClose(), lostSegment(), flowControl(), congestion()];

  /* ---------- Tuning ---------- */

  // The three ceilings on one connection, in Mb/s. mbps, ms, bytes, loss (0 to 1).
  // The loss ceiling is the Mathis estimate for Reno: 1.22 x MSS / (RTT x sqrt(loss)).
  var ceilings = function (mbps, ms, bytes, loss) {
    var s = ms / 1000;
    return {
      link: mbps,
      window: bytes * 8 / s / 1e6,
      loss: loss ? 1.22 * FULL * 8 / (s * Math.sqrt(loss)) / 1e6 : Infinity,
      pipe: mbps * 1e6 * s / 8
    };
  };

  if (typeof module !== 'undefined' && module.exports) { module.exports = { scenarios: scenarios, ceilings: ceilings }; return; }

  /* ---------- Page ---------- */

  var esc = P.esc;
  var text = P.text;
  var ROW = 31;
  var DROP = 17;
  var TOP = 62;

  var STATES = {
    Client: [
      ['CLOSED', 'no connection'], ['SYN-SENT', 'asked, waiting for an answer'], ['ESTABLISHED', 'open, data can flow'],
      ['FIN-WAIT-1', 'said goodbye, not acknowledged yet'], ['FIN-WAIT-2', 'goodbye acknowledged, still receiving'], ['TIME-WAIT', 'done, waiting in case of a repeat']
    ],
    Server: [
      ['LISTEN', 'waiting for clients'], ['SYN-RECEIVED', 'answered, waiting for the last ACK'], ['ESTABLISHED', 'open, data can flow'],
      ['CLOSE-WAIT', 'the client is done, this program isn\u2019t'], ['LAST-ACK', 'said goodbye, waiting for the ACK'], ['CLOSED', 'no connection']
    ]
  };
  var MEANS = { acked: 'acknowledged', flight: 'sent, not acknowledged', sacked: 'held by the server', lost: 'missing', open: 'may be sent', wait: 'not yet', 'in': 'received in order', held: 'held, out of order', none: 'not received' };

  var view = function (ctx) {
    var $ = ctx.$;
    var stage = ctx.stage;
    var geo = {};

    var layout = function () {
      var w = Math.max(300, stage.clientWidth);
      geo = { w: w, l: Math.max(48, w * 0.14), h: ctx.scen().stage === 'pipe' ? 268 : ctx.scen().panel === 'none' ? 290 : 259 };
      geo.r = w - geo.l;
    };
    var svg = function (label, body) {
      stage.innerHTML = '<svg viewBox="0 0 ' + geo.w + ' ' + geo.h + '" width="' + geo.w + '" height="' + geo.h + '" role="img" aria-label="' + esc(label) + '">' + body + '</svg>';
    };

    /* Sequence diagram: time runs down, one row per segment */

    var rowsOf = function (i) {
      var st = ctx.scen().steps[i];
      var rows = st.gap ? [{ gap: st.gap }] : [];
      st.groups.forEach(function (g, k) { g.forEach(function (p, j) { rows.push({ p: p, k: k, j: j, of: g.length }); }); });
      return rows;
    };
    var scrollFor = function (n) { return Math.max(0, n - Math.floor((geo.h - TOP - 4) / ROW)) * ROW; };
    var arrow = function (row, y, f, cls) {
      var p = row.p;
      var right = p.from === 'Client';
      var a = [right ? geo.l : geo.r, y];
      var b = [right ? geo.r : geo.l, y + DROP];
      if (f <= 0) return '';
      var e = P.between(a, b, Math.min(f, p.lost ? 0.58 : 1));
      var o = P.line(a, e, 'tcp-seg ' + cls + (p.again ? ' is-again' : '') + (p.lost ? ' is-lost' : ''));
      if (p.lost && f >= 0.58) o += P.cross(e);
      if (!p.lost && f >= 1) o += '<path class="tcp-head ' + cls + (p.again ? ' is-again' : '') + '" d="M' + b[0] + ' ' + b[1] + 'l' + (right ? -9 : 9) + ' -5.5v8.5z"/>';
      return o + text((geo.l + geo.r) / 2, y + DROP / 2 - 5, p.label, 'tcp-label ' + cls);
    };
    // k and f say how far the step has played: groups before k are done.
    var ladder = function (s, k, f) {
      var i = ctx.ui.i;
      var old = [];
      for (var n = 0; n < i; n += 1) old = old.concat(rowsOf(n));
      var now = rowsOf(i);
      var from = scrollFor(old.length);
      var to = scrollFor(old.length + now.length);
      var scroll = from + (to - from) * (k > 0 ? 1 : Math.min(1, f * 5));
      var o = '';
      old.concat(now).forEach(function (row, n) {
        var y = TOP + 13 + n * ROW - scroll;
        if (y < TOP - ROW || y > geo.h) return;
        var cls = n < old.length ? 'is-past' : 'is-now';
        if (row.gap) {
          if (n < old.length || k > 0 || f > 0) o += P.line([geo.l, y + 8], [geo.r, y + 8], 'tcp-gap') + text(geo.w / 2, y + 12, row.gap, 'tcp-label ' + cls);
          return;
        }
        // Segments of one group leave one after another.
        var part = 1;
        if (n >= old.length) {
          var lag = row.of > 1 ? 0.5 / (row.of - 1) : 0;
          part = row.k < k ? 1 : row.k > k ? 0 : Math.min(1, Math.max(0, (f - row.j * lag) / (row.of > 1 ? 0.5 : 1)));
        }
        o += arrow(row, y, part, cls);
      });
      if (!old.length && !now.length) o = text(geo.w / 2, TOP + 40, 'Time runs down the page.', 'tcp-label is-past') + text(geo.w / 2, TOP + 60, 'Press Next to begin.', 'tcp-label is-past');
      var host = function (x, name, state) {
        return '<rect class="player-node" x="' + (x - 34) + '" y="8" width="68" height="26" rx="5"/>' + text(x, 26, name, 'player-name') + text(Math.max(44, Math.min(geo.w - 44, x)), 50, state, 'player-role');
      };
      svg('Sequence diagram. Client: ' + s.client + '. Server: ' + s.server + '.',
        '<clipPath id="tcp-clip"><rect x="0" y="' + (TOP - 4) + '" width="' + geo.w + '" height="' + (geo.h - TOP) + '"/></clipPath>' +
        P.line([geo.l, TOP - 4], [geo.l, geo.h], 'tcp-life') + P.line([geo.r, TOP - 4], [geo.r, geo.h], 'tcp-life') +
        '<g clip-path="url(#tcp-clip)">' + o + '</g>' + host(geo.l, 'Client', s.client) + host(geo.r, 'Server', s.server));
    };

    /* Pipe and chart: how full the path is, and cwnd over time */

    var lerpLine = function (a, b, f) {
      // Reveal the points that b adds to a.
      var extra = b.slice(a.length);
      if (!extra.length || f >= 1) return b;
      var last = a[a.length - 1];
      var x = last[0] + (extra[extra.length - 1][0] - last[0]) * f;
      var out = a.slice();
      for (var i = 0; i < extra.length; i += 1) {
        if (extra[i][0] >= x) { out.push([x, last[1] + (extra[i][1] - last[1]) * (x - last[0]) / (extra[i][0] - last[0])]); break; }
        out.push(extra[i]);
        last = extra[i];
      }
      return out;
    };
    var pipe = function (s, was, f) {
      var pts = lerpLine(was.line, s.line, f);
      var tip = pts[pts.length - 1];
      var cwnd = tip[1];
      var w = geo.w;
      var y = 74;
      var mid = w / 2;
      var inPipe = Math.min(cwnd, PIPE) / PIPE;
      var queued = Math.max(0, cwnd - PIPE) / QUEUE;
      var o = P.line([40, y], [w - 40, y], 'tcp-pipe') + '<line class="tcp-dots" x1="40" y1="' + y + '" x2="' + (w - 40) + '" y2="' + y + '" style="stroke-dasharray:0 ' + (8.4 / Math.max(0.05, inPipe)).toFixed(1) + '"/>';
      ['Client', 'Server'].forEach(function (n, i) {
        var x = i ? w - 42 : 42;
        o += '<rect class="player-node" x="' + (x - 34) + '" y="' + (y - 14) + '" width="68" height="28" rx="5"/>' + text(x, y + 5, n, 'player-name');
      });
      o += '<circle class="player-node" cx="' + mid + '" cy="' + y + '" r="19"/>' + text(mid, y + 34, 'slowest router', 'player-if');
      for (var q = 0; q < 10; q += 1) {
        var on = q < Math.round(queued * 10);
        o += '<rect class="tcp-q' + (on ? ' is-on' : '') + '" x="' + (mid - 13) + '" y="' + (y - 26 - q * 4.6).toFixed(1) + '" width="26" height="3.4"/>';
      }
      o += text(mid + 20, y - 40, 'queue', 'player-if', 'start');

      var x0 = 30;
      var x1 = w - 14;
      var y0 = geo.h - 22;
      var y1 = 130;
      var maxX = Math.max(6, tip[0] * 1.06);
      var X = function (v) { return x0 + (x1 - x0) * v / maxX; };
      var Y = function (v) { return y0 - (y0 - y1) * v / 66; };
      [[PIPE, 'pipe full'], [PIPE + QUEUE, 'queue full']].forEach(function (g) {
        o += P.line([x0, Y(g[0])], [x1, Y(g[0])], 'tcp-guide') + text(x1, Y(g[0]) - 4, g[1], 'player-if', 'end') + text(x0 - 5, Y(g[0]) + 4, g[0], 'player-if', 'end');
      });
      o += P.line([x0, y0], [x1, y0], 'tcp-axis') + text(x0 - 5, y0 + 4, '0', 'player-if', 'end') + text(x1, y0 + 16, 'round trips', 'player-if', 'end') + text(x0, y0 + 16, 'cwnd, in segments', 'player-if', 'start');
      o += '<polyline class="tcp-cwnd" points="' + pts.map(function (p) { return X(p[0]).toFixed(1) + ',' + Y(p[1]).toFixed(1); }).join(' ') + '"/>';
      var m = s.mark;
      if (m && tip[0] >= m[0]) {
        var at0 = s.line.filter(function (p) { return p[0] === m[0]; })[0];
        if (at0) o += m[1] === 'mark' ? '<circle class="tcp-mark" cx="' + X(m[0]) + '" cy="' + Y(at0[1]) + '" r="7"/>' : P.cross([X(m[0]), Y(at0[1])]);
      }
      o += '<circle class="tcp-tip" cx="' + X(tip[0]) + '" cy="' + Y(cwnd) + '" r="5"/>';
      svg('Congestion window: ' + s.cwnd + ' segments. The path holds ' + PIPE + ' and the queue ' + QUEUE + ' more.', o);
      return cwnd;
    };

    /* Panel under the stage */

    var cells = function (list, cls) {
      return '<span class="tcp-row">' + list.map(function (v, i) { return '<i class="is-' + v + '" title="' + MEANS[v] + '">' + (i + 1) + '</i>'; }).join('') + '</span>' + (cls || '');
    };
    var key = function (names) { return '<p class="tcp-key">' + names.map(function (n) { return '<span><i class="is-' + n + '"></i>' + MEANS[n] + '</span>'; }).join('') + '</p>'; };
    var numbers = function (cwnd, ss) {
      var ms = 40 * Math.max(1, cwnd / PIPE);
      return '<dl class="tcp-nums">' + [['cwnd', Math.round(cwnd)], ['ssthresh', ss === null ? 'none yet' : ss], ['round trip', Math.round(ms) + ' ms'], ['link used', Math.round(Math.min(1, cwnd / PIPE) * 100) + '%']].map(function (x) {
        return '<div><dt>' + x[0] + '</dt><dd>' + x[1] + '</dd></div>';
      }).join('') + '</dl>';
    };
    var panels = function (s) {
      var kind = ctx.scen().panel;
      var o = '';
      if (kind === 'loss') {
        o = '<div class="tcp-line"><b>Client sent</b>' + cells(s.sent) + '</div><div class="tcp-line"><b>Server has</b>' + cells(s.got) + '</div>' + key(['acked', 'flight', 'sacked', 'lost']);
      } else if (kind === 'flow') {
        o = '<div class="tcp-line"><b>Client</b>' + cells(s.sent) + '</div><div class="tcp-line"><b>Server\u2019s buffer</b><span class="tcp-row is-buffer">' + range(0, 7).map(function (i) {
          return s.buffer[i] ? '<i class="is-full">' + s.buffer[i] + '</i>' : '<i class="is-free"></i>';
        }).join('') + '</span></div>' + key(['acked', 'open', 'wait']) + '<p class="tcp-win">Window: <b>' + num(s.room * FULL) + ' bytes</b> (' + (s.room ? s.room + ' segments of free buffer' : 'no free buffer') + ')</p>';
      } else if (kind === 'numbers') o = numbers(s.cwnd, s.ss);
      $('.tcp-panel').innerHTML = o;
      $('.tcp-panel').hidden = !o;
      var part = $('.tcp-states');
      part.hidden = ctx.scen().key !== 'open-close';
      if (part.hidden) return;
      $('.tcp-machine').innerHTML = ['Client', 'Server'].map(function (h) {
        var mine = s[h.toLowerCase()];
        return '<div><p>' + h + '</p>' + STATES[h].map(function (x) {
          return '<button type="button" data-state="' + h + ':' + x[0] + '" aria-pressed="' + (x[0] === mine) + '"><b>' + x[0] + '</b><span>' + x[1] + '</span></button>';
        }).join('') + '</div>';
      }).join('');
    };

    return {
      layout: layout,
      draw: function (s, done) {
        if (ctx.scen().stage === 'pipe') pipe(s, s, 1);
        else ladder(s, done ? 9 : 0, done ? 1 : 0);
      },
      air: function (group, f, k) {
        if (ctx.scen().stage === 'pipe') {
          var count = Math.max(1, ctx.step().groups.length);
          var cwnd = pipe(ctx.step().state, ctx.before(), P.ease(Math.min(1, (k + f) / count)));
          $('.tcp-panel').innerHTML = numbers(cwnd, ctx.before().ss);
        } else ladder(ctx.before(), k, f);
      },
      panels: panels,
      reaches: function (s, name) { var x = name.split(':'); return s[x[0].toLowerCase()] === x[1]; }
    };
  };

  P.start({ sets: { 1: scenarios }, view: view, flight: 1500 });

  /* ---------- The header, by job ---------- */

  var map = document.querySelector('.tcp-map');
  if (map) {
    // Each field: bits (or null for flags and options), label, what it does.
    var FIELDS = {
      sport: [16, 'Source port', 'Which program on the sending host.'],
      dport: [16, 'Destination port', 'Which program on the receiving host.'],
      seq: [32, 'Sequence number', 'The number of the first byte in this segment. It lets the receiver put data in order and spot what is missing or repeated.'],
      ack: [32, 'Acknowledgement number', 'The next byte this side expects. It confirms everything before it, and its arrival also tells the sender that data has left the network.'],
      off: [4, 'Offset', 'Where the data starts, because options make the header length vary.'],
      res: [4, 'Rsvd', 'Reserved. Always zero.'],
      flags: [8, 'Flags', 'Eight one-bit signals, shown enlarged below.'],
      win: [16, 'Window', 'How many more bytes this side has room for. This is flow control.'],
      sum: [16, 'Checksum', 'Catches corruption of the header, the data and the addresses.'],
      urg: [16, 'Urgent pointer', 'Marks urgent data when URG is set. Practically unused today.'],
      CWR: [0, 'CWR', 'Congestion window reduced: the sender confirms that it has slowed down.'],
      ECE: [0, 'ECE', 'ECN echo: the receiver reports that a router marked the data.'],
      URG: [0, 'URG', 'The urgent pointer is valid. Practically unused today.'],
      ACK: [0, 'ACK', 'The acknowledgement number is valid. Set on everything after the first SYN.'],
      PSH: [0, 'PSH', 'Hand the data to the application now.'],
      RST: [0, 'RST', 'End the connection at once. Also the answer to a SYN for a closed port.'],
      SYN: [0, 'SYN', 'Open the connection and set the starting sequence number.'],
      FIN: [0, 'FIN', 'This side has no more data to send.'],
      mss: [0, 'MSS', 'The largest segment this side wants to receive. Sent only in a SYN.'],
      ws: [0, 'Window scale', 'A multiplier for the Window field, which would otherwise stop at 64 KB. Sent only in a SYN.'],
      sackp: [0, 'SACK permitted', 'This side understands SACK. Sent only in a SYN.'],
      sack: [0, 'SACK', 'Lists blocks that arrived after a gap, so that only the missing part is sent again.'],
      ts: [0, 'Timestamps', 'Measures the round-trip time, and tells an old segment from a new one when sequence numbers wrap.']
    };
    var JOBS = [
      ['Flow control', ['win', 'ws'], ['ack'], 'Protects the receiver. It says how much room is left in its buffer, and the sender may not go past it.'],
      ['Congestion control', ['ECE', 'CWR'], ['ack', 'ACK', 'sack', 'ts'], 'Protects the network. The congestion window itself isn\u2019t in the header: the sender works it out from acknowledgements, losses and delay. Only the two ECN flags speak about congestion directly.'],
      ['Reliable delivery', ['seq', 'ack', 'sack', 'sum'], ['ACK', 'sackp', 'ts'], 'Gets every byte there, once, in order. Numbers reveal gaps, acknowledgements confirm arrival, and the checksum rejects damage.'],
      ['Open and close', ['SYN', 'FIN', 'RST'], ['mss', 'ws', 'sackp', 'ACK', 'seq'], 'Starts and ends the connection. The SYN is also the only chance to agree the options.'],
      ['Finding the program', ['sport', 'dport'], [], 'The two ports and the two IP addresses together identify one connection.']
    ];
    var picked = { job: 0, field: null };
    var cell = function (k, cls, style) {
      return '<button type="button" class="pk-cell' + (cls || '') + '" data-k="' + k + '"' + (style ? ' style="' + style + '"' : '') + '><span class="pk-v">' + FIELDS[k][1] + '</span></button>';
    };
    var pos = 0;
    map.querySelector('.tcp-map-head').innerHTML = ['sport', 'dport', 'seq', 'ack', 'off', 'res', 'flags', 'win', 'sum', 'urg'].map(function (k) {
      var n = FIELDS[k][0];
      var c = cell(k, '', 'grid-column:' + (pos % 32 + 1) + '/span ' + n + ';grid-row:' + (Math.floor(pos / 32) + 1));
      pos += n;
      return c;
    }).join('');
    map.querySelector('.tcp-map-flags').innerHTML = Object.keys(BITS).map(function (k) { return cell(k); }).join('');
    map.querySelector('.tcp-map-opts').innerHTML = ['mss', 'ws', 'sackp', 'sack', 'ts'].map(function (k) { return cell(k); }).join('');
    map.querySelector('.tcp-jobs').innerHTML = JOBS.map(function (j, i) { return '<button type="button" class="pk-tab" data-job="' + i + '">' + j[0] + '</button>'; }).join('');
    var paint = function () {
      var j = JOBS[picked.job];
      map.querySelectorAll('[data-job]').forEach(function (b, i) { b.setAttribute('aria-pressed', i === picked.job ? 'true' : 'false'); });
      map.querySelectorAll('[data-k]').forEach(function (b) {
        var k = b.dataset.k;
        b.classList.toggle('is-main', j[1].indexOf(k) >= 0);
        b.classList.toggle('is-help', j[2].indexOf(k) >= 0);
        b.classList.toggle('is-open', picked.field === k);
        b.setAttribute('aria-pressed', picked.field === k ? 'true' : 'false');
      });
      var f = picked.field && FIELDS[picked.field];
      map.querySelector('.pk-name').innerHTML = '<b>' + (f ? f[1] : j[0]) + '</b>';
      map.querySelector('.pk-desc').textContent = f ? f[2] : j[3];
    };
    map.addEventListener('click', function (e) {
      var b = e.target.closest('[data-job],[data-k]');
      if (!b) return;
      if (b.dataset.job) picked = { job: Number(b.dataset.job), field: null };
      else picked.field = picked.field === b.dataset.k ? null : b.dataset.k;
      paint();
    });
    paint();
  }

  /* ---------- Fill the pipe ---------- */

  var tune = document.querySelector('.tcp-tune');
  if (tune) {
    var KB = 1024;
    var MB = KB * KB;
    var SCALE = {
      mbps: [10, 25, 50, 100, 250, 500, 1000, 2500, 5000, 10000],
      ms: [1, 5, 10, 20, 40, 80, 120, 200, 300, 600],
      win: [65535, 128 * KB, 256 * KB, 512 * KB, MB, 2 * MB, 4 * MB, 6 * MB, 8 * MB, 16 * MB, 32 * MB, 64 * MB, 128 * MB, 256 * MB, 512 * MB, 1024 * MB],
      loss: [0, 0.000001, 0.00001, 0.0001, 0.001, 0.01]
    };
    var size = function (b) { return b >= MB ? (b / MB >= 10 ? Math.round(b / MB) : Math.round(b / MB * 10) / 10) + ' MB' : Math.round(b / KB) + ' KB'; };
    var rate = function (m) { return m >= 1000 ? Math.round(m / 100) / 10 + ' Gb/s' : (m >= 10 ? Math.round(m) : Math.round(m * 10) / 10) + ' Mb/s'; };
    var SHOW = {
      mbps: rate,
      ms: function (v) { return v + ' ms'; },
      win: function (v) { return v === 65535 ? '64 KB, no scaling' : size(v); },
      loss: function (v) { return v ? '1 in ' + num(Math.round(1 / v)) : 'none'; }
    };
    var PRESETS = [
      ['Dublin to S\u00e3o Paulo', 1000, 200, 6 * MB, 0],
      ['Window scaling stripped', 1000, 20, 65535, 0],
      ['Lossy path', 500, 40, 16 * MB, 0.001],
      ['Office LAN', 1000, 1, 4 * MB, 0]
    ];
    var input = function (k) { return tune.querySelector('#tune-' + k); };
    var value = function (k) { return SCALE[k][Number(input(k).value)]; };
    var ADVICE = {
      window: function (c) { return ['The window is too small', 'The sender runs out of permission and sits idle until acknowledgements return. The path holds ' + size(c.pipe) + ', so the window has to be at least that. Raise the maximum receive buffer on the receiver and the send buffer on the sender, and check that both SYNs carry the window scale option.']; },
      loss: function () { return ['Loss is holding it back', 'Every loss cuts the congestion window, and on this path it never gets time to recover. A bigger buffer changes nothing. Find the loss first: a bad cable or optic, a duplex mismatch, a policer. Then consider CUBIC or BBR on the sender, which recover faster than this Reno estimate.']; },
      link: function () { return ['The pipe is full', 'The link itself is the limit, so there is nothing left to tune. A larger window would only build a queue in the router and add delay for everyone.']; }
    };
    var update = function () {
      var c = ceilings(value('mbps'), value('ms'), value('win'), value('loss'));
      var got = Math.min(c.link, c.window, c.loss);
      var why = got === c.link ? 'link' : got === c.window ? 'window' : 'loss';
      Object.keys(SCALE).forEach(function (k) {
        var s = SHOW[k](value(k));
        tune.querySelector('[data-out="' + k + '"]').textContent = s;
        input(k).setAttribute('aria-valuetext', s);
      });
      var used = got / c.link;
      tune.querySelector('.tune-rate').innerHTML = '<b>' + rate(got) + '</b> of ' + rate(c.link);
      tune.querySelector('.tune-pipe b').style.width = Math.max(0.6, used * 100) + '%';
      tune.querySelector('.tune-pipe span').textContent = 'The pipe holds ' + size(c.pipe) + ' and is ' + (used < 0.01 ? 'less than 1' : Math.round(used * 100)) + '% full';
      tune.querySelector('.tune-limits').innerHTML = [['link', 'Link speed'], ['window', 'Window \u00f7 round trip'], ['loss', 'Loss']].map(function (x) {
        var v = c[x[0]];
        return '<li class="' + (x[0] === why ? 'is-why' : '') + '"><span>' + x[1] + '</span><span>' + (v === Infinity ? 'no limit' : 'allows ' + rate(v)) + '</span></li>';
      }).join('');
      var a = ADVICE[why](c);
      tune.querySelector('.tune-say').innerHTML = '<b>' + a[0] + '.</b> ' + esc(a[1]);
      tune.querySelectorAll('[data-preset]').forEach(function (b, i) {
        var p = PRESETS[i];
        b.setAttribute('aria-pressed', p[1] === value('mbps') && p[2] === value('ms') && p[3] === value('win') && p[4] === value('loss') ? 'true' : 'false');
      });
    };
    var set = function (p) {
      ['mbps', 'ms', 'win', 'loss'].forEach(function (k, i) { input(k).value = SCALE[k].indexOf(p[i + 1]); });
      update();
    };
    tune.querySelector('.tune-presets').innerHTML = PRESETS.map(function (p, i) { return '<button type="button" class="pk-tab" data-preset="' + i + '">' + p[0] + '</button>'; }).join('');
    Object.keys(SCALE).forEach(function (k) { input(k).max = SCALE[k].length - 1; input(k).addEventListener('input', update); });
    tune.addEventListener('click', function (e) { var b = e.target.closest('[data-preset]'); if (b) set(PRESETS[Number(b.dataset.preset)]); });
    set(PRESETS[0]);
  }
})();
