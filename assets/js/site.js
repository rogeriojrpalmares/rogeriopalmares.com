// rogeriopalmares.com
(function () {
  'use strict';

  var year = document.getElementById('year');
  if (year) year.textContent = new Date().getFullYear();

  // Home: dissect the SYN that loads the page. Fields are laid out RFC-style,
  // 32 bits to a row, and tied to a hex dump of the same 60 bytes.
  var packet = document.querySelector('.packet');
  if (packet) {
    var rnd = function (max) {
      if (window.crypto && window.crypto.getRandomValues) {
        var a = new Uint32Array(1);
        window.crypto.getRandomValues(a);
        return a[0] % max;
      }
      return Math.floor(Math.random() * max);
    };
    var hex = function (n, digits) {
      var s = n.toString(16);
      while (s.length < digits) s = '0' + s;
      return '0x' + s;
    };

    var srcIp = [192, 0, 2, 10];
    var dstIp = [185, 199, 108 + rnd(4), 153];
    var ipId = rnd(65536);
    var srcPort = 49152 + rnd(16384);
    var seq = rnd(4294967296);
    var tsval = rnd(4294967296);

    // Each field: [layer, start bit, length, short label, name, value, display, description]
    var F = function (start, len, short, name, value, shown, desc) {
      return { start: start, len: len, short: short, name: name, value: value, shown: shown, desc: desc };
    };
    var ip = [
      F(0, 4, 'Ver', 'Version', 4, '4', 'IP version. An IPv6 packet would start with 6 instead.'),
      F(4, 4, 'IHL', 'Header length', 5, '5', 'Header length in 32-bit words: 5 × 4 = 20 bytes, so there are no IP options.'),
      F(8, 6, 'DSCP', 'Differentiated services', 0, '0', 'Traffic class for quality of service. 0 is best effort, which is what web browsing gets.'),
      F(14, 2, 'ECN', 'Explicit congestion notification', 0, '0', 'Lets routers mark congestion instead of dropping packets. Not negotiated here.'),
      F(16, 16, 'Total length', 'Total length', 60, '60', 'Length of the whole packet in bytes: 20 of IP header and 40 of TCP header. A SYN carries no data.'),
      F(32, 16, 'Identification', 'Identification', ipId, hex(ipId, 4), 'Groups the fragments of one datagram. Chosen for each packet; with Don\u2019t Fragment set it is rarely needed.'),
      F(48, 3, 'Flags', 'Flags', 2, 'DF', 'Binary 010: Don\u2019t Fragment is set. A router that can\u2019t forward the packet whole drops it and reports back, which is how path MTU discovery works.'),
      F(51, 13, 'Fragment offset', 'Fragment offset', 0, '0', 'Where this fragment sits in the original datagram, in 8-byte units. 0: this is not a fragment.'),
      F(64, 8, 'TTL', 'Time to live', 64, '64', 'Every router subtracts one. At zero the packet is dropped and an ICMP time-exceeded message goes back to the sender, which is the mechanism traceroute is built on.'),
      F(72, 8, 'Protocol', 'Protocol', 6, '6', 'What the payload is: 6 is TCP. UDP is 17 and IPsec ESP is 50.'),
      F(80, 16, 'Checksum', 'Header checksum', 0, '', 'The one\u2019s complement of the one\u2019s complement sum of the header\u2019s 16-bit words. Every router recalculates it, because the TTL changes at each hop.'),
      F(96, 32, 'Source address', 'Source address', 0, srcIp.join('.'), 'Your address. This page can\u2019t see it, so 192.0.2.10, an address reserved for documentation, stands in. Behind a home router, NAT rewrites it on the way out anyway.'),
      F(128, 32, 'Destination address', 'Destination address', 0, dstIp.join('.'), 'rogeriopalmares.com resolves to four GitHub Pages addresses, 185.199.108.153 to 185.199.111.153. Your browser uses one of them.')
    ];
    var tcp = [
      F(0, 16, 'Source port', 'Source port', srcPort, String(srcPort), 'An ephemeral port your operating system picked for this connection, from the 49152\u201365535 range.'),
      F(16, 16, 'Destination port', 'Destination port', 443, '443', 'HTTPS.'),
      F(32, 32, 'Sequence number', 'Sequence number', seq, String(seq), 'The initial sequence number. It is chosen at random, so an attacker who can\u2019t see the traffic can\u2019t guess it and inject data into the connection.'),
      F(64, 32, 'Acknowledgement number', 'Acknowledgement number', 0, '0', 'Nothing to acknowledge yet, so it is zero and the ACK flag is off.'),
      F(96, 4, 'Offset', 'Data offset', 10, '10', 'TCP header length in 32-bit words: 10 × 4 = 40 bytes, 20 of them options.'),
      F(100, 4, 'Rsvd', 'Reserved', 0, '0', 'Reserved for future use. Must be zero.'),
      F(104, 8, 'Flags', 'Flags', 2, 'SYN', 'Only SYN is set: the first step of the three-way handshake. The server answers SYN-ACK, and the browser replies ACK.'),
      F(112, 16, 'Window', 'Window', 64240, '64240', 'How many bytes the sender can accept before it needs an acknowledgement. 64240 is 44 segments of 1460 bytes, a common default; the window scale option below multiplies it once the connection is up.'),
      F(128, 16, 'Checksum', 'Checksum', 0, '', 'Covers the TCP header, any data and a pseudo-header of source address, destination address, protocol and length, so a packet delivered to the wrong host fails the check.'),
      F(144, 16, 'Urgent pointer', 'Urgent pointer', 0, '0', 'Only meaningful when the URG flag is set, which modern applications almost never do.'),
      F(160, 32, 'MSS', 'Option: maximum segment size', 1460, '1460', 'Kind 2. The largest segment the sender wants to receive: 1460 bytes, a 1500-byte Ethernet MTU minus 20 bytes of IP and 20 of TCP.'),
      F(192, 16, 'SACK permitted', 'Option: SACK permitted', 0, 'kind 4', 'Offers selective acknowledgement, so the receiver can report which later segments arrived when one goes missing.'),
      F(208, 16, 'Timestamps', 'Option: timestamps', 0, 'kind 8', 'Kind 8, length 10: the next two words are a timestamp and an echo of the peer\u2019s. Together they measure round-trip time and protect against wrapped sequence numbers.'),
      F(224, 32, 'TSval', 'Timestamp value', tsval, hex(tsval, 8), 'The sender\u2019s clock, in units it chooses. The server echoes it back, so the sender can time the round trip.'),
      F(256, 32, 'TSecr', 'Timestamp echo reply', 0, '0', 'Zero, because nothing has been received from the server yet.'),
      F(288, 8, 'NOP', 'Option: no-operation', 1, '1', 'Kind 1. Padding, so the next option starts where the sender wants it to.'),
      F(296, 24, 'Window scale', 'Option: window scale', 7, '7', 'Kind 3. Shift the window left by 7 bits, multiplying it by 128, so the window can grow past the 16 bits the header has room for.')
    ];

    // Build the 60 bytes: IP header then TCP header.
    var bytes = new Array(60);
    var put = function (offset, bits, value) {
      // bits must be byte-aligned here, value up to 32 bits
      for (var i = bits / 8 - 1; i >= 0; i -= 1) {
        bytes[offset + i] = value & 0xff;
        value = Math.floor(value / 256);
      }
    };
    put(0, 8, 0x45);
    put(1, 8, 0);
    put(2, 16, 60);
    put(4, 16, ipId);
    put(6, 16, 0x4000);
    put(8, 8, 64);
    put(9, 8, 6);
    put(10, 16, 0);
    srcIp.forEach(function (b, i) { bytes[12 + i] = b; });
    dstIp.forEach(function (b, i) { bytes[16 + i] = b; });
    var t = 20;
    put(t, 16, srcPort);
    put(t + 2, 16, 443);
    put(t + 4, 32, seq);
    put(t + 8, 32, 0);
    put(t + 12, 8, 0xa0);
    put(t + 13, 8, 0x02);
    put(t + 14, 16, 64240);
    put(t + 16, 16, 0);
    put(t + 18, 16, 0);
    [0x02, 0x04, 0x05, 0xb4, 0x04, 0x02, 0x08, 0x0a].forEach(function (b, i) { bytes[t + 20 + i] = b; });
    put(t + 28, 32, tsval);
    put(t + 32, 32, 0);
    [0x01, 0x03, 0x03, 0x07].forEach(function (b, i) { bytes[t + 36 + i] = b; });

    var sum16 = function (list) {
      var s = 0;
      for (var i = 0; i < list.length; i += 2) s += (list[i] << 8) + (list[i + 1] || 0);
      while (s > 0xffff) s = (s & 0xffff) + (s >>> 16);
      return (~s) & 0xffff;
    };
    var ipSum = sum16(bytes.slice(0, 20));
    put(10, 16, ipSum);
    var pseudo = srcIp.concat(dstIp, [0, 6, 0, 40]);
    var tcpSum = sum16(pseudo.concat(bytes.slice(20, 60)));
    put(t + 16, 16, tcpSum);
    ip[10].value = ipSum;
    ip[10].shown = hex(ipSum, 4);
    tcp[8].value = tcpSum;
    tcp[8].shown = hex(tcpSum, 4);

    var layers = { ip: { fields: ip, offset: 0 }, tcp: { fields: tcp, offset: 20 } };
    var grid = packet.querySelector('.pk-grid');
    var ruler = packet.querySelector('.pk-ruler');
    var hexEl = packet.querySelector('.pk-hex');
    var nameEl = packet.querySelector('.pk-name');
    var descEl = packet.querySelector('.pk-desc');
    var tabs = packet.querySelectorAll('.pk-tab');
    var narrow = window.matchMedia('(max-width: 40rem)');
    var state = { layer: 'ip', index: 12 };

    var bitRange = function (f) {
      return f.len === 1 ? 'bit ' + f.start : 'bits ' + f.start + '\u2013' + (f.start + f.len - 1);
    };

    var renderHex = function () {
      var L = layers[state.layer];
      var f = L.fields[state.index];
      var first = L.offset + Math.floor(f.start / 8);
      var last = L.offset + Math.floor((f.start + f.len - 1) / 8);
      var perRow = narrow.matches ? 8 : 16;
      hexEl.replaceChildren();
      for (var row = 0; row < bytes.length; row += perRow) {
        var line = document.createElement('span');
        line.className = 'pk-line';
        var off = document.createElement('span');
        off.className = 'pk-off';
        off.textContent = ('000' + row.toString(16)).slice(-4);
        line.appendChild(off);
        for (var i = row; i < Math.min(row + perRow, bytes.length); i += 1) {
          var b = document.createElement('span');
          b.className = 'pk-byte' + (i >= first && i <= last ? ' is-on' : '') + (i < 20 ? '' : ' is-tcp');
          b.textContent = ('0' + bytes[i].toString(16)).slice(-2);
          line.appendChild(b);
        }
        hexEl.appendChild(line);
        hexEl.appendChild(document.createTextNode('\n'));
      }
    };

    var select = function (index, focus) {
      var fields = layers[state.layer].fields;
      state.index = Math.max(0, Math.min(fields.length - 1, index));
      var f = fields[state.index];
      grid.querySelectorAll('.pk-cell').forEach(function (c) {
        var on = Number(c.getAttribute('data-field')) === state.index;
        c.classList.toggle('is-on', on);
        if (c.tagName === 'BUTTON') {
          c.setAttribute('tabindex', on ? '0' : '-1');
          c.setAttribute('aria-pressed', on ? 'true' : 'false');
        }
      });
      nameEl.replaceChildren();
      var n = document.createElement('b');
      n.textContent = f.name;
      var v = document.createElement('span');
      v.className = 'pk-val';
      v.textContent = f.shown;
      var r = document.createElement('span');
      r.className = 'pk-bits';
      r.textContent = bitRange(f);
      nameEl.append(n, ' ', v, ' ', r);
      descEl.textContent = f.desc;
      renderHex();
      if (focus) {
        var btn = grid.querySelector('button[data-field="' + state.index + '"]');
        if (btn) btn.focus();
      }
    };

    var render = function () {
      var W = 32;
      var fields = layers[state.layer].fields;
      grid.style.setProperty('--bits', W);
      ruler.style.setProperty('--bits', W);
      ruler.replaceChildren();
      for (var i = 0; i < W; i += 1) {
        var tick = document.createElement('span');
        tick.textContent = i % 10;
        if (i % 8 === 0) tick.className = 'is-byte';
        ruler.appendChild(tick);
      }
      grid.replaceChildren();
      fields.forEach(function (f, idx) {
        var pos = f.start;
        var end = f.start + f.len;
        var first = true;
        while (pos < end) {
          var row = Math.floor(pos / W);
          var col = pos % W;
          var span = Math.min(end - pos, W - col);
          var cell = document.createElement(first ? 'button' : 'span');
          cell.className = 'pk-cell' + (first ? '' : ' is-cont') + (span <= 3 ? ' is-tight' : '');
          cell.setAttribute('data-field', idx);
          cell.style.gridColumn = (col + 1) + ' / span ' + span;
          cell.style.gridRow = String(row + 1);
          if (first) {
            cell.type = 'button';
            cell.setAttribute('aria-label', f.name + ', ' + f.shown);
            var k = document.createElement('span');
            k.className = 'pk-k';
            k.textContent = f.short;
            var val = document.createElement('span');
            val.className = 'pk-v';
            val.textContent = f.shown;
            cell.append(k, val);
          } else {
            cell.setAttribute('aria-hidden', 'true');
          }
          grid.appendChild(cell);
          first = false;
          pos += span;
        }
      });
      select(state.index, false);
    };

    grid.addEventListener('click', function (e) {
      var cell = e.target.closest('.pk-cell');
      if (cell) select(Number(cell.getAttribute('data-field')), true);
    });
    grid.addEventListener('keydown', function (e) {
      var map = { ArrowRight: 1, ArrowDown: 1, ArrowLeft: -1, ArrowUp: -1 };
      if (e.key in map) {
        e.preventDefault();
        select(state.index + map[e.key], true);
      } else if (e.key === 'Home') {
        e.preventDefault();
        select(0, true);
      } else if (e.key === 'End') {
        e.preventDefault();
        select(layers[state.layer].fields.length - 1, true);
      }
    });
    tabs.forEach(function (tab) {
      tab.addEventListener('click', function () {
        var layer = tab.getAttribute('data-layer');
        if (layer === state.layer) return;
        state.layer = layer;
        state.index = layer === 'ip' ? 12 : 6;
        tabs.forEach(function (t2) { t2.setAttribute('aria-pressed', t2 === tab ? 'true' : 'false'); });
        render();
      });
    });
    if (narrow.addEventListener) narrow.addEventListener('change', render);
    render();
  }

  var prose = document.querySelector('.prose');
  if (!prose) return;

  // Tables scroll inside a rounded frame on small screens.
  prose.querySelectorAll(':scope > table').forEach(function (table) {
    var wrap = document.createElement('div');
    wrap.className = 'table-wrap';
    table.parentNode.insertBefore(wrap, table);
    wrap.appendChild(table);
  });

  // Contents in the left margin, with the section being read highlighted.
  var toc = document.querySelector('.toc');
  var headings = prose.querySelectorAll(':scope > h2[id]');
  if (toc && headings.length > 2) {
    var inner = document.createElement('div');
    inner.className = 'toc-inner';
    var title = document.createElement('p');
    title.className = 'toc-title';
    title.textContent = 'Contents';
    var list = document.createElement('ol');
    var links = [];
    headings.forEach(function (h) {
      var li = document.createElement('li');
      var a = document.createElement('a');
      a.href = '#' + h.id;
      a.textContent = h.textContent;
      li.appendChild(a);
      list.appendChild(li);
      links.push(a);
    });
    inner.appendChild(title);
    inner.appendChild(list);
    toc.appendChild(inner);
    toc.hidden = false;

    var ticking = false;
    var update = function () {
      ticking = false;
      var line = window.innerHeight * 0.25;
      var current = -1;
      headings.forEach(function (h, i) { if (h.getBoundingClientRect().top < line) current = i; });
      links.forEach(function (a, i) {
        if (i === current) a.setAttribute('aria-current', 'true');
        else a.removeAttribute('aria-current');
      });
    };
    window.addEventListener('scroll', function () {
      if (!ticking) { ticking = true; window.requestAnimationFrame(update); }
    }, { passive: true });
    update();
  }

  // Sidenotes: each footnote is copied into the right margin beside its
  // reference. The endnote list stays for narrow screens.
  var refs = prose.querySelectorAll('sup a[href^="#fn"]');
  refs.forEach(function (ref, i) {
    var id = decodeURIComponent(ref.getAttribute('href').slice(1));
    var note = document.getElementById(id);
    if (!note) return;
    var side = document.createElement('span');
    side.className = 'sidenote';
    var num = document.createElement('span');
    num.className = 'sidenote-num';
    num.textContent = String(i + 1);
    side.appendChild(num);
    var body = note.cloneNode(true);
    body.querySelectorAll('a[href^="#fnref"]').forEach(function (back) { back.remove(); });
    var paras = body.querySelectorAll('p');
    (paras.length ? Array.prototype.slice.call(paras) : [body]).forEach(function (p, j) {
      if (j) side.appendChild(document.createTextNode(' '));
      while (p.firstChild) side.appendChild(p.firstChild);
    });
    ref.textContent = String(i + 1);
    var sup = ref.closest('sup');
    sup.parentNode.insertBefore(side, sup.nextSibling);
  });
  if (refs.length) prose.classList.add('has-sidenotes');
})();
