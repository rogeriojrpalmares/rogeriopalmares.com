// The step-by-step player behind the protocol pages: bytes and checksums,
// playback, the packet list, and the header inspector with its hex dump.
// A page supplies its scenarios and a view that draws them (see start below).
(function () {
  'use strict';

  /* ---------- Bytes ---------- */

  var ipNum = function (a) {
    return a.split('.').reduce(function (n, o) { return n * 256 + Number(o); }, 0);
  };
  var hex = function (n, d) { return '0x' + ('00000000' + n.toString(16)).slice(-d); };
  // An IPv6 address as 16 bytes.
  var ip6 = function (a) {
    var half = a.split('::').map(function (h) { return h ? h.split(':') : []; });
    var mid = half.length > 1 ? new Array(8 - half[0].length - half[1].length).fill('0') : [];
    return half[0].concat(mid, half[1] || []).reduce(function (o, g) {
      var n = parseInt(g, 16);
      return o.concat(n >> 8, n & 255);
    }, []);
  };

  // One field: length in bits, short label, full name, value (a number, or an
  // array of bytes when longer than 32 bits), value as shown, description.
  var F = function (len, short, name, value, shown, desc) {
    return { len: len, short: short, name: name, value: value, shown: String(shown), desc: desc };
  };
  var A = function (short, name, addr, desc) { return F(32, short, name, ipNum(addr), addr, desc); };
  var copy = function (fields) { return fields.map(function (f) { return F(f.len, f.short, f.name, f.value, f.shown, f.desc); }); };

  var toBytes = function (fields) {
    var bits = [];
    var put = function (v, len) { for (var i = len - 1; i >= 0; i -= 1) bits.push(Math.floor(v / Math.pow(2, i)) % 2); };
    fields.forEach(function (f) {
      if (Array.isArray(f.value)) f.value.forEach(function (b) { put(b, 8); });
      else put(f.value, f.len);
    });
    var out = [];
    for (var b = 0; b < bits.length; b += 8) out.push(parseInt(bits.slice(b, b + 8).join(''), 2));
    return out;
  };
  var sum16 = function (list) {
    var s = 0;
    for (var i = 0; i < list.length; i += 2) s += list[i] * 256 + (list[i + 1] || 0);
    while (s > 0xffff) s = (s & 0xffff) + Math.floor(s / 65536);
    return (~s) & 0xffff;
  };
  // Gives every field its bit offset and every section its byte offset.
  var place = function (sections) {
    var off = 0;
    sections.forEach(function (s) {
      s.offset = off;
      var bit = 0;
      s.fields.forEach(function (f) { f.start = bit; bit += f.len; });
      off += bit / 8;
    });
    return sections;
  };
  // Steps list only what changes; this works out the full state after each one.
  var expand = function (sc, copyState) {
    var s = sc.start;
    sc.steps.forEach(function (st) {
      var n = copyState(s);
      if (st.change) st.change(n);
      st.state = n;
      st.groups = st.groups || [];
      s = n;
    });
    return sc;
  };

  /* ---------- Drawing ---------- */

  var esc = function (s) { return String(s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;'); };
  var text = function (x, y, s, cls, anchor) {
    return '<text x="' + x + '" y="' + y + '" class="' + cls + '" text-anchor="' + (anchor || 'middle') + '">' + esc(s) + '</text>';
  };
  var line = function (a, b, cls) {
    return '<line x1="' + a[0] + '" y1="' + a[1] + '" x2="' + b[0] + '" y2="' + b[1] + '" class="' + cls + '"/>';
  };
  var between = function (a, b, f) { return [a[0] + (b[0] - a[0]) * f, a[1] + (b[1] - a[1]) * f]; };
  var cross = function (p) {
    return '<path class="player-x" d="M' + (p[0] - 8) + ' ' + (p[1] - 8) + 'l16 16m0-16l-16 16"/>';
  };
  var ease = function (x) { return x < 0.5 ? 2 * x * x : 1 - Math.pow(-2 * x + 2, 2) / 2; };

  /* ---------- Player ---------- */

  // cfg.sets    { number: [scenario, ...] }, more than one when a page has versions
  // cfg.prefix  { number: 'v3-' } added to the address for that set
  // cfg.view    function (ctx) returning
  //   layout()            measure the stage, called when a scenario opens or the page resizes
  //   draw(state, done)   draw the stage; done is false while the step is still playing
  //   air(group, f, k)    draw group k of the step's packets at f, from 0 to 1
  //   rest(group)         optional: how to show packets when motion is turned off
  //   panels(state)       everything outside the stage that shows state
  //   reaches(state, s)   whether a state button's name s is true in this state
  // A step with moves: true plays once even if it has no packets.
  var start = function (cfg) {
    var player = document.querySelector('.player');
    if (!player) return;
    var $ = function (s) { return player.querySelector(s); };
    var still = window.matchMedia('(prefers-reduced-motion: reduce)');
    var first = Number(Object.keys(cfg.sets)[0]);
    var prefix = function (v) { return (cfg.prefix && cfg.prefix[v]) || ''; };
    var flight = cfg.flight || 1300;
    var stage = $('.player-stage');

    var ui = { v: first, sc: 0, i: 0, run: 0, playing: false, timer: 0, pkt: null, sec: 1, field: 0 };
    var scen = function () { return cfg.sets[ui.v][ui.sc]; };
    var step = function () { return scen().steps[ui.i]; };
    var before = function () { return ui.i ? scen().steps[ui.i - 1].state : scen().start; };
    var view = cfg.view({ player: player, $: $, stage: stage, ui: ui, scen: scen, step: step, before: before });

    var settle = function () {
      view.draw(step().state, true);
      view.panels(step().state);
    };
    // Plays the step's packets over the state before it, then shows the result.
    var fly = function () {
      var run = ui.run += 1;
      var groups = step().groups;
      var rounds = groups.length || (step().moves ? 1 : 0);
      if (!rounds || still.matches) {
        settle();
        if (view.rest && groups.length) view.rest(groups[groups.length - 1]);
        return next(run);
      }
      view.draw(before(), false);
      view.panels(before());
      var k = 0;
      var t0 = 0;
      var frame = function (now) {
        if (run !== ui.run) return;
        if (!t0) t0 = now;
        var f = (now - t0) / flight;
        if (f >= 1.12) {
          k += 1;
          t0 = 0;
          if (k === rounds) { settle(); return next(run); }
          f = 0;
        }
        view.air(groups[k] || [], Math.min(1, f), k);
        window.requestAnimationFrame(frame);
      };
      window.requestAnimationFrame(frame);
    };
    var next = function (run) {
      if (!ui.playing || run !== ui.run) return;
      if (ui.i === scen().steps.length - 1) { ui.playing = false; return controls(); }
      var words = (step().title + ' ' + step().text).split(' ').length;
      ui.timer = window.setTimeout(function () { if (run === ui.run) go(ui.i + 1, true); }, Math.max(2500, words * 230 - step().groups.length * flight));
    };

    /* Text, timers, controls */

    var words = function () {
      var st = step();
      // A step gives a time (t, or at with its own unit) or a plain label (at).
      var when = st.at || Math.round(st.t * 10) / 10 + ' s';
      $('.player-time').textContent = (/^\d/.test(when) ? 't = ' : '') + when;
      $('.player-count').textContent = 'Step ' + (ui.i + 1) + ' of ' + scen().steps.length;
      $('.player-title').textContent = st.title;
      $('.player-text').textContent = st.text;
      $('.player-wait').hidden = !st.wait;
      $('.player-wait span').textContent = st.wait;
      $('.player-stuck').hidden = !st.stuck;
      $('.player-stuck').textContent = st.stuck || '';
      $('.player-note').hidden = !st.note;
      $('.player-note span').textContent = st.note || '';
      $('.player-timers').innerHTML = (st.timers || []).map(function (x) {
        return '<div><span>' + esc(x[0]) + '</span><i><b style="width:' + (x[1] / x[2] * 100) + '%"></b></i><span class="player-left">' + (x[3] || x[1] + ' s') + '</span></div>';
      }).join('');
    };
    var controls = function () {
      var steps = scen().steps;
      $('[data-do="back"]').disabled = ui.i === 0;
      $('[data-do="next"]').disabled = ui.i === steps.length - 1;
      $('[data-do="play"]').textContent = ui.playing ? 'Pause' : (ui.i === steps.length - 1 ? 'Restart' : 'Play');
      player.querySelectorAll('[data-v]').forEach(function (b) { b.setAttribute('aria-pressed', Number(b.getAttribute('data-v')) === ui.v ? 'true' : 'false'); });
      player.querySelectorAll('.player-tab').forEach(function (b, i) { b.setAttribute('aria-pressed', i === ui.sc ? 'true' : 'false'); });
      player.querySelectorAll('.player-seg').forEach(function (b, i) {
        b.classList.toggle('is-done', i <= ui.i);
        if (i === ui.i) b.setAttribute('aria-current', 'step'); else b.removeAttribute('aria-current');
      });
    };

    /* Packets */

    var list = $('.player-packets');
    var flat = function () { return step().groups.reduce(function (a, g) { return a.concat(g); }, []); };
    var packets = function () {
      var ps = flat();
      $('.player-none').hidden = ps.length > 0;
      list.innerHTML = ps.map(function (p, i) {
        return '<li><button type="button" class="player-p" data-p="' + i + '" aria-expanded="false"><span class="player-p-name">' + p.name + '</span><span class="player-p-way">' + p.from + ' \u2192 ' + p.to + (p.lost ? ', lost' : p.drop ? ', rejected' : '') + '</span><span class="player-p-says">\u201c' + esc(p.says) + '\u201d</span></button></li>';
      }).join('');
      inspect(null);
    };
    var box = $('.player-inspect');
    var inspect = function (i) {
      ui.pkt = i;
      list.querySelectorAll('.player-p').forEach(function (b, k) { b.setAttribute('aria-expanded', k === i ? 'true' : 'false'); });
      box.hidden = i === null;
      if (i === null) return;
      list.children[i].appendChild(box);
      var p = flat()[i];
      $('.player-ip').textContent = p.ip;
      $('.player-secs').innerHTML = p.sections.map(function (s, k) { return '<button type="button" class="pk-tab" data-s="' + k + '">' + esc(s.label) + '</button>'; }).join('');
      section(p.open);
    };
    var section = function (k) {
      ui.sec = k;
      var s = flat()[ui.pkt].sections[k];
      box.querySelectorAll('[data-s]').forEach(function (b) { b.setAttribute('aria-pressed', Number(b.getAttribute('data-s')) === k ? 'true' : 'false'); });
      var grid = $('.pk-grid');
      grid.classList.toggle('is-dense', s.fields.length > 9);
      grid.classList.toggle('is-list', Boolean(s.list));
      $('.player-shade').hidden = !s.fields[0].head;
      grid.innerHTML = s.fields.map(function (f, idx) {
        // A field longer than a row spans whole rows; every other field fits in one.
        // Variable-length messages (s.list) are shown one field per row instead.
        var at = s.list ? 'grid-column:1/-1' : 'grid-column:' + (f.start % 32 + 1) + '/span ' + Math.min(32, f.len) + ';grid-row:' + (Math.floor(f.start / 32) + 1) + '/span ' + (f.rows || Math.ceil(f.len / 32));
        return '<button type="button" class="pk-cell' + (f.head ? ' is-head' : '') + '" data-f="' + idx + '" style="' + at + '" aria-label="' + esc(f.name + ', ' + f.shown) + '"><span class="pk-k">' + esc(f.short) + '</span><span class="pk-v">' + esc(f.shown) + '</span></button>';
      }).join('');
      field(s.pick, false);
    };
    var field = function (idx, focus) {
      var p = flat()[ui.pkt];
      var s = p.sections[ui.sec];
      ui.field = Math.max(0, Math.min(s.fields.length - 1, idx));
      var f = s.fields[ui.field];
      box.querySelectorAll('.pk-cell').forEach(function (c) {
        var on = Number(c.getAttribute('data-f')) === ui.field;
        c.classList.toggle('is-on', on);
        c.tabIndex = on ? 0 : -1;
        c.setAttribute('aria-pressed', on ? 'true' : 'false');
        if (on && focus) c.focus();
      });
      $('.pk-name').innerHTML = '<b>' + esc(f.name) + '</b> <span class="pk-val">' + esc(f.shown) + '</span> <span class="pk-bits">' + (f.len % 8 ? f.len + ' bits' : f.len / 8 + (f.len === 8 ? ' byte' : ' bytes')) + '</span>';
      $('.pk-desc').textContent = f.desc;
      // A field shorter than a byte still lights up the byte it sits in.
      var from = s.offset + Math.floor(f.start / 8);
      var to = s.offset + Math.ceil((f.start + f.len) / 8);
      var per = window.matchMedia('(max-width: 40rem)').matches ? 8 : 16;
      var o = '';
      // p.dump caps the hex dump of a segment full of data.
      var shown = p.dump ? Math.min(p.dump, p.bytes.length) : p.bytes.length;
      for (var row = 0; row < shown; row += per) {
        o += '<span class="pk-line"><span class="pk-off">' + ('000' + row.toString(16)).slice(-4) + '</span>';
        for (var i = row; i < Math.min(row + per, shown); i += 1) o += '<span class="pk-byte' + (i >= from && i < to ? ' is-on' : '') + '">' + ('0' + p.bytes[i].toString(16)).slice(-2) + '</span>';
        o += '</span>\n';
      }
      if (shown < p.bytes.length) o += '<span class="pk-off">and ' + (p.bytes.length - shown) + ' more bytes</span>';
      $('.pk-hex').innerHTML = o;
    };

    /* Moving about */

    // On a phone the controls stay at the bottom, so bring the explanation into view.
    var reveal = function () {
      var bar = $('.player-controls').getBoundingClientRect();
      var top = player.getBoundingClientRect().top;
      if (window.innerWidth < 640 && top > 0 && $('.player-text').getBoundingClientRect().bottom > bar.top) {
        window.scrollBy({ top: top, behavior: still.matches ? 'auto' : 'smooth' });
      }
    };
    var go = function (i, keep) {
      window.clearTimeout(ui.timer);
      if (!keep) ui.playing = false;
      ui.i = Math.max(0, Math.min(scen().steps.length - 1, i));
      words();
      packets();
      controls();
      fly();
    };
    var open = function (k, v, i) {
      ui.sc = k;
      ui.v = v;
      view.layout();
      $('.player-segs').innerHTML = scen().steps.map(function (s, i) {
        return '<button type="button" class="player-seg" data-i="' + i + '" aria-label="Step ' + (i + 1) + ': ' + esc(s.title) + '"></button>';
      }).join('');
      go(i || 0);
    };
    var setHash = function () {
      try { window.history.replaceState(null, '', '#' + prefix(ui.v) + scen().key); } catch (err) { /* the hash is a convenience */ }
    };

    $('.player-tabs').innerHTML = cfg.sets[first].map(function (s, i) { return '<button type="button" class="player-tab" data-sc="' + i + '">' + s.tab + '</button>'; }).join('');

    player.addEventListener('click', function (e) {
      var b = e.target.closest('[data-do],[data-v],[data-sc],[data-i],[data-state],[data-p],[data-s],[data-f]');
      if (!b) return;
      var d = b.dataset;
      if (d.do === 'next') { go(ui.i + 1); reveal(); }
      else if (d.do === 'back') { go(ui.i - 1); reveal(); }
      else if (d.do === 'replay') go(ui.i);
      else if (d.do === 'play') {
        if (ui.playing) { ui.playing = false; window.clearTimeout(ui.timer); controls(); }
        else { ui.playing = true; go(ui.i === scen().steps.length - 1 ? 0 : (ui.i === 0 ? 1 : ui.i), true); reveal(); }
      } else if (d.v) {
        // Same scenario and step in the other version, so the two can be compared.
        open(ui.sc, Number(d.v), ui.i);
        setHash();
      } else if (d.sc) {
        open(Number(d.sc), ui.v);
        setHash();
      } else if (d.i) go(Number(d.i));
      else if (d.state) {
        // Jump to the first step in which the page says that state is reached.
        var hit = scen().steps.findIndex(function (s) { return view.reaches(s.state, d.state); });
        if (hit >= 0) go(hit);
      } else if (d.p) {
        ui.playing = false; window.clearTimeout(ui.timer); controls();
        inspect(ui.pkt === Number(d.p) ? null : Number(d.p));
      } else if (d.s) section(Number(d.s));
      else if (d.f) field(Number(d.f), true);
    });
    player.addEventListener('keydown', function (e) {
      var by = { ArrowRight: 1, ArrowDown: 1, ArrowLeft: -1, ArrowUp: -1 }[e.key];
      if (!by) return;
      if (e.target.closest('.pk-grid')) { e.preventDefault(); field(ui.field + by, true); }
      else if (e.target.closest('.player-controls') && (e.key === 'ArrowRight' || e.key === 'ArrowLeft')) { e.preventDefault(); go(ui.i + by); }
    });
    var width = stage.clientWidth;
    window.addEventListener('resize', function () {
      if (stage.clientWidth === width) return;
      width = stage.clientWidth;
      view.layout();
      ui.run += 1;
      settle();
    });
    var fromHash = function () {
      var h = window.location.hash.slice(1);
      var found = [0, first];
      Object.keys(cfg.sets).forEach(function (v) {
        cfg.sets[v].forEach(function (s, k) { if (prefix(v) + s.key === h) found = [k, Number(v)]; });
      });
      return found;
    };
    window.addEventListener('hashchange', function () { var h = fromHash(); if (h[0] !== ui.sc || h[1] !== ui.v) open(h[0], h[1]); });
    open.apply(null, fromHash());
  };

  var api = {
    ipNum: ipNum, hex: hex, ip6: ip6, F: F, A: A, copy: copy, toBytes: toBytes, sum16: sum16, place: place, expand: expand,
    esc: esc, text: text, line: line, between: between, cross: cross, ease: ease, start: start
  };
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
  else window.Protocol = api;
})();
