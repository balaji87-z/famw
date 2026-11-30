/* famw web interface.
   No library and no build step. Everything shown on the page is built with
   createElement and textContent, never innerHTML: the reports quote text from
   emails, logs and tokens that an attacker wrote. */

(() => {
  'use strict';

  // ------------------------------------------------------------------ theme
  // Runs before the page is drawn, so a saved choice never flashes the other.

  const THEME_KEY = 'famw-theme';
  const root = document.documentElement;

  function savedTheme() {
    try {
      const value = localStorage.getItem(THEME_KEY);
      return value === 'light' || value === 'dark' ? value : null;
    } catch {
      return null;
    }
  }

  function currentTheme() {
    return root.dataset.theme || (matchMedia('(prefers-color-scheme: light)').matches ? 'light' : 'dark');
  }

  function setTheme(theme) {
    root.dataset.theme = theme;
    try {
      localStorage.setItem(THEME_KEY, theme);
    } catch {
      /* private windows may refuse storage; the choice then lasts for this visit */
    }
  }

  if (savedTheme()) root.dataset.theme = savedTheme();

  // ---------------------------------------------------------------- helpers

  const SVG_NS = 'http://www.w3.org/2000/svg';

  function append(parent, children) {
    for (const child of children) {
      if (child === null || child === undefined || child === false) continue;
      if (Array.isArray(child)) append(parent, child);
      else parent.append(child instanceof Node ? child : document.createTextNode(String(child)));
    }
    return parent;
  }

  function applyProps(node, props) {
    for (const [key, value] of Object.entries(props || {})) {
      if (value === null || value === undefined || value === false) continue;
      if (key === 'class') node.setAttribute('class', value);
      else if (key === 'on') for (const [name, handler] of Object.entries(value)) node.addEventListener(name, handler);
      else if (key === 'data') for (const [name, item] of Object.entries(value)) node.dataset[name] = item;
      else if (key === 'css') for (const [name, item] of Object.entries(value)) node.style.setProperty(name, item);
      else if (key in node && typeof value === 'boolean') node[key] = value;
      else if (key === 'value' || key === 'checked') node[key] = value;
      else node.setAttribute(key, value === true ? '' : String(value));
    }
  }

  /** h('div.card.flat', {title: 'x'}, child, 'text', [more]) */
  function h(spec, props, ...children) {
    const [tag, ...classes] = spec.split('.');
    const node = document.createElement(tag || 'div');
    if (classes.length) node.className = classes.join(' ');
    if (props instanceof Node || typeof props === 'string' || Array.isArray(props)) {
      children.unshift(props);
      props = null;
    }
    applyProps(node, props);
    return append(node, children);
  }

  function s(tag, attrs, ...children) {
    const node = document.createElementNS(SVG_NS, tag);
    for (const [key, value] of Object.entries(attrs || {})) {
      if (value !== null && value !== undefined && value !== false) node.setAttribute(key, String(value));
    }
    return append(node, children);
  }

  function clear(node) {
    while (node.firstChild) node.removeChild(node.firstChild);
    return node;
  }

  const ICONS = {
    grid: [['rect', 4, 4, 6.5, 6.5, 1.2], ['rect', 13.5, 4, 6.5, 6.5, 1.2], ['rect', 4, 13.5, 6.5, 6.5, 1.2], ['rect', 13.5, 13.5, 6.5, 6.5, 1.2]],
    mail: [['rect', 3, 5, 18, 14, 2.2], 'M3.6 7.2l8.4 6.3 8.4-6.3'],
    pulse: ['M2.5 12h4.2l2.4-6.5 4 13 2.6-6.5h5.8'],
    target: [['circle', 12, 12, 7.5], ['circle', 12, 12, 2.6], 'M12 2v3.2M12 18.8V22M2 12h3.2M18.8 12H22'],
    box: ['M12 3l8 4.4v9.2L12 21l-8-4.4V7.4L12 3z', 'M4.2 7.5L12 12l7.8-4.5', 'M12 12v8.8'],
    shield: ['M12 3l7.5 2.9v5.7c0 4.3-2.9 8-7.5 9.4-4.6-1.4-7.5-5.1-7.5-9.4V5.9L12 3z', 'M8.7 12.2l2.3 2.3 4.3-4.7'],
    key: [['circle', 8, 15, 4.2], 'M11 12l9-9M16.2 6.8l3 3M13.6 9.4l2.4 2.4'],
    sun: [['circle', 12, 12, 4], 'M12 2.5V5M12 19v2.5M2.5 12H5M19 12h2.5M5.3 5.3l1.8 1.8M16.9 16.9l1.8 1.8M5.3 18.7l1.8-1.8M16.9 7.1l1.8-1.8'],
    moon: ['M20 14.6A8.2 8.2 0 0 1 9.4 4 8.2 8.2 0 1 0 20 14.6z'],
    copy: [['rect', 9, 9, 11, 11, 2], 'M5 15V6.2A2.2 2.2 0 0 1 7.2 4H16'],
    download: ['M12 4v11.5M7.5 11l4.5 4.5 4.5-4.5M5 20h14'],
    upload: ['M12 16V4.5M7.5 9L12 4.5 16.5 9M5 20h14'],
    arrow: ['M5 12h14M13 6l6 6-6 6'],
    out: ['M7 17L17 7M9 7h8v8'],
    check: ['M5 12.6l4.4 4.4L19 7.4'],
    x: ['M6 6l12 12M18 6L6 18'],
    alert: ['M12 4l9 15.5H3L12 4z', 'M12 10v4.5M12 17.1v.4'],
    info: [['circle', 12, 12, 9], 'M12 11v6M12 7.5v.5'],
    bulb: ['M9.2 18h5.6M10.2 21h3.6', 'M12 3a6 6 0 0 0-3.8 10.6c.6.5.9 1.2.9 1.9V16h5.8v-.5c0-.7.3-1.4.9-1.9A6 6 0 0 0 12 3z'],
    play: ['M7.5 5l11.5 7-11.5 7V5z'],
    spinner: ['M12 3a9 9 0 1 0 9 9'],
    chev: ['M9 6l6 6-6 6'],
    file: ['M7 3h7l5 5v13H7V3z', 'M14 3v5h5'],
    globe: [['circle', 12, 12, 9], 'M3 12h18', 'M12 3c2.9 3 2.9 15 0 18M12 3c-2.9 3-2.9 15 0 18'],
    laptop: [['rect', 4, 5, 16, 11, 1.6], 'M2 19.5h20'],
    eyeoff: ['M3 3l18 18', 'M10.6 6.1A9.5 9.5 0 0 1 12 6c5 0 8.5 4 9.5 6-.4.9-1.3 2.2-2.6 3.4M6.3 7.6C4.4 8.9 3.1 10.7 2.5 12c1 2 4.5 6 9.5 6 1.5 0 2.9-.4 4.1-1', 'M9.9 9.9a3 3 0 0 0 4.2 4.2'],
    clip: ['M20 11.5l-8.2 8.2a5 5 0 0 1-7-7l8.5-8.5a3.3 3.3 0 0 1 4.7 4.7l-8.5 8.5a1.7 1.7 0 0 1-2.4-2.4l7.8-7.8'],
    minus: ['M6 12h12'],
    feather: ['M20 4c-7 0-12 4-12 11v5', 'M8 15c5 0 9-2 11-6M4 20l4-4'],
  };

  function icon(name, className) {
    const svg = s('svg', {
      viewBox: '0 0 24 24', fill: 'none', stroke: 'currentColor', 'stroke-width': 1.6,
      'stroke-linecap': 'round', 'stroke-linejoin': 'round', 'aria-hidden': 'true',
      class: className || null,
    });
    for (const part of ICONS[name] || []) {
      if (typeof part === 'string') svg.append(s('path', {d: part}));
      else if (part[0] === 'circle') svg.append(s('circle', {cx: part[1], cy: part[2], r: part[3]}));
      else if (part[0] === 'rect') svg.append(s('rect', {x: part[1], y: part[2], width: part[3], height: part[4], rx: part[5] || 0}));
    }
    return svg;
  }

  const numberFormat = new Intl.NumberFormat('en-GB');
  const fmt = (value) => numberFormat.format(value);
  const plural = (count, word, many) => `${fmt(count)} ${count === 1 ? word : many || word + 's'}`;

  function bytes(size) {
    if (size < 1024) return `${size} bytes`;
    if (size < 1024 * 1024) return `${(size / 1024).toFixed(size < 10240 ? 1 : 0)} KB`;
    return `${(size / 1024 / 1024).toFixed(1)} MB`;
  }

  const MONTHS = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'];
  const two = (value) => String(value).padStart(2, '0');

  /** A moment as "24 Nov 2026, 10:14 UTC". Accepts ISO text or seconds since 1970. */
  function when(value, withSeconds) {
    const date = typeof value === 'number' ? new Date(value * 1000) : new Date(value);
    if (Number.isNaN(date.getTime())) return String(value);
    const clock = `${two(date.getUTCHours())}:${two(date.getUTCMinutes())}${withSeconds ? ':' + two(date.getUTCSeconds()) : ''}`;
    return `${date.getUTCDate()} ${MONTHS[date.getUTCMonth()]} ${date.getUTCFullYear()}, ${clock} UTC`;
  }

  function span(seconds) {
    const value = Math.abs(Math.round(seconds));
    for (const [size, name] of [[86400, 'day'], [3600, 'hour'], [60, 'minute']]) {
      if (value >= size) {
        const count = Math.floor(value / size);
        return `${fmt(count)} ${name}${count === 1 ? '' : 's'}`;
      }
    }
    return `${value} second${value === 1 ? '' : 's'}`;
  }

  function toast(message, iconName) {
    const box = document.getElementById('toasts');
    const node = h('div.toast', icon(iconName || 'check'), message);
    box.append(node);
    setTimeout(() => {
      node.classList.add('out');
      setTimeout(() => node.remove(), 240);
    }, 1900);
  }

  async function copyText(text, message) {
    try {
      await navigator.clipboard.writeText(text);
      toast(message || 'Copied');
    } catch {
      toast('Copying is blocked by the browser', 'alert');
    }
  }

  function download(filename, text, type) {
    const url = URL.createObjectURL(new Blob([text], {type: type || 'text/plain'}));
    const link = h('a', {href: url, download: filename});
    document.body.append(link);
    link.click();
    link.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  }

  async function api(path, body) {
    const options = body === undefined
      ? {}
      : {method: 'POST', headers: {'Content-Type': 'application/json'}, body: JSON.stringify(body)};
    let response;
    try {
      response = await fetch(path, options);
    } catch {
      throw new Error('The famw server is not answering. Check that it is still running in your terminal.');
    }
    let data;
    try {
      data = await response.json();
    } catch {
      throw new Error(`The server gave an answer this page could not read (${response.status}).`);
    }
    if (!response.ok) throw new Error(data && data.error ? data.error : `The request failed (${response.status}).`);
    return data;
  }

  const copyButton = (text, label) => h('button.btn.ghost.icon', {
    type: 'button', title: label || 'Copy', 'aria-label': label || 'Copy', on: {click: () => copyText(text)},
  }, icon('copy'));

  // Shared pieces of a report ------------------------------------------------

  const SEV_RANK = {malicious: 0, critical: 1, high: 2, fail: 2, medium: 3, moderate: 3, warn: 3, low: 4, info: 5, unrated: 5, pass: 6, none: 7};

  const sev = (level, label) => h('span', {class: `sev ${level}`}, label || level);

  function section(title, count, tools, ...body) {
    return h('section',
      h('div.section-head',
        h('h2.section-title', title, count === null || count === undefined ? null : h('span.count', fmt(count))),
        tools ? h('div.section-tools', tools) : null),
      body);
  }

  function findingCard(item) {
    return h('li', {class: `finding ${item.severity}`},
      sev(item.severity),
      h('div',
        h('div.finding-title', item.title),
        item.detail ? h('div.finding-detail', item.detail) : null,
        item.fix ? h('div.fix', icon('bulb'), h('span', item.fix)) : null));
  }

  const note = (text, iconName) => h('p.note', icon(iconName || 'info'), h('span', text));

  function kv(rows) {
    return h('dl.kv', rows.filter(Boolean).map(([key, value, extra]) =>
      h('div.kv-row', h('dt.kv-key', key), h('dd.kv-val', value, extra ? h('span.kv-note', extra) : null))));
  }

  function rise(nodes) {
    nodes.filter(Boolean).forEach((node, index) => {
      node.classList.add('rise');
      node.style.setProperty('--i', String(index));
    });
    return nodes.filter(Boolean);
  }

  /** Runs after the node is on the page, so a transition has a start to move from. */
  const afterPaint = (work) => requestAnimationFrame(() => requestAnimationFrame(work));

  // ------------------------------------------------------------- phishing

  function sealRing(mark) {
    const marks = {
      check: 'M21 33.5l7.2 7.2L43.5 25',
      cross: 'M24 24l16 16M40 24L24 40',
      dash: 'M23 32h18',
      query: 'M26 26a6 6 0 1 1 8.6 5.4c-1.7.9-2.6 1.9-2.6 3.6M32 41v.5',
    };
    return s('svg', {class: 'seal-ring', viewBox: '0 0 64 64', 'aria-hidden': 'true'},
      s('circle', {class: 'outer', cx: 32, cy: 32, r: 29.5}),
      s('circle', {class: 'inner', cx: 32, cy: 32, r: 22.5}),
      s('path', {class: 'mark', d: marks[mark]}));
  }

  function authSeal(name, result) {
    const value = (result || '').toLowerCase();
    let kind = 'none';
    let mark = 'dash';
    if (value === 'pass') [kind, mark] = ['pass', 'check'];
    else if (value === 'fail' || value === 'permerror') [kind, mark] = ['fail', 'cross'];
    else if (value && value !== 'none') [kind, mark] = ['soft', 'query'];
    return h('div', {class: `seal ${kind}`},
      sealRing(mark),
      h('div.seal-name', name),
      h('div.seal-result', result || 'not recorded'));
  }

  function dial(score, level) {
    const length = Math.PI * 100;
    const ticks = [];
    for (let value = 0; value <= 100; value += 5) {
      const angle = Math.PI - (value / 100) * Math.PI;
      const major = value % 25 === 0;
      const inner = major ? 113 : 116;
      ticks.push(s('line', {
        class: major ? 'dial-tick major' : 'dial-tick',
        x1: 130 + Math.cos(angle) * inner, y1: 130 - Math.sin(angle) * inner,
        x2: 130 + Math.cos(angle) * 121, y2: 130 - Math.sin(angle) * 121,
      }));
    }
    const labels = [[0, 2, 148], [25, 30, 46], [50, 130, 8], [75, 230, 46], [100, 258, 148]].map(([value, x, y]) =>
      s('text', {class: 'dial-scale', x, y, 'text-anchor': value === 0 ? 'start' : value === 100 ? 'end' : 'middle'}, String(value)));
    const arc = s('path', {
      class: 'dial-arc', d: 'M30 130 A100 100 0 0 1 230 130',
      stroke: `var(--${level})`, 'stroke-dasharray': length, 'stroke-dashoffset': length,
    });
    const needle = s('line', {class: 'dial-needle', x1: 130, y1: 130, x2: 48, y2: 130});
    afterPaint(() => {
      arc.setAttribute('stroke-dashoffset', String(length * (1 - score / 100)));
      needle.style.transform = `rotate(${(score / 100) * 180}deg)`;
    });
    return s('svg', {class: 'dial', viewBox: '0 0 260 152', role: 'img', 'aria-label': `Score ${score} out of 100`},
      s('path', {class: 'dial-track', d: 'M30 130 A100 100 0 0 1 230 130'}),
      arc, ticks, labels, needle,
      s('circle', {class: 'dial-hub', cx: 130, cy: 130, r: 6}));
  }

  function renderPhish(data) {
    const level = data.score >= 60 ? 'high' : data.score >= 25 ? 'medium' : 'pass';
    const verdictText = data.verdict.charAt(0).toUpperCase() + data.verdict.slice(1);
    const auth = data.authentication || {};

    const top = h('div.verdict',
      h('div.card.dial-card',
        dial(data.score, level),
        h('div.dial-score', String(data.score), h('small', '/100')),
        h('div', {class: `verdict-word c-${level}`}, verdictText),
        h('div.verdict-sub', `${plural(data.findings.length, 'finding')} · ${plural(data.links.length, 'link')} · ${plural(data.attachments.length, 'attachment')}`)),
      h('div.card',
        h('div.section-head', h('h2.section-title', 'Sender checks')),
        h('div.seals', authSeal('SPF', auth.spf), authSeal('DKIM', auth.dkim), authSeal('DMARC', auth.dmarc)),
        h('p.seal-by', auth.checked_by
          ? ['Recorded by ', h('span.mono', auth.checked_by), '. These are what the receiving mail server wrote when the message arrived.']
          : 'The message carries no record of sender checks, so nothing vouches for where it came from.')));

    const envelope = section('Envelope', null, null,
      h('div.card.letter', kv(Object.entries(data.headers).map(([key, value]) => [key, h('span.mono', value)]))));

    const findings = section('Findings', data.findings.length, null,
      data.findings.length
        ? h('ul.findings', data.findings.map(findingCard))
        : note('None of the checks fired. That is not proof the message is safe.'));

    const links = section('Links', data.links.length, null,
      data.links.length
        ? data.links.map((link) => h('div.linkcard',
          h('div.link-route',
            link.text && link.text !== link.url ? [h('span.eyebrow', 'Shown as'), h('span.link-shown', `“${link.text}”`)] : null,
            h('span.eyebrow', 'Goes to'), h('span.link-url', link.url)),
          link.notes.length ? h('div.link-notes', link.notes.map((text) => h('div.link-note', icon('alert'), h('span', text)))) : null))
        : note('No links in this message.'));

    const attachments = section('Attachments', data.attachments.length, null,
      data.attachments.length
        ? h('div.files', data.attachments.map((file) => h('div.file',
          icon('clip'), h('div.file-name', file.filename), h('div.file-meta', `${file.content_type} · ${bytes(file.size)}`))))
        : note('No attachments.'));

    return rise([
      top, envelope, findings, links, attachments,
      note('This reads the saved message only. It never opens a link or an attachment, and it cannot see whether a linked page is live.', 'eyeoff'),
    ]);
  }

  // ----------------------------------------------------------------- logs

  function timelineChart(timeline) {
    const width = 640;
    const height = 176;
    const top = 10;
    const base = 144;
    const count = timeline.normal.length;
    const peak = Math.max(1, ...timeline.normal.map((value, index) => value + timeline.attack[index]));
    const slot = width / count;
    const bar = Math.max(2, slot - 3.5);
    const scale = (value) => (value / peak) * (base - top);

    const grid = [0.25, 0.5, 0.75, 1].map((part) => s('line', {class: 'tl-grid', x1: 0, x2: width, y1: base - (base - top) * part, y2: base - (base - top) * part}));
    const columns = timeline.normal.map((normal, index) => {
      const attack = timeline.attack[index];
      const x = index * slot + (slot - bar) / 2;
      const normalHeight = scale(normal);
      const attackHeight = scale(attack);
      const label = `${when(timeline.labels[index])}: ${plural(normal + attack, 'request')}${attack ? `, ${fmt(attack)} from flagged addresses` : ''}`;
      return s('g', {class: 'tl-col'},
        s('title', null, label),
        s('rect', {class: 'tl-hit', x: index * slot, y: top, width: slot, height: base - top}),
        normal ? s('rect', {class: 'tl-normal', x, y: base - normalHeight, width: bar, height: normalHeight, rx: 1.5}) : null,
        attack ? s('rect', {class: 'tl-attack', x, y: base - normalHeight - attackHeight, width: bar, height: attackHeight, rx: 1.5}) : null);
    });
    return s('svg', {class: 'timeline', viewBox: `0 0 ${width} ${height}`, role: 'img', 'aria-label': 'Requests over time, flagged addresses in red'},
      grid,
      s('line', {class: 'tl-grid', x1: 0, x2: width, y1: base, y2: base}),
      columns,
      s('text', {class: 'tl-axis', x: 0, y: height - 8}, when(timeline.start)),
      s('text', {class: 'tl-axis', x: width, y: height - 8, 'text-anchor': 'end'}, when(timeline.end)),
      s('text', {class: 'tl-axis', x: width, y: top + 9, 'text-anchor': 'end'}, `peak ${fmt(peak)}`));
  }

  function renderLogs(data) {
    const high = data.attackers.filter((client) => client.severity === 'high').length;
    const flaggedRequests = data.attackers.reduce((sum, client) => sum + client.requests, 0);

    const stats = h('div.stats',
      h('div.stat', h('div.stat-num', fmt(data.requests)), h('div.eyebrow', 'Requests'),
        data.unreadable_lines ? h('div.stat-sub', `${plural(data.unreadable_lines, 'line')} unreadable`) : null),
      h('div.stat', h('div.stat-num', fmt(data.clients)), h('div.eyebrow', 'Addresses')),
      h('div.stat', h('div', {class: `stat-num ${data.attackers.length ? 'c-high' : 'c-pass'}`}, fmt(data.attackers.length)),
        h('div.eyebrow', 'Flagged'),
        h('div.stat-sub', [high ? `${high} high` : null, data.requests ? `${Math.round((flaggedRequests / data.requests) * 100)}% of traffic` : null].filter(Boolean).join(' · '))),
      h('div.stat', h('div.stat-num', data.first_seen && data.last_seen
        ? span((new Date(data.last_seen) - new Date(data.first_seen)) / 1000).replace(/ (\w+)$/, (_, unit) => unit.charAt(0))
        : 'n/a'), h('div.eyebrow', 'Period'),
        data.first_seen ? h('div.stat-sub', when(data.first_seen).replace(' UTC', '')) : null));

    const timeline = data.timeline
      ? section('Traffic over time', null, null,
        h('div.card.timeline-card',
          timelineChart(data.timeline),
          h('div.timeline-foot',
            h('div.legend',
              h('span.legend-item', h('i.swatch'), 'Other traffic'),
              h('span.legend-item', h('i.swatch.attack'), 'Flagged addresses')),
            h('span.hint', `Each bar is ${span(data.timeline.bucket_seconds)}. Hover a bar for its count.`))))
      : null;

    const dossiers = data.attackers.map((client, index) => h('details.dossier', {open: index < 2},
      h('summary',
        sev(client.severity),
        h('div', h('div.dossier-ip', client.ip),
          h('div.dossier-tags', client.findings.map((finding) => finding.title).join(' · '))),
        h('div.dossier-req', h('b', fmt(client.requests)), 'requests'),
        icon('chev', 'chev')),
      h('div.dossier-body',
        h('div.dossier-meta',
          client.first_seen ? h('span', 'First seen ', h('b', when(client.first_seen, true))) : null,
          client.last_seen ? h('span', 'Last seen ', h('b', when(client.last_seen, true))) : null,
          client.agents.length ? h('span', 'Browser string ', h('b.mono', client.agents[0] || '(none)')) : null),
        client.findings.map((finding) => h('div.act',
          h('div.act-head', sev(finding.severity), h('span.act-title', finding.title), h('span.act-count', `× ${fmt(finding.count)}`)),
          h('div.act-summary', finding.summary),
          finding.notes.length ? h('ul.act-notes', finding.notes.map((text) => h('li', text))) : null,
          finding.examples.length ? h('pre.pre', finding.examples.join('\n')) : null)))));

    const attackers = section('Flagged addresses', data.attackers.length,
      data.attackers.length > 2 ? h('button.btn.ghost', {type: 'button', on: {click: (event) => {
        const all = event.currentTarget.closest('section').querySelectorAll('details');
        const open = [...all].some((item) => !item.open);
        all.forEach((item) => { item.open = open; });
      }}}, 'Open or close all') : null,
      data.attackers.length ? dossiers : h('div.clean', icon('shield'), h('div',
        h('h2', 'No attack activity recognised'),
        h('p', `${fmt(data.requests)} requests from ${fmt(data.clients)} addresses matched none of the patterns.`))));

    return rise([
      stats, timeline, attackers,
      note('A log only records the request line. Attacks sent in a form body are invisible here, and a success answer is a lead to check, not proof an attack worked.'),
    ]);
  }

  // ------------------------------------------------------------------ ioc

  function renderIoc(data, view) {
    if (!data.total) {
      return rise([h('div.empty', h('div.empty-title', 'No indicators found'),
        h('p.empty-text', 'Nothing in that text looks like an address, a domain, a link, a hash or a CVE number. Private addresses are left out unless you switch them on.'))]);
    }
    const state = {defang: Boolean(view.options.defang), filter: ''};
    const shown = (item) => (state.defang ? item.defanged : item.value);
    const types = Object.keys(data.counts).filter((type) => data.counts[type] > 0);
    const visible = () => data.indicators.filter((item) => !state.filter || item.value.toLowerCase().includes(state.filter));
    // One shade per kind, lightest first, so the bar and its key can be matched by eye.
    const tone = Object.fromEntries(types.map((type, index) => [type, Math.round(100 - index * (74 / Math.max(types.length - 1, 1)))]));

    const groups = h('div', {class: 'result'});

    function drawGroups() {
      clear(groups);
      const items = visible();
      if (!items.length) {
        groups.append(note(`Nothing matches “${state.filter}”.`));
        return;
      }
      for (const type of types) {
        const rows = items.filter((item) => item.type === type);
        if (!rows.length) continue;
        groups.append(h('section.ioc-group', {id: `ioc-${type}`},
          h('div.section-head',
            h('h3.section-title', data.titles[type], h('span.count', fmt(rows.length))),
            h('div.section-tools', h('button.btn.ghost', {type: 'button', on: {click: () => copyText(rows.map(shown).join('\n'), `Copied ${plural(rows.length, 'value')}`)}}, icon('copy'), 'Copy list'))),
          h('div.ioc-list', rows.map((item) => h('div.ioc-row',
            h('span.ioc-value', shown(item)),
            item.count > 1 ? h('span.ioc-meta', `× ${fmt(item.count)}`) : h('span'),
            h('span.ioc-meta.line', `line ${fmt(item.first_line)}`),
            copyButton(shown(item), 'Copy value'))))));
      }
    }

    const asCsv = () => ['type,value,count,first_line']
      .concat(visible().map((item) => [item.type, `"${shown(item).replace(/"/g, '""')}"`, item.count, item.first_line].join(',')))
      .join('\n');

    const bar = h('div.ioc-bar', {role: 'group', 'aria-label': 'Indicators by type'}, types.map((type) => h('button', {
      class: tone[type] < 55 ? 'ioc-seg dim' : 'ioc-seg',
      type: 'button', title: `${data.titles[type]}: ${data.counts[type]}`, 'aria-label': `${data.titles[type]}: ${data.counts[type]}`,
      css: {'flex-grow': String(data.counts[type]), '--tone': `${tone[type]}%`},
      on: {click: () => { const target = document.getElementById(`ioc-${type}`); if (target) target.scrollIntoView({behavior: 'smooth', block: 'start'}); }},
    }, data.counts[type] / data.total > 0.07 ? String(data.counts[type]) : '')));

    const summary = h('div.card',
      h('div.section-head',
        h('h2.section-title', plural(data.total, 'indicator'), h('span.count', `${types.length} kinds`))),
      bar,
      h('div.legend', {css: {'margin-top': '12px'}}, types.map((type) => h('span.legend-item', h('i.swatch.tone', {css: {'--tone': `${tone[type]}%`}}), h('b', fmt(data.counts[type])), data.titles[type]))));

    const tools = h('div.ioc-tools',
      h('input.input', {type: 'search', placeholder: 'Filter values…', 'aria-label': 'Filter values', on: {input: (event) => { state.filter = event.target.value.trim().toLowerCase(); drawGroups(); }}}),
      h('label.switch', h('span', 'Defang'),
        h('input', {type: 'checkbox', checked: state.defang, on: {change: (event) => { state.defang = event.target.checked; drawGroups(); }}}), h('span.track')),
      h('button.btn', {type: 'button', on: {click: () => copyText(visible().map(shown).join('\n'), 'Copied every value')}}, icon('copy'), 'Copy all'),
      h('button.btn', {type: 'button', on: {click: () => download('indicators.csv', asCsv(), 'text/csv')}}, icon('download'), 'CSV'),
      h('button.btn', {type: 'button', on: {click: () => download('indicators.json', JSON.stringify(visible().map((item) => ({...item, value: shown(item), defanged: undefined})), null, 2), 'application/json')}}, icon('download'), 'JSON'));

    drawGroups();
    return rise([summary, tools, groups,
      note('Matching is by shape. A version number can look like an address and a file name can look like a domain, so read the list before you block anything.')]);
  }

  // ----------------------------------------------------------------- deps

  const DEP_LEVELS = ['malicious', 'critical', 'high', 'moderate', 'low', 'unrated'];

  function safeLink(url, text) {
    return /^https:\/\//i.test(url || '')
      ? h('a', {href: url, target: '_blank', rel: 'noopener noreferrer'}, text)
      : h('span', text);
  }

  function advisoryRow(advisory) {
    const level = advisory.severity === 'critical' || advisory.severity === 'malicious' || advisory.severity === 'high' ? 'high'
      : advisory.severity === 'moderate' ? 'medium' : advisory.severity === 'low' ? 'low' : '';
    const meter = h('div', {class: `meter ${level}`}, h('i'));
    if (advisory.score !== null) afterPaint(() => meter.firstChild.style.setProperty('width', `${advisory.score * 10}%`));
    return h('div.adv',
      sev(advisory.severity),
      h('div',
        h('div.adv-id', safeLink(advisory.url, advisory.id)),
        h('div.adv-sum', advisory.summary || 'No summary given.'),
        advisory.aliases.length ? h('div.adv-alias', advisory.aliases.join(' · ')) : null),
      h('div.adv-score',
        advisory.score !== null ? [h('b', advisory.score.toFixed(1)), meter] : h('b.faint', '–'),
        h('small', advisory.fixed_in ? `fixed in ${advisory.fixed_in}` : 'no fixed version')));
  }

  function packageCard(finding) {
    const pkg = finding.package;
    const limit = 4;
    const list = h('div.advs', finding.advisories.slice(0, limit).map(advisoryRow));
    if (finding.advisories.length > limit) {
      const more = h('div.adv', h('span'), h('button.btn.ghost', {type: 'button', on: {click: () => {
        more.remove();
        list.append(...finding.advisories.slice(limit).map(advisoryRow));
      }}}, `Show ${finding.advisories.length - limit} more`), h('span'));
      list.append(more);
    }
    let upgrade;
    if (finding.upgrade_to) {
      upgrade = h('div.upgrade', {title: 'The lowest version that fixes every advisory listed'},
        h('span', pkg.version), icon('arrow'), h('span.to', finding.upgrade_to));
    } else {
      upgrade = h('div.upgrade.none', finding.severity === 'malicious' ? 'remove it' : 'no fixed version');
    }
    return h('article', {class: `pkg ${finding.severity === 'malicious' ? 'malicious' : ''}`},
      finding.severity === 'malicious' ? h('div.hazard') : null,
      h('div.pkg-head',
        h('div',
          h('div.pkg-name', pkg.name, h('span', ` @ ${pkg.version}`)),
          h('div.pkg-tags',
            sev(finding.severity),
            h('span.tag', plural(finding.advisories.length, 'advisory', 'advisories')),
            pkg.direct === true ? h('span.tag', 'direct') : pkg.direct === false ? h('span.tag', 'pulled in by another package') : null,
            pkg.dev ? h('span.tag', 'dev only') : null,
            finding.upgrade_has_problems ? h('span.tag', `${finding.upgrade_to} still has ${plural(finding.upgrade_has_problems, 'advisory', 'advisories')}`) : null)),
        upgrade),
      list);
  }

  function renderDeps(data) {
    const total = DEP_LEVELS.reduce((sum, level) => sum + data.counts[level], 0);
    const strip = h('div.strip', DEP_LEVELS.filter((level) => data.counts[level]).map((level) =>
      h('i', {class: level, title: `${level}: ${data.counts[level]}`, css: {'flex-grow': String(data.counts[level])}})));

    const summary = h('div', {css: {display: 'grid', gap: '14px'}},
      h('div.stats',
        h('div.stat', h('div.stat-num', fmt(data.packages)), h('div.eyebrow', 'Packages checked'), h('div.stat-sub', `${data.format || data.ecosystem} · ${data.file}`)),
        h('div.stat', h('div', {class: `stat-num ${data.findings.length ? 'c-high' : 'c-pass'}`}, fmt(data.findings.length)), h('div.eyebrow', 'Affected')),
        h('div.stat', h('div.stat-num', fmt(total)), h('div.eyebrow', 'Advisories'))),
      total ? h('div.card',
        h('div.section-head', h('h2.section-title', 'By severity')),
        strip,
        h('div.legend', {css: {'margin-top': '12px'}}, DEP_LEVELS.filter((level) => data.counts[level]).map((level) =>
          h('span.legend-item', sev(level), h('b', fmt(data.counts[level])))))) : null);

    const body = data.findings.length
      ? section('Affected packages', data.findings.length, null, data.findings.map(packageCard))
      : h('div.clean', icon('shield'), h('div',
        h('h2', 'No known advisories'),
        h('p', `None of the ${fmt(data.packages)} pinned versions appear in the OSV database today.`)));

    const skipped = data.skipped.length
      ? section('Not checked', data.skipped.length, null, h('ul.act-notes', data.skipped.map((text) => h('li', text))))
      : null;

    const notes = (data.notes || []).map((text) => note(text, 'alert'));

    return rise([summary, body, skipped, ...notes,
      note('Versions are matched against osv.dev. A package with no advisory is not proven safe, and an advisory does not mean your code reaches the vulnerable part.', 'globe')]);
  }

  // -------------------------------------------------------------- headers

  function gradeRing(grade, score) {
    const level = grade === 'A' ? 'pass' : grade === 'B' ? 'low' : grade === 'C' ? 'medium' : 'high';
    const radius = 84;
    const length = 2 * Math.PI * radius;
    const arc = s('circle', {class: 'ring-arc', cx: 100, cy: 100, r: radius, stroke: `var(--${level})`, 'stroke-dasharray': length, 'stroke-dashoffset': length});
    afterPaint(() => arc.setAttribute('stroke-dashoffset', String(length * (1 - score / 100))));
    const ticks = [];
    for (let index = 0; index < 40; index += 1) {
      const angle = (index / 40) * Math.PI * 2;
      ticks.push(s('line', {class: 'ring-tick', x1: 100 + Math.cos(angle) * 96, y1: 100 + Math.sin(angle) * 96, x2: 100 + Math.cos(angle) * 99, y2: 100 + Math.sin(angle) * 99}));
    }
    return s('svg', {class: 'ring', viewBox: '0 0 200 200', role: 'img', 'aria-label': `Grade ${grade}, ${score} out of 100`},
      ticks,
      s('circle', {class: 'ring-track', cx: 100, cy: 100, r: radius}),
      arc,
      s('text', {class: 'ring-grade', x: 100, y: 124, 'text-anchor': 'middle'}, grade),
      s('text', {class: 'ring-score', x: 100, y: 150, 'text-anchor': 'middle'}, `${score} / 100`));
  }

  function fixBlock(text) {
    const match = text.match(/ {2}([A-Za-z][A-Za-z-]+: .+?)(?: {2}|$)/);
    if (!match) return h('div.fix', icon('bulb'), h('span', text.charAt(0).toUpperCase() + text.slice(1)));
    const before = text.slice(0, match.index).trim();
    const after = text.slice(match.index + match[0].length).trim();
    return h('div',
      h('div.fix', icon('bulb'), h('span', before ? before.charAt(0).toUpperCase() + before.slice(1) : 'Add', ' this header',
        after ? `${after.startsWith('(') ? ' ' : ', '}${after}` : '', ':')),
      h('div.fix-code', h('pre.pre', match[1]), copyButton(match[1], 'Copy header')));
  }

  function renderHeaders(data) {
    const lost = data.checks.filter((check) => check.points_lost > 0);
    const lostTotal = lost.reduce((sum, check) => sum + check.points_lost, 0);
    const glyph = {pass: 'check', fail: 'x', warn: 'alert', info: 'info'};

    const hops = data.hops.map((hop) => h('div.hop', h('i.hop-dot'), h('div.hop-url', hop.url), h('div.hop-status', String(hop.status))))
      .concat(h('div.hop.final', h('i.hop-dot'), h('div.hop-url', data.url), h('div.hop-status', String(data.status))));

    const tls = data.tls;
    const tlsRows = tls ? [
      ['Protocol', h('span.mono', tls.version || 'unknown')],
      ['Certificate', tls.trusted ? h('span.c-pass', 'trusted by browsers') : h('span.c-high', tls.error || 'not trusted')],
      tls.expires ? ['Expires', h('span.mono', tls.expires), tls.days_left !== null ? `${plural(tls.days_left, 'day')} left` : null] : null,
    ] : [['HTTPS', h('span.c-high', 'not used: the page was served over plain HTTP')]];

    const top = h('div.grade',
      h('div.card.ring-card', gradeRing(data.grade, data.score)),
      h('div.card',
        h('div.section-head', h('h2.section-title', 'Route')),
        h('div.hops', hops),
        data.status >= 400 ? h('p.hint', {css: {'margin-top': '10px'}}, `The server answered ${data.status}, so these are the headers of an error page.`) : null,
        h('div', {css: {'margin-top': '16px', 'padding-top': '14px', 'border-top': '1px solid var(--line)'}}, kv(tlsRows))));

    const deduct = h('div.card',
      h('div.section-head', h('h2.section-title', 'Where the points went'), h('span.mono.faint', `100 − ${lostTotal} = ${data.score}`)),
      h('div.deduct',
        h('i.kept', {css: {'flex-grow': String(Math.max(data.score, 0.5))}, title: `${data.score} points kept`}),
        lost.map((check) => h('i', {class: `lost-${check.status}`, css: {'flex-grow': String(Math.min(check.points_lost, 100))}, title: `${check.title}: −${check.points_lost}`}))),
      h('div.deduct-legend', h('span', 'kept'), h('span', lost.length ? `${plural(lost.length, 'check')} cost points` : 'nothing lost')));

    const checks = section('Checks', data.checks.length, null,
      h('ul.findings', data.checks.map((check) => h('li', {class: `finding check ${check.status}`},
        icon(glyph[check.status] || 'info', 'glyph'),
        h('div',
          h('div.finding-title', check.title),
          h('div.finding-detail', check.detail.charAt(0).toUpperCase() + check.detail.slice(1)),
          check.fix ? fixBlock(check.fix) : null),
        check.points_lost ? h('span.lost', `−${check.points_lost}`) : h('span')))));

    return rise([top, deduct, checks,
      note('Headers show what the server asks the browser to enforce on this one address. A perfect grade does not mean the application behind it has no vulnerabilities.')]);
  }

  // ------------------------------------------------------------------ jwt

  const CLAIM_NOTES = {
    iss: 'who issued it', sub: 'who it is about', aud: 'who it is for', exp: 'expires',
    nbf: 'not valid before', iat: 'issued', jti: 'token id', alg: 'how it is signed',
    typ: 'kind of token', kid: 'which key signed it',
  };
  const TIME_CLAIMS = new Set(['exp', 'iat', 'nbf', 'auth_time', 'updated_at']);

  function claimRows(data) {
    return Object.entries(data).map(([key, value]) => {
      const isTime = TIME_CLAIMS.has(key) && typeof value === 'number';
      const text = typeof value === 'string' ? value : JSON.stringify(value);
      const noteText = [isTime ? when(value, true) : null, CLAIM_NOTES[key] || null].filter(Boolean).join(' · ');
      return [key, h('span.mono', text), noteText || null];
    });
  }

  function signatureSeal(data) {
    const algorithm = data.algorithm || '';
    const unsigned = algorithm.toLowerCase() === 'none' || data.signature_bytes === 0;
    let level = 'info';
    let mark = 'query';
    let title;
    let body;
    if (unsigned) {
      [level, mark, title] = ['high', 'cross', 'Not signed'];
      body = 'Nothing protects the payload. A server that accepts this token will accept any change to it.';
    } else if (data.secret_found !== null) {
      [level, mark, title] = ['high', 'cross', 'Signing secret recovered'];
      body = [`Found by trying ${plural(data.tried, 'secret')}. Anyone can now mint tokens this server will trust.`, h('br'), h('span.secret', data.secret_found)];
    } else if (data.signature_verified === true) {
      [level, mark, title] = ['pass', 'check', 'Signature matches your secret'];
      body = 'The token was signed with the secret you supplied and has not been changed since.';
    } else if (data.signature_verified === false) {
      [level, mark, title] = ['medium', 'cross', 'Signature does not match your secret'];
      body = 'Either a different key signed it, or part of the token was changed afterwards.';
    } else if (/^(RS|PS|ES|Ed)/.test(algorithm)) {
      title = `${algorithm} signature not checked`;
      body = 'Checking it needs the issuer\'s public key and a cryptography library, which famw does not use.';
    } else if (/^HS(256|384|512)$/.test(algorithm)) {
      [mark, title] = ['dash', 'Secret not guessed'];
      body = data.tried
        ? `None of the ${plural(data.tried, 'secret')} tried signs this token. That does not prove the secret is strong.`
        : 'Guessing was switched off, so the secret was not tested.';
    } else {
      title = 'Signature not checked';
      body = `This tool does not recognise the algorithm “${algorithm || 'none stated'}”.`;
    }
    return h('div', {class: `sigseal ${level}`}, sealRing(mark), h('div', h('h2', title), h('p', body)));
  }

  function lifetime(payload) {
    const {iat, exp, nbf} = payload;
    const now = Date.now() / 1000;
    if (typeof exp !== 'number') return null;
    if (typeof iat !== 'number' || exp <= iat) {
      return h('div.card', h('div.section-head', h('h2.section-title', 'Lifetime')),
        kv([['Expires', h('span.mono', when(exp, true)), exp <= now ? `${span(now - exp)} ago` : `in ${span(exp - now)}`]]));
    }
    const expired = now >= exp;
    const part = Math.min(Math.max((now - iat) / (exp - iat), 0), 1);
    const fill = h('i.life-fill');
    const marker = h('i', {class: `life-now${part > 0.88 ? ' at-end' : part < 0.12 ? ' at-start' : ''}`},
      h('span', expired ? 'EXPIRED' : now < iat ? 'NOT YET' : 'NOW'));
    marker.style.setProperty('left', '0%');
    afterPaint(() => {
      fill.style.setProperty('width', `${part * 100}%`);
      marker.style.setProperty('left', `${part * 100}%`);
    });
    return h('div.card',
      h('div.section-head',
        h('h2.section-title', 'Lifetime'),
        h('span.mono.faint', `valid for ${span(exp - iat)}`)),
      h('div', {class: `life ${expired ? 'expired' : ''}`}, h('div.life-bar', fill, marker)),
      h('div.life-ends',
        h('div', 'Issued', h('b', when(iat, true))),
        typeof nbf === 'number' && nbf !== iat ? h('div', 'Not before', h('b', when(nbf, true))) : null,
        h('div', expired ? `Expired ${span(now - exp)} ago` : `Expires in ${span(exp - now)}`, h('b', when(exp, true)))));
  }

  function renderJwt(data) {
    const parts = data.parts;
    const anatomy = h('div.card',
      h('div.section-head', h('h2.section-title', 'Anatomy'),
        h('div.section-tools', sev(data.worst_severity === 'none' ? 'pass' : data.worst_severity, data.worst_severity === 'none' ? 'nothing found' : `worst: ${data.worst_severity}`))),
      h('div.token',
        h('span.seg-a', parts.header), h('span.dot', '.'),
        h('span.seg-b', parts.payload), h('span.dot', '.'),
        parts.signature ? h('span.seg-c', parts.signature) : h('span.none', '(no signature)')),
      h('div.token-legend',
        h('span.legend-item', h('i.swatch.a'), `Header · ${bytes(parts.header.length)}`),
        h('span.legend-item', h('i.swatch.b'), `Payload · ${bytes(parts.payload.length)}`),
        h('span.legend-item', h('i.swatch.c'), `Signature · ${plural(data.signature_bytes, 'byte')} decoded`)));

    const claims = h('div.split-2',
      h('div.card.claims.a', h('div.section-head', h('h2.section-title', 'Header')), kv(claimRows(data.header))),
      h('div.card.claims.b', h('div.section-head', h('h2.section-title', 'Payload')),
        Object.keys(data.payload).length ? kv(claimRows(data.payload)) : h('p.hint', 'The payload is empty.')));

    const findings = section('Findings', data.findings.length, null,
      data.findings.length ? h('ul.findings', data.findings.map(findingCard))
        : h('div.clean', icon('shield'), h('div', h('h2', 'Nothing wrong with the token itself'),
          h('p', 'It names an issuer and an audience, expires, and carries an id.'))));

    return rise([anatomy, signatureSeal(data), lifetime(data.payload), claims, findings,
      note('This reads the token only. It cannot tell you whether the service that issued it checks the signature, the expiry or the audience. Test that against the service.', 'eyeoff')]);
  }

  // ------------------------------------------------------------ line art

  function art(name) {
    const svg = s('svg', {class: 'empty-art', viewBox: '0 0 168 120', fill: 'none', stroke: 'currentColor', 'stroke-width': 1.3, 'stroke-linecap': 'round', 'stroke-linejoin': 'round', 'aria-hidden': 'true'});
    const p = (d, className) => s('path', {d, class: className || null});
    const drawings = {
      phish: () => [
        s('rect', {x: 30, y: 30, width: 108, height: 68, rx: 7}), p('M32 35l52 37 52-37'),
        p('M118 12v20c0 7-5 12-12 12', 'hl'), p('M102 40l4 4 5-3', 'hl'), s('circle', {cx: 118, cy: 10, r: 2.5, class: 'hl'}),
      ],
      logs: () => [
        p('M22 26h82M22 42h124M22 74h60M22 90h104'),
        p('M22 58h20l7-14 10 28 8-14h79', 'hl'),
        s('circle', {cx: 12, cy: 26, r: 1.6}), s('circle', {cx: 12, cy: 42, r: 1.6}), s('circle', {cx: 12, cy: 58, r: 1.6, class: 'hl'}),
        s('circle', {cx: 12, cy: 74, r: 1.6}), s('circle', {cx: 12, cy: 90, r: 1.6}),
      ],
      ioc: () => [
        p('M20 30h38M66 30h20M20 46h16M44 46h52M20 62h30M20 78h60M88 78h22M20 94h44'),
        s('circle', {cx: 118, cy: 54, r: 24, class: 'hl'}), s('circle', {cx: 118, cy: 54, r: 7, class: 'hl'}),
        p('M118 22v10M118 76v10M86 54h10M140 54h10', 'hl'),
      ],
      deps: () => [
        s('rect', {x: 64, y: 12, width: 40, height: 26, rx: 4}),
        s('rect', {x: 16, y: 74, width: 40, height: 26, rx: 4}), s('rect', {x: 64, y: 74, width: 40, height: 26, rx: 4, class: 'hl'}),
        s('rect', {x: 112, y: 74, width: 40, height: 26, rx: 4}),
        p('M84 38v16M36 74V54h96v20M84 54v20'), p('M77 87l5 5 9-10', 'hl'),
      ],
      headers: () => [
        s('rect', {x: 18, y: 16, width: 132, height: 90, rx: 8}), p('M18 36h132'),
        s('circle', {cx: 30, cy: 26, r: 2}), s('circle', {cx: 40, cy: 26, r: 2}), s('circle', {cx: 50, cy: 26, r: 2}),
        p('M84 48l22 8v14c0 12-8 20-22 25-14-5-22-13-22-25V56l22-8z', 'hl'), p('M75 71l6 6 12-13', 'hl'),
      ],
      jwt: () => [
        s('rect', {x: 12, y: 38, width: 40, height: 16, rx: 8, class: 'hl'}), s('circle', {cx: 59, cy: 46, r: 1.6}),
        s('rect', {x: 66, y: 38, width: 62, height: 16, rx: 8}), s('circle', {cx: 135, cy: 46, r: 1.6}),
        s('rect', {x: 142, y: 38, width: 16, height: 16, rx: 8}),
        s('rect', {x: 12, y: 66, width: 96, height: 16, rx: 8}),
        p('M32 30v-8M97 30v-8M150 30v-8M22 22h20M76 22h42M144 22h12'),
      ],
    };
    return append(svg, drawings[name]());
  }

  function vignette(name) {
    const svg = s('svg', {viewBox: '0 0 250 104', 'aria-hidden': 'true'});
    const drawings = {
      phish: () => {
        const ticks = [];
        for (let value = 0; value <= 20; value += 1) {
          const angle = Math.PI - (value / 20) * Math.PI;
          ticks.push(s('line', {class: 'v-line', x1: 125 + Math.cos(angle) * 82, y1: 96 - Math.sin(angle) * 82, x2: 125 + Math.cos(angle) * 87, y2: 96 - Math.sin(angle) * 87}));
        }
        return [ticks,
          s('path', {class: 's-track', d: 'M53 96 A72 72 0 0 1 197 96'}),
          s('path', {class: 's-high', d: 'M53 96 A72 72 0 0 1 197 96', 'stroke-dasharray': '181 227'}),
          s('line', {class: 'v-strong', x1: 125, y1: 96, x2: 171, y2: 62}),
          s('circle', {cx: 125, cy: 96, r: 4, class: 'v-fill'})];
      },
      logs: () => {
        const normal = [8, 12, 9, 14, 18, 15, 22, 26, 20, 24, 30, 28, 22, 26, 31, 24, 19, 22, 17, 14, 12, 16, 10, 8];
        const attack = {6: 34, 7: 20, 13: 46, 14: 12, 19: 26};
        return normal.map((value, index) => {
          const x = 11 + index * 9.6;
          return [
            s('rect', {class: 'v-dim', x, y: 96 - value, width: 6, height: value, rx: 1.5}),
            attack[index] ? s('rect', {class: 'v-high', x, y: 96 - value - attack[index], width: 6, height: attack[index], rx: 1.5}) : null,
          ];
        });
      },
      ioc: () => {
        const rows = [[34, 58, 22, 70], [80, 26, 48, 40], [22, 66, 54, 30, 28], [60, 36, 74]];
        const marked = new Set(['0-1', '1-0', '2-2', '3-2']);
        return rows.map((row, rowIndex) => {
          let x = 12;
          return row.map((width, index) => {
            const rect = s('rect', {class: marked.has(`${rowIndex}-${index}`) ? 'v-fill' : 'v-dim', x, y: 12 + rowIndex * 22, width, height: 12, rx: 6});
            x += width + 7;
            return rect;
          });
        });
      },
      deps: () => [
        s('path', {class: 'v-line', d: 'M125 34v14M52 62V48h146v14M125 48v14'}),
        s('rect', {class: 'v-dim', x: 103, y: 10, width: 44, height: 24, rx: 5}),
        s('rect', {class: 'v-high', x: 30, y: 62, width: 44, height: 24, rx: 5}),
        s('rect', {class: 'v-dim', x: 103, y: 62, width: 44, height: 24, rx: 5}),
        s('rect', {class: 'v-medium', x: 176, y: 62, width: 44, height: 24, rx: 5}),
      ],
      headers: () => [
        s('circle', {class: 's-track', cx: 125, cy: 52, r: 40}),
        s('circle', {class: 's-pass', cx: 125, cy: 52, r: 40, 'stroke-dasharray': '216 252', transform: 'rotate(-90 125 52)'}),
        s('text', {x: 125, y: 63, 'text-anchor': 'middle'}, 'A'),
      ],
      jwt: () => [
        s('rect', {class: 'v-a', x: 14, y: 26, width: 62, height: 13, rx: 6.5}), s('circle', {class: 'v-fill', cx: 82, cy: 32.5, r: 1.8}),
        s('rect', {class: 'v-b', x: 88, y: 26, width: 148, height: 13, rx: 6.5}),
        s('rect', {class: 'v-b', x: 14, y: 46, width: 96, height: 13, rx: 6.5}), s('circle', {class: 'v-fill', cx: 116, cy: 52.5, r: 1.8}),
        s('rect', {class: 'v-c', x: 122, y: 46, width: 114, height: 13, rx: 6.5}),
        s('rect', {class: 'v-c', x: 14, y: 66, width: 48, height: 13, rx: 6.5}),
      ],
    };
    return append(svg, drawings[name]());
  }

  // ---------------------------------------------------------------- tools

  const MAX_FILE = 25 * 1024 * 1024;
  const INLINE_LIMIT = 200 * 1024;
  const IS_MAC = /Mac|iPhone|iPad/.test(navigator.platform || '');
  const RUN_KEY = IS_MAC ? '⌘ ↵' : 'Ctrl ↵';

  const TOOLS = [
    {
      id: 'phish', num: '01', name: 'Phishing', icon: 'mail', network: false,
      title: ['Phishing ', h('em', 'analyzer')],
      lede: 'Reads a saved email and reports the signs of phishing it can see without going online: failed sender checks, lookalike domains, links that hide where they go, and risky attachments.',
      input: {kind: 'text', label: 'Raw email', binary: true, accept: '.eml,.txt,message/rfc822', placeholder: 'Paste the raw message here, headers included.\n\nIn Gmail: ⋮ → Download message.\nIn Outlook on the web or the new Outlook: ⋯ → Save as.\nA .msg file from classic Outlook cannot be read.'},
      options: [],
      action: 'Check this email',
      empty: ['The verdict appears here', 'A score out of 100, the sender checks, every link with where it really goes, and the reason behind each finding.'],
      render: renderPhish,
    },
    {
      id: 'logs', num: '02', name: 'Web logs', icon: 'pulse', network: false,
      title: ['Web log ', h('em', 'attack finder')],
      lede: 'Reads nginx or Apache access logs and groups what it finds by address, worst first: password guessing, injection attempts, known exploits, probing for sensitive files, and scanners.',
      input: {kind: 'text', label: 'Access log', accept: '.log,.txt,.gz,text/plain', placeholder: '203.0.113.9 - - [24/Nov/2026:10:14:02 +0000] "POST /wp-login.php HTTP/1.1" 200 1532 "-" "Mozilla/5.0"\n…'},
      options: [
        {key: 'login_threshold', type: 'number', label: 'Login attempts', value: 10, min: 2, max: 100000, group: 'row'},
        {key: 'window_minutes', type: 'number', label: 'Within minutes', value: 5, min: 1, max: 1440, group: 'row'},
        {key: 'scan_threshold', type: 'number', label: 'Missing pages', value: 20, min: 2, max: 100000, group: 'row'},
      ],
      optionsHint: 'An address is flagged for password guessing after this many login attempts inside the window, and as a scanner after asking for this many pages that do not exist.',
      action: 'Find attacks',
      empty: ['The traffic picture appears here', 'Requests over time with the flagged addresses in red, then a file on each attacker with example requests.'],
      render: renderLogs,
    },
    {
      id: 'ioc', num: '03', name: 'Indicators', icon: 'target', network: false,
      title: ['Indicator ', h('em', 'extractor')],
      lede: 'Pulls IP addresses, domains, links, email addresses, file hashes and CVE numbers out of any text. Indicators written defanged, such as hxxp:// and evil[.]com, are read as the real thing.',
      input: {kind: 'text', label: 'Any text', accept: '.txt,.md,.log,.csv,.json,.eml,text/*', placeholder: 'Paste a threat report, an alert, an email or a chat log.'},
      options: [
        {key: 'include_internal', type: 'switch', label: 'Include private addresses', help: '10.x, 192.168.x, 127.x and other addresses that only mean something inside a network', value: false},
        {key: 'defang', type: 'switch', label: 'Show defanged', help: 'Write values so they cannot be clicked: hxxp://evil[.]com', value: false, local: true},
      ],
      action: 'Extract indicators',
      empty: ['The indicator list appears here', 'Grouped by kind, with how often each one appears and where. Copy a list, or export CSV or JSON.'],
      render: renderIoc,
    },
    {
      id: 'deps', num: '04', name: 'Dependencies', icon: 'box', network: true,
      title: ['Dependency ', h('em', 'checker')],
      lede: 'Checks every pinned version in a lockfile against the OSV database, flags malicious packages separately, and names the lowest version that fixes each problem. Reads package-lock.json, yarn.lock, pnpm-lock.yaml, poetry.lock and requirements.txt.',
      input: {kind: 'text', label: 'Lockfile', accept: '.json,.txt,.lock,.yaml,.yml,application/json,text/plain', placeholder: 'Paste a package-lock.json, yarn.lock, pnpm-lock.yaml or poetry.lock, or a requirements.txt with exact versions:\n\nrequests==2.19.0\nflask==0.12.2'},
      options: [
        {key: 'no_dev', type: 'switch', label: 'Skip development packages', help: 'Leave out packages that are only used to build or test', value: false},
        {key: 'exclude', type: 'text', label: 'Names never to send', help: 'Package names to keep off the network, separated by commas. * matches anything. Needed for private packages in yarn 2+ and pnpm lockfiles, which do not record where a package came from.', value: '', placeholder: '@acme/*, internal-tool'},
      ],
      netNote: 'Sends package names and versions to osv.dev. Nothing else leaves this machine.',
      action: 'Check versions',
      empty: ['The advisory list appears here', 'Each affected package with its advisories, severity scores and the version to move to.'],
      render: renderDeps,
    },
    {
      id: 'headers', num: '05', name: 'Headers', icon: 'shield', network: true,
      title: ['Security header ', h('em', 'grader')],
      lede: 'Fetches a web address the way a browser would and grades the protections the server switches on: HTTPS, the certificate, Content-Security-Policy, HSTS, cookie flags and more.',
      input: {kind: 'url', label: 'Web address', placeholder: 'example.com', examples: ['example.com', 'github.com', 'mozilla.org']},
      options: [],
      netNote: 'Sends a few ordinary GET requests to the address you name. It does not attack the site.',
      action: 'Grade this site',
      empty: ['The grade appears here', 'A letter from A to F, where every point went, and the exact header line to add for each failed check.'],
      render: renderHeaders,
    },
    {
      id: 'jwt', num: '06', name: 'Tokens', icon: 'key', network: false,
      title: ['JWT ', h('em', 'inspector')],
      lede: 'Reads a JSON Web Token and reports what is wrong with it: no signature, a secret weak enough to guess, a missing or passed expiry, header fields that pick the key, and secrets in the payload.',
      input: {kind: 'text', wrap: true, label: 'Token', accept: '.jwt,.txt,text/plain', placeholder: 'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.…\n\nA Bearer prefix or a surrounding line of log is fine.'},
      options: [
        {key: 'secret', type: 'text', label: 'Check against a secret', help: 'For HS256, HS384 and HS512 tokens when you already hold the key', value: '', placeholder: 'optional'},
        {key: 'no_crack', type: 'switch', label: 'Do not guess the secret', help: 'Skip trying the built-in list of common secrets', value: false},
        {key: 'wordlist', type: 'textarea', label: 'Your own wordlist', help: 'One secret per line. Replaces the built-in list.', value: '', placeholder: 'company-dev-key\nstaging-secret'},
      ],
      action: 'Inspect token',
      empty: ['The token breakdown appears here', 'The three parts colour-coded, what each claim means, how long the token lives, and whether the secret can be guessed.'],
      render: renderJwt,
    },
  ];

  const views = Object.fromEntries(TOOLS.map((tool) => [tool.id, {
    text: '', file: null, filename: null, result: null, error: null, busy: false, seq: 0,
    options: Object.fromEntries(tool.options.map((option) => [option.key, option.value])),
  }]));

  let meta = {version: '', samples: {}};
  let current = null; // the tool view on screen, with the functions that redraw it

  function requestBody(tool, view) {
    const body = {};
    for (const option of tool.options) {
      if (option.local) continue;
      const value = view.options[option.key];
      if (option.type === 'number') body[option.key] = Number.parseInt(value, 10);
      else if (value !== '' && value !== false) body[option.key] = value;
    }
    if (tool.input.kind === 'url') return {...body, url: view.text.trim()};
    const name = (view.file && view.file.name) || view.filename || undefined;
    if (tool.id === 'jwt') return {...body, filename: name, token: view.file ? view.file.content : view.text};
    if (view.file && view.file.b64) return {...body, filename: name, content_b64: view.file.b64};
    return {...body, filename: name, content: view.file ? view.file.content : view.text};
  }

  function toBase64(buffer) {
    const data = new Uint8Array(buffer);
    let text = '';
    for (let index = 0; index < data.length; index += 0x8000) {
      text += String.fromCharCode.apply(null, data.subarray(index, index + 0x8000));
    }
    return btoa(text);
  }

  async function readFile(tool, file) {
    if (file.size > MAX_FILE) throw new Error(`${file.name} is ${bytes(file.size)}. The page takes files up to 25 MB; use the command line for bigger ones.`);
    if (tool.input.binary) return {name: file.name, size: file.size, b64: toBase64(await file.arrayBuffer())};
    let text;
    if (/\.gz$/i.test(file.name)) {
      if (typeof DecompressionStream === 'undefined') throw new Error('This browser cannot open .gz files. Unpack it first, or use the command line.');
      text = await new Response(file.stream().pipeThrough(new DecompressionStream('gzip'))).text();
    } else {
      text = await file.text();
    }
    return {name: file.name, size: file.size, content: text};
  }

  async function run(tool) {
    const view = views[tool.id];
    if (view.busy) return;
    const body = requestBody(tool, view);
    const seq = ++view.seq;
    view.busy = true;
    view.error = null;
    if (current && current.tool === tool) current.redraw();
    try {
      const data = await api(`/api/${tool.id}`, body);
      if (seq !== view.seq) return;
      view.result = data;
    } catch (error) {
      if (seq !== view.seq) return;
      view.result = null;
      view.error = error.message;
    } finally {
      if (seq === view.seq) {
        view.busy = false;
        if (current && current.tool === tool) {
          current.redraw();
          if (window.innerWidth <= 1180) current.readout.scrollIntoView({behavior: 'smooth', block: 'start'});
        }
      }
    }
  }

  // ------------------------------------------------------------ tool page

  function optionControl(option, view) {
    const set = (value) => { view.options[option.key] = value; };
    if (option.type === 'switch') {
      return h('label.switch',
        h('span', option.label, option.help ? h('small', option.help) : null),
        h('input', {type: 'checkbox', checked: Boolean(view.options[option.key]), on: {change: (event) => set(event.target.checked)}}),
        h('span.track'));
    }
    const id = `opt-${option.key}`;
    const common = {id, placeholder: option.placeholder || null, on: {input: (event) => set(event.target.value)}};
    let control;
    if (option.type === 'textarea') {
      control = h('textarea.textarea', {...common, rows: 4, spellcheck: 'false', css: {'min-height': '92px'}});
      control.value = view.options[option.key];
    } else {
      control = h('input.input', {...common, type: option.type === 'number' ? 'number' : 'text', min: option.min, max: option.max,
        value: String(view.options[option.key]), autocomplete: 'off', spellcheck: 'false', class: option.type === 'text' ? 'input mono' : 'input'});
    }
    return h('div.field', h('label.label', {for: id}, option.label), control, option.help ? h('span.hint', option.help) : null);
  }

  function buildSpecimen(tool, view) {
    const input = tool.input;
    const slot = h('div');
    const picker = input.kind === 'text'
      ? h('input.sr', {type: 'file', accept: input.accept, tabindex: '-1', 'aria-hidden': 'true', on: {change: (event) => { const [file] = event.target.files; event.target.value = ''; if (file) take(file); }}})
      : null;
    let field = null;

    async function take(file) {
      try {
        const loaded = await readFile(tool, file);
        if (!loaded.b64 && loaded.content.length <= INLINE_LIMIT) {
          view.text = loaded.content;
          view.filename = loaded.name;
          view.file = null;
        } else {
          view.file = loaded;
          view.text = '';
        }
        draw();
        toast(`Loaded ${file.name}`);
      } catch (error) {
        toast(error.message, 'alert');
      }
    }

    function draw() {
      clear(slot);
      if (input.kind === 'url') {
        field = h('input.input.big', {id: 'specimen-input', type: 'text', inputmode: 'url', autocomplete: 'off', autocapitalize: 'none', spellcheck: 'false',
          placeholder: input.placeholder, value: view.text,
          on: {input: (event) => { view.text = event.target.value; }, keydown: (event) => { if (event.key === 'Enter') { event.preventDefault(); run(tool); } }}});
        slot.append(h('div.field', h('label.label', {for: 'specimen-input'}, input.label), field, h('span.hint', 'https:// is assumed if you leave it out.')));
        return;
      }
      if (view.file) {
        field = null;
        slot.append(h('div.field', h('span.label', input.label), h('div.drop', h('div.filecard',
          icon('file', 'ficon'),
          h('div', h('div.fname', view.file.name), h('div.fmeta', `${bytes(view.file.size)} · ready to check`)),
          h('button.btn.ghost.icon', {type: 'button', title: 'Remove file', 'aria-label': 'Remove file', on: {click: () => { view.file = null; draw(); if (field) field.focus(); }}}, icon('x'))))));
      } else {
        const counter = h('span.mono', view.text ? `${fmt(view.text.length)} characters` : '');
        field = h('textarea', {id: 'specimen-input', class: `textarea${input.wrap ? ' wrap' : ''}`, spellcheck: 'false', autocomplete: 'off', autocapitalize: 'none',
          placeholder: input.placeholder,
          on: {input: (event) => { view.text = event.target.value; view.filename = null; counter.textContent = view.text ? `${fmt(view.text.length)} characters` : ''; }}});
        field.value = view.text;
        slot.append(h('div.field', h('label.label', {for: 'specimen-input'}, input.label),
          h('div.drop', field), h('div.drop-note', h('span', 'Paste, or drop a file onto the box.'), counter)));
      }
      const drop = slot.querySelector('.drop');
      for (const name of ['dragenter', 'dragover']) drop.addEventListener(name, (event) => { event.preventDefault(); drop.classList.add('over'); });
      for (const name of ['dragleave', 'drop']) drop.addEventListener(name, (event) => { event.preventDefault(); drop.classList.remove('over'); });
      drop.addEventListener('drop', (event) => { const [file] = event.dataTransfer.files; if (file) take(file); });
    }

    async function loadSample(sample) {
      try {
        const data = await api(`/api/sample/${sample.id}`);
        view.text = data.content.trim();
        view.filename = data.filename;
        view.file = null;
        draw();
        run(tool);
      } catch (error) {
        toast(error.message, 'alert');
      }
    }

    const samples = meta.samples[tool.id] || [];
    const sampleRow = samples.length || input.examples
      ? h('div.samples', h('span.eyebrow', 'Try a sample'), h('div.chips',
        samples.map((sample) => h('button.chip', {type: 'button', on: {click: () => loadSample(sample)}}, icon('play'), sample.label)),
        (input.examples || []).map((example) => h('button.chip', {type: 'button', on: {click: () => { view.text = example; draw(); run(tool); }}}, icon('play'), example))))
      : null;

    const rows = tool.options.filter((option) => option.group === 'row');
    const rest = tool.options.filter((option) => option.group !== 'row');
    const settings = tool.options.length
      ? h('details.settings', h('summary', h('span', 'Settings'), icon('chev', 'chev')),
        h('div.settings-body',
          rows.length ? h('div.grid-3', rows.map((option) => optionControl(option, view))) : null,
          tool.optionsHint ? h('span.hint', tool.optionsHint) : null,
          rest.map((option) => optionControl(option, view))))
      : null;

    const button = h('button.btn.run', {type: 'button', on: {click: () => run(tool)}});
    function drawButton() {
      clear(button);
      button.classList.toggle('busy', view.busy);
      button.disabled = view.busy;
      button.append(
        h('span.label-run', view.busy ? icon('spinner', 'spin') : icon('play'), view.busy ? 'Working…' : tool.action),
        h('kbd', RUN_KEY));
    }

    draw();
    drawButton();
    const panel = h('section.panel.ticks.specimen', {'aria-label': 'Input'},
      h('div.panel-head',
        h('span.eyebrow', 'Specimen'),
        h('div.section-tools',
          picker ? h('button.btn.ghost', {type: 'button', on: {click: () => picker.click()}}, icon('upload'), 'Choose file') : null,
          h('button.btn.ghost', {type: 'button', on: {click: () => { view.text = ''; view.file = null; view.filename = null; view.result = null; view.error = null; view.seq += 1; view.busy = false; draw(); current.redraw(); if (field) field.focus(); }}}, 'Clear'))),
      h('div.panel-body', picker, slot, sampleRow, settings,
        tool.netNote ? h('div.netnote', icon('globe'), h('span', tool.netNote)) : null,
        button));
    return {panel, drawButton, focus: () => { if (field) field.focus(); }};
  }

  function buildReadout(tool, view) {
    const body = h('div.panel-body');
    const tools = h('div.section-tools');
    const panel = h('section.panel.readout', {'aria-label': 'Result', 'aria-live': 'polite'},
      h('div.panel-head', h('span.eyebrow', 'Readout'), tools), body);

    function draw() {
      clear(body);
      clear(tools);
      panel.setAttribute('aria-busy', String(view.busy));
      if (view.busy) {
        body.append(h('div.loading', h('i.scanline'), h('div.bars', h('i'), h('i'), h('i'), h('i'), h('i'), h('i'), h('i')),
          h('div', tool.network ? 'Asking the network…' : 'Reading…')));
        return;
      }
      if (view.error) {
        body.append(h('div.errorcard', {role: 'alert'}, icon('alert'), h('div', h('h2', 'That could not be checked'), h('p', view.error))));
        return;
      }
      if (!view.result) {
        body.append(h('div.empty', art(tool.id), h('div.empty-title', tool.empty[0]), h('p.empty-text', tool.empty[1])));
        return;
      }
      const json = JSON.stringify(view.result, null, 2);
      tools.append(
        h('button.btn.ghost', {type: 'button', on: {click: () => copyText(json, 'Copied the report as JSON')}}, icon('copy'), 'Copy JSON'),
        h('button.btn.ghost', {type: 'button', on: {click: () => download(`famw-${tool.id}.json`, json, 'application/json')}}, icon('download'), 'Save'),
        h('button.btn.ghost', {type: 'button', on: {click: () => window.print()}}, 'Print'));
      let nodes;
      try {
        nodes = tool.render(view.result, view);
      } catch (error) {
        nodes = [h('div.errorcard', {role: 'alert'}, icon('alert'), h('div', h('h2', 'The report could not be drawn'), h('p', String(error && error.message))))];
      }
      body.append(h('div.result', nodes));
    }
    draw();
    return {panel, draw};
  }

  function toolPage(tool) {
    const view = views[tool.id];
    const specimen = buildSpecimen(tool, view);
    const readout = buildReadout(tool, view);
    current = {
      tool,
      readout: readout.panel,
      focus: specimen.focus,
      redraw: () => { specimen.drawButton(); readout.draw(); },
    };
    return [
      h('header.page-head',
        h('div',
          h('div.eyebrow', `Instrument ${tool.num}`, h('i.sep'), tool.network ? 'Uses the network' : 'Works offline'),
          h('h1.page-title', tool.title),
          h('p.page-lede', tool.lede)),
        h('div.keys', h('span', h('kbd', RUN_KEY), ' run'), h('span', h('kbd', '1'), '–', h('kbd', '6'), ' switch'), h('span', h('kbd', '/'), ' focus'))),
      h('div.bench', specimen.panel, readout.panel),
    ];
  }

  // ------------------------------------------------------------- overview

  const OVERVIEW_TEXT = {
    phish: ['Phishing analyzer', 'Is this email what it claims to be? A score, the sender checks, and where every link really goes.'],
    logs: ['Web log attack finder', 'Who attacked the server, when, and with what. Traffic over time and a file on each address.'],
    ioc: ['Indicator extractor', 'Every address, domain, link, hash and CVE number in a block of text, ready to copy or export.'],
    deps: ['Dependency checker', 'Which pinned versions are vulnerable or malicious, and the lowest version that fixes them.'],
    headers: ['Security header grader', 'A letter grade for a site\'s HTTPS, headers and cookies, with the exact line to add.'],
    jwt: ['JWT inspector', 'What a token claims, how long it lives, and whether its secret can be guessed.'],
  };

  function overviewPage() {
    current = null;
    const offline = TOOLS.filter((tool) => !tool.network).length;
    return [
      h('header.hero',
        h('div',
          h('div.eyebrow', {css: {'margin-bottom': '18px'}}, 'famw · the analyst\'s bench'),
          h('h1.hero-title', 'Six instruments.', h('br'), h('em', 'One bench.')),
          h('p.hero-lede', 'The checks an analyst reaches for every day, behind one page. Give it a suspicious email, a web log, a threat report, a lockfile, a web address or a token, and get a plain answer with the reason behind it.')),
        h('div.hero-facts',
          h('div.hero-fact', h('b', String(TOOLS.length)), h('span', 'tools, each with its own kind of readout')),
          h('div.hero-fact', h('b', String(offline)), h('span', 'work with no network at all; the other two say what they send')),
          h('div.hero-fact', h('b', '0'), h('span', 'things to install, and nothing kept once you close the tab')))),
      h('div.modules', TOOLS.map((tool) => h('a.module', {href: `#/${tool.id}`},
        h('div.module-top',
          h('span.eyebrow', `${tool.num} · ${tool.name}`),
          h('span.net-tag', h('i', {class: tool.network ? 'lamp net' : 'lamp'}), tool.network ? 'network' : 'offline')),
        h('div.module-viz', vignette(tool.id)),
        h('div', h('h2.module-name', OVERVIEW_TEXT[tool.id][0]), h('p.module-text', OVERVIEW_TEXT[tool.id][1])),
        icon('out', 'module-go')))),
      h('div.principles',
        h('div.principle', icon('laptop'), h('h2', 'Runs on this machine'),
          h('p', 'The server listens on ', h('code', '127.0.0.1'), ' only and refuses requests that come from other websites. Stop it with ', h('code', 'Ctrl+C'), '.')),
        h('div.principle', icon('eyeoff'), h('h2', 'Nothing is kept'),
          h('p', 'What you paste lives in this tab\'s memory. There is no history, no file written to disk and no analytics.')),
        h('div.principle', icon('feather'), h('h2', 'Says what it cannot see'),
          h('p', 'Every report ends with its limits, because a clean result is not the same thing as safe.'))),
    ];
  }

  // ------------------------------------------------------- rail and routes

  function brandMark() {
    return s('svg', {class: 'brand-mark', viewBox: '0 0 38 38', fill: 'none', 'aria-hidden': 'true'},
      s('path', {class: 'tick', d: 'M1 9V1h8M29 1h8v8M37 29v8h-8M9 37H1v-8', 'stroke-width': 1.3, 'stroke-linecap': 'round'}),
      s('path', {d: 'M23.5 9.6c-4.4-.8-6.9 1.2-6.9 5.4V28M12.5 17.2h9.6', stroke: 'currentColor', 'stroke-width': 2.6, 'stroke-linecap': 'round'}),
      s('circle', {class: 'lamp', cx: 27, cy: 26.5, r: 2.1}));
  }

  function themeButton() {
    const button = h('button.btn.ghost.icon', {type: 'button', on: {click: () => { setTheme(currentTheme() === 'dark' ? 'light' : 'dark'); draw(); }}});
    function draw() {
      const dark = currentTheme() === 'dark';
      clear(button).append(icon(dark ? 'sun' : 'moon'));
      const label = dark ? 'Switch to the light theme' : 'Switch to the dark theme';
      button.title = `${label} (T)`;
      button.setAttribute('aria-label', label);
    }
    draw();
    return button;
  }

  function buildRail() {
    const rail = clear(document.getElementById('rail'));
    const online = TOOLS.filter((tool) => tool.network).length;
    rail.append(
      h('a.brand', {href: '#/', title: 'Overview'}, brandMark(),
        h('div.brand-text', h('div.brand-name', 'famw'), h('div.eyebrow.brand-sub', 'Analyst\'s bench'))),
      h('nav.nav', {'aria-label': 'Tools'},
        h('a.nav-item', {href: '#/', data: {route: ''}}, h('span.num', '00'), icon('grid', 'glyph'), h('span.name', 'Overview'), h('span')),
        h('div.eyebrow.nav-label', 'Instruments'),
        TOOLS.map((tool) => h('a.nav-item', {href: `#/${tool.id}`, data: {route: tool.id}},
          h('span.num', tool.num), icon(tool.icon, 'glyph'), h('span.name', tool.name),
          h('i', {class: tool.network ? 'net on' : 'net', title: tool.network ? 'Uses the network' : 'Works offline'})))),
      h('div.rail-foot',
        h('div.status',
          h('div.status-row', h('i.lamp'), 'Running on this machine only'),
          h('div.status-row', h('i.lamp.net'), `${online} of ${TOOLS.length} tools go online`)),
        h('div.rail-tools', h('span.version', meta.version ? `famw ${meta.version}` : 'famw'), themeButton())));
  }

  function route() {
    const id = location.hash.replace(/^#\/?/, '').split(/[/?]/)[0];
    const tool = TOOLS.find((item) => item.id === id) || null;
    const main = clear(document.getElementById('main'));
    main.append(...(tool ? toolPage(tool) : overviewPage()));
    document.title = tool ? `${OVERVIEW_TEXT[tool.id][0]} · famw` : 'famw · the analyst\'s bench';
    for (const link of document.querySelectorAll('.nav-item')) {
      if (link.dataset.route === (tool ? tool.id : '')) link.setAttribute('aria-current', 'page');
      else link.removeAttribute('aria-current');
    }
    window.scrollTo(0, 0);
  }

  function onKey(event) {
    if ((event.metaKey || event.ctrlKey) && event.key === 'Enter') {
      if (current) {
        event.preventDefault();
        run(current.tool);
      }
      return;
    }
    if (event.metaKey || event.ctrlKey || event.altKey) return;
    const target = event.target;
    const typing = target instanceof HTMLElement && (target.isContentEditable || /^(INPUT|TEXTAREA|SELECT)$/.test(target.tagName));
    if (typing) {
      if (event.key === 'Escape') target.blur();
      return;
    }
    if (event.key >= '1' && event.key <= String(TOOLS.length)) location.hash = `#/${TOOLS[Number(event.key) - 1].id}`;
    else if (event.key === '0') location.hash = '#/';
    else if (event.key.toLowerCase() === 't') document.querySelector('.rail-tools .btn').click();
    else if (event.key === '/' && current) {
      event.preventDefault();
      current.focus();
    }
  }

  async function start() {
    buildRail();
    route();
    window.addEventListener('hashchange', route);
    document.addEventListener('keydown', onKey);
    // Dropping a file anywhere else on the page would make the browser leave the app to open it.
    for (const name of ['dragover', 'drop']) window.addEventListener(name, (event) => event.preventDefault());
    try {
      meta = await api('/api/meta');
      buildRail();
      route();
    } catch (error) {
      toast(error.message, 'alert');
    }
  }

  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', start);
  else start();
})();
