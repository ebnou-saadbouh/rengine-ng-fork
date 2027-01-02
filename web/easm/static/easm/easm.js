/* EASM interface. Every page works from the server; this file makes it quicker:
   theme, language, menu, records beside the lists, quick search, confirmations,
   selections, tooltips, running scans. */
(() => {
  const root = document.documentElement;
  const $ = (s, el = document) => el.querySelector(s);
  const $$ = (s, el = document) => [...el.querySelectorAll(s)];
  const keep = (k, v) => { document.cookie = `easm_${k}=${v};path=/;max-age=31536000;samesite=lax${location.protocol === 'https:' ? ';secure' : ''}`; };
  const typing = el => el?.closest?.('input,textarea,select,[contenteditable]');

  // --- preferences
  document.addEventListener('click', e => {
    const b = e.target.closest('[data-set]');
    if (!b) return;
    const [k, v] = b.dataset.set.split(':');
    keep(k, v);
    if (k === 'lang') { location.reload(); return; }
    root.dataset[k] = v;
    $$(`[data-set^="${k}:"]`).forEach(x => x.setAttribute('aria-pressed', String(x.dataset.set === `${k}:${v}`)));
  });
  $('[data-project]')?.addEventListener('change', e => { location.href = e.target.value; });

  // --- menu: groups unfold in place and stay as they were left
  const drawer = on => { if (on) root.dataset.drawer = 'open'; else delete root.dataset.drawer; $('[data-drawer]')?.setAttribute('aria-expanded', String(!!on)); };
  $('[data-fold]')?.addEventListener('click', () => {
    const v = root.dataset.nav === 'mini' ? 'full' : 'mini';
    root.dataset.nav = v; keep('nav', v);
  });
  $$('[data-grp]').forEach(b => b.addEventListener('click', () => {
    if (root.dataset.nav === 'mini' && innerWidth > 900) { $('.kids a', b.parentNode)?.focus(); return; }   // opens beside the bar
    b.setAttribute('aria-expanded', String(b.getAttribute('aria-expanded') !== 'true'));
    keep('open', $$('[data-grp][aria-expanded=true]').map(x => x.dataset.grp).join('.') || 'none');
  }));
  document.addEventListener('click', e => {
    if (e.target.closest('[data-drawer]:not(html)')) { drawer(!root.dataset.drawer); $('#nav a')?.focus(); } else if (root.dataset.drawer && !e.target.closest('#nav')) { e.preventDefault(); drawer(false); }
    $$('details.menu[open]').forEach(d => { if (!d.contains(e.target)) d.open = false; });
  });

  // --- messages: short ones pass by, errors stay on the page
  const toasts = $('[data-toasts]');
  const toast = (text, undo) => {
    if (!toasts) return;
    const el = document.createElement('div'); el.className = 'toast';
    const span = document.createElement('span'); span.textContent = text; el.append(span);
    if (undo) {
      const b = document.createElement('button'); b.type = 'button'; b.textContent = toasts.dataset.undo;
      b.onclick = async () => { el.remove(); await send(undo.url, undo.fields); };
      el.append(b);
    }
    toasts.append(el);
    setTimeout(() => el.remove(), undo ? 9000 : 5000);
  };
  const messages = el => $$('.msg', el).forEach(m => {
    if (!m.matches('.success') || !toasts) return;
    let undo = null; try { undo = m.dataset.undo ? JSON.parse(m.dataset.undo) : null; } catch (e) { /* plain message */ }
    toast($('span', m).textContent, undo); m.remove();
  });
  document.addEventListener('click', e => { if (e.target.closest('[data-close]')) e.target.closest('.msg').remove(); });

  // --- records beside the lists
  const app = $('[data-app]'), side = $('[data-side-panel]'), body = $('[data-side-body]'), main = $('#main');
  const trail = [];   // records opened from a record
  let shown = '', asked = 0, from = null;
  const path = url => { const u = new URL(url, location.href); return u.pathname + u.search; };
  const kind = url => url.replace(/\d+\/?$/, '');   // the arrows stay among records of the same kind
  const rows = () => [...new Set($$('a[data-side]', main).map(a => path(a.href)))].filter(u => kind(u) === kind(trail[0] || shown));
  const mark = () => {
    $$('[data-on]', main).forEach(x => x.removeAttribute('data-on'));
    $$('.q.on', main).forEach(x => x.classList.remove('on'));
    const first = trail[0] || shown;
    if (first) $$('a[data-side]', main).filter(a => path(a.href) === first).forEach(a => { (a.closest('tr') || a).setAttribute('data-on', ''); if (a.matches('.q')) a.classList.add('on'); });
    const list = rows(), i = list.indexOf(first), count = $('[data-side-count]');
    count.textContent = i < 0 ? '' : count.dataset.of.replace('#a', i + 1).replace('#b', list.length);
    $('[data-side-go="-1"]').disabled = i < 1; $('[data-side-go="1"]').disabled = i < 0 || i > list.length - 2;
    $('[data-side-back]').hidden = !trail.length;
  };
  const fill = async (res, url) => {
    if (res.headers.get('X-Go')) { location.href = res.headers.get('X-Go'); return false; }
    if (res.redirected && !res.headers.get('Vary')?.includes('X-Side')) { location.href = res.url; return false; }   // signed out
    body.innerHTML = await res.text();
    $$('[id]', body).forEach(x => {
      const old = x.id; if (!$(`#${CSS.escape(old)}`, main)) return;
      x.id = `in-${old}`;
      $$(`[for="${old}"]`, body).forEach(l => { l.htmlFor = x.id; });
      ['copy', 'open'].forEach(k => $$(`[data-${k}="#${old}"]`, body).forEach(b => { b.dataset[k] = `#${x.id}`; }));
    });
    shown = path(url); body.removeAttribute('aria-busy');
    $('[data-side-full]').href = url;
    messages(body); wire(body); mark();
    return true;
  };
  const open = async (url, { push = true, into = false, keepScroll = false } = {}) => {
    const n = ++asked;
    if (into && shown) trail.push(shown); else if (!into && !keepScroll) trail.length = 0;
    if (side.hidden) { side.hidden = false; app.dataset.open = ''; }
    body.setAttribute('aria-busy', 'true');
    let res; try { res = await fetch(url, { headers: { 'X-Side': '1' } }); } catch (e) { location.href = url; return; }
    if (n !== asked) return;
    if (!res.ok && res.status !== 204) { location.href = url; return; }
    if (!await fill(res, url)) return;
    if (!keepScroll) side.scrollTop = 0;
    if (push) history.pushState({ side: shown }, '', `#${shown}`);
  };
  const close = (push = true) => {
    if (!side || side.hidden) return;
    asked++; side.hidden = true; delete app.dataset.open; shown = ''; trail.length = 0; body.innerHTML = ''; mark();
    if (push) history.pushState({}, '', location.pathname + location.search);
    from?.isConnected && from.focus({ preventScroll: true }); from = null;
  };
  // What is behind changes too after a decision: read the page again, in place.
  const renew = async () => {
    let res; try { res = await fetch(location.pathname + location.search); } catch (e) { return; }
    if (!res.ok || res.redirected) return;
    const page = new DOMParser().parseFromString(await res.text(), 'text/html');
    const y = scrollY, choice = state();
    main.innerHTML = $('#main', page).innerHTML; messages(main);
    const nav = $('#nav'), ny = nav.scrollTop;
    $$('.kids a, .nav>a', page).forEach((a, i) => { const mine = $$('.kids a, .nav>a')[i]; if (mine && mine.href === a.href) mine.innerHTML = a.innerHTML; });
    nav.scrollTop = ny; wire(main); restore(choice); scrollTo(0, y); if (side && !side.hidden) mark();
  };
  const state = () => $$('[data-pick]', main).filter(b => b.getAttribute('aria-pressed') === 'true').map(b => b.dataset.pick);
  const restore = list => list.forEach(k => $(`[data-pick="${CSS.escape(k)}"]`, main)?.click());
  const send = async (url, fields) => {
    const data = fields instanceof FormData ? fields : Object.entries(fields || {}).reduce((d, [k, v]) => { [v].flat().forEach(x => d.append(k, x)); return d; }, new FormData());
    if (!data.has('csrfmiddlewaretoken')) data.append('csrfmiddlewaretoken', $('input[name=csrfmiddlewaretoken],input[data-csrf]')?.value || '');
    const inside = side && !side.hidden;
    let res; try { res = await fetch(url, { method: 'POST', body: data, headers: inside ? { 'X-Side': '1' } : {} }); } catch (e) { location.reload(); return; }
    if (inside) { if (res.headers.get('X-Go')) { close(); await renew(); } else if (res.ok) { await fill(res, path(res.url)); await renew(); } else location.reload(); } else { const page = new DOMParser().parseFromString(await res.text(), 'text/html'); $$('.msg', page).forEach(m => toast($('span', m).textContent)); await renew(); }
  };

  if (side) {
    const wide = on => { if (on) app.dataset.wide = ''; else delete app.dataset.wide; };
    document.addEventListener('click', e => {
      if (e.defaultPrevented || e.button || e.ctrlKey || e.metaKey || e.shiftKey || e.altKey) return;
      let a = e.target.closest('a[data-side]');
      if (!a && !e.target.closest('a,button,input,label,select,textarea,summary')) a = e.target.closest('tr')?.querySelector('a[data-side]');
      if (!a || !a.closest('#main,[data-side-body]') || String(getSelection())) return;
      e.preventDefault();
      const into = side.contains(a);
      if (!into) from = a;
      open(a.href, { into });
    });
    // A form of a record is sent from the record; the list behind follows.
    document.addEventListener('submit', async e => {
      const f = e.target, by = e.submitter;
      if (e.defaultPrevented || !side.contains(f) || f.method !== 'post') return;
      e.preventDefault();
      const data = new FormData(f); if (by?.name) data.append(by.name, by.value);
      let res; try { res = await fetch(f.getAttribute('action') || shown, { method: 'POST', body: data, headers: { 'X-Side': '1' } }); } catch (err) { location.reload(); return; }
      if (!res.ok && res.status !== 204) { location.reload(); return; }
      if (await fill(res, path(res.url))) renew();
    });
    $('[data-side-close]').onclick = () => close();
    $('[data-side-wide]').onclick = () => wide(app.dataset.wide === undefined);
    $('[data-side-back]').onclick = () => { const url = trail.pop(); if (url) open(url, { keepScroll: true }); };
    const step = d => { const list = rows(), to = list[list.indexOf(trail[0] || shown) + d]; if (to) open(to); };
    $$('[data-side-go]').forEach(b => { b.onclick = () => step(+b.dataset.sideGo); });
    document.addEventListener('keydown', e => {
      if (e.defaultPrevented || side.hidden || $('dialog[open]')) return;
      if (e.key === 'Escape' && !typing(e.target)) close();
      if ((e.key === 'ArrowDown' || e.key === 'ArrowUp') && !typing(e.target) && !body.contains(e.target) && !e.target.closest('.cells,.nav,.pop')) { e.preventDefault(); step(e.key === 'ArrowDown' ? 1 : -1); }
    });
    const follow = () => { const h = decodeURIComponent(location.hash.slice(1)); if (h.startsWith('/easm/')) open(h, { push: false }); else close(false); };
    addEventListener('popstate', follow);
    if (location.hash.startsWith('#/easm/')) follow();
  }

  // --- quick search: pages at once, the rest from the server
  const pal = $('#palette');
  if (pal) {
    const input = $('input', pal), list = $('ul', pal), foot = $('p', pal), help = foot.textContent, opener = $('[data-palette]');
    const pages = JSON.parse($('[data-pages]', pal).textContent);
    const plain = t => t.normalize('NFD').replace(/[\u0300-\u036f]/g, '').toLowerCase();
    let at = 0, timer = 0, turn = 0;
    const show = items => {
      list.replaceChildren(...items.map((x, i) => {
        const li = document.createElement('li'); li.setAttribute('role', 'option'); li.id = `pal-${i}`;
        const a = document.createElement('a'); a.href = x.url; a.tabIndex = -1;
        const kind = document.createElement('small'); kind.textContent = x.kind || x.group || 'Page';
        const name = document.createElement('span'); name.textContent = x.label;
        a.append(kind, name); li.append(a); return li;
      }));
      at = 0; pick(); foot.textContent = items.length ? help : foot.dataset.none;
    };
    const pick = () => { $$('li', list).forEach((li, i) => li.setAttribute('aria-selected', String(i === at))); const li = list.children[at]; li?.scrollIntoView({ block: 'nearest' }); if (li) input.setAttribute('aria-activedescendant', li.id); else input.removeAttribute('aria-activedescendant'); };
    const look = () => {
      const q = input.value.trim(), here = pages.filter(p => plain(`${p.label} ${p.group}`).includes(plain(q))).slice(0, q ? 5 : 30), n = ++turn;
      show(here); clearTimeout(timer);
      if (q.length > 1) timer = setTimeout(async () => {
        let d; try { const r = await fetch(`${opener.dataset.palette}?q=${encodeURIComponent(q)}`); if (!r.ok) return; d = await r.json(); } catch (e) { return; }
        if (n === turn) show([...here, ...d.found]);
      }, 160);
    };
    const start = () => { input.value = ''; look(); pal.showModal(); input.focus(); };
    opener.addEventListener('click', e => { if (e.ctrlKey || e.metaKey || e.shiftKey) return; e.preventDefault(); start(); });
    input.addEventListener('input', look);
    input.addEventListener('keydown', e => {
      const n = list.children.length;
      if (e.key === 'ArrowDown' || e.key === 'ArrowUp') { e.preventDefault(); at = (at + (e.key === 'ArrowDown' ? 1 : -1) + n) % Math.max(n, 1); pick(); }
      if (e.key === 'Enter') { e.preventDefault(); const a = list.children[at]?.firstChild; location.href = a ? a.href : `${opener.href}?q=${encodeURIComponent(input.value.trim())}`; }
    });
    document.addEventListener('keydown', e => {
      if ((e.key === 'k' && (e.ctrlKey || e.metaKey)) || (e.key === '/' && !e.ctrlKey && !e.metaKey && !typing(e.target))) { if ($('dialog[open]')) return; e.preventDefault(); start(); }
    });
  }
  document.addEventListener('keydown', e => {
    if (e.key !== 'Escape') return;
    $$('details.menu[open]').forEach(d => { d.open = false; $('summary', d).focus(); });
    if (root.dataset.drawer) drawer(false);
  });

  // --- confirmations
  const box = $('#ask');
  addEventListener('submit', e => {   // before the others: nothing leaves without an answer
    const f = e.target, by = e.submitter;
    const text = by?.dataset.confirm || f.dataset.confirm;
    if (text && !f.dataset.sure && box) {
      e.preventDefault(); e.stopPropagation();
      const word = by?.dataset.word || f.dataset.word || '';
      $('[data-t]', box).textContent = text;
      const w = $('[data-w]', box), i = $('input', box), ok = $('[data-ok]', box);
      w.hidden = !word; i.value = ''; $('b', w).textContent = word; ok.disabled = !!word;
      i.oninput = () => { ok.disabled = !!word && i.value.trim() !== word; };
      ok.className = `btn ${word || by?.matches('.bad') || /delete|drop/.test(by?.value) ? 'stop' : 'main'}`;
      ok.textContent = by?.dataset.do || by?.textContent.trim() || ok.textContent;
      box.returnValue = '';
      box.onclose = () => { if (box.returnValue === 'ok') { f.dataset.sure = 1; f.requestSubmit(by || undefined); } };
      box.showModal();
      return;
    }
    if (f.method === 'post') {
      if (f.dataset.sent) { e.preventDefault(); e.stopPropagation(); return; }
      if (by?.dataset.file !== undefined) return;   // a file: the page stays as it is
      f.dataset.sent = 1;
      if (by?.dataset.wait) by.textContent = by.dataset.wait;
      setTimeout(() => { delete f.dataset.sent; delete f.dataset.sure; }, 8000);
    }
  }, true);

  // --- tooltips of the charts
  const tip = document.createElement('div');
  tip.className = 'tip'; tip.setAttribute('role', 'status'); document.body.append(tip);
  const place = (x, y) => {
    const r = tip.getBoundingClientRect();
    tip.style.left = Math.max(8, Math.min(x + 14, innerWidth - r.width - 8)) + 'px';
    tip.style.top = (y - r.height - 12 < 8 ? y + 18 : y - r.height - 12) + 'px';
  };
  const on = (el, x, y) => { tip.textContent = el.dataset.tip; tip.classList.add('on'); place(x, y); };
  document.addEventListener('mousemove', e => {
    const el = e.target.closest?.('[data-tip]');
    if (el) on(el, e.clientX, e.clientY); else tip.classList.remove('on');
  });
  document.addEventListener('focusin', e => {
    const el = e.target.closest('[data-tip]');
    if (el) { const r = el.getBoundingClientRect(); on(el, r.left + r.width / 2, r.top); }
  });
  document.addEventListener('focusout', () => tip.classList.remove('on'));

  // --- copy, images, dialogs
  document.addEventListener('click', async e => {
    const c = e.target.closest('[data-copy]');
    if (c) {
      try { await navigator.clipboard.writeText($(c.dataset.copy).textContent); } catch (err) { return; }
      const t = c.textContent; c.textContent = c.dataset.done; setTimeout(() => { c.textContent = t; }, 1600);
    }
    const z = e.target.closest('[data-zoom]');
    if (z) { const d = $('#zoom'); $('img', d).src = z.dataset.zoom; $('[data-t]', d).textContent = z.dataset.name || ''; d.showModal(); }
    const o = e.target.closest('button[data-open]');
    if (o) $(o.dataset.open).showModal();
    if (e.target.closest('[data-print]')) window.print();
    if (e.target.closest('[data-x]')) e.target.closest('dialog').close();
    if (e.target.matches('dialog')) e.target.close();
  });

  // --- choices that only change what the page shows: « data-pick="group:value" »
  document.addEventListener('click', e => {
    const b = e.target.closest('[data-pick]');
    if (!b) return;
    const [group, value] = b.dataset.pick.split(':'), zone = b.closest('section') || main;
    $$(`[data-pick^="${group}:"]`, zone).forEach(x => x.setAttribute('aria-pressed', String(x === b)));
    if (group === 'lens') $$('.cells .q', zone).forEach(q => q.classList.toggle('dim', !!value && !q.dataset.is.split(' ').includes(value)));
    else $$(`[data-for^="${group}:"]`, zone).forEach(x => { x.hidden = !x.dataset.for.split(':')[1].split(' ').includes(value); });
  });
  // The squares are one stop of the keyboard, then the arrows move inside.
  document.addEventListener('keydown', e => {
    const q = e.target.closest?.('.cells .q'), d = { ArrowRight: 1, ArrowLeft: -1, ArrowDown: 'down', ArrowUp: 'up' }[e.key];
    if (!q || !d) return;
    e.preventDefault();
    const all = $$('.q', q.parentNode), i = all.indexOf(q), line = all.filter(x => x.offsetTop === all[0].offsetTop).length;
    const to = all[i + (d === 'down' ? line : d === 'up' ? -line : d)];
    if (to) { q.tabIndex = -1; to.tabIndex = 0; to.focus(); }
  });

  // --- what belongs to one piece of page, done again when it is replaced
  const wire = el => {
    const all = s => [...(el.matches?.(s) ? [el] : []), ...$$(s, el)];
    // filters: apply on change, short addresses
    all('form[data-auto]').forEach(f => f.addEventListener('change', e => {
      if (e.target.matches('select,input[type=checkbox],input[type=radio]')) f.requestSubmit();
    }));
    all('form[data-auto],form[method=get]').forEach(f => f.addEventListener('submit', () => {
      $$('input,select', f).forEach(i => { if (!i.value && i.name) i.disabled = true; });
      setTimeout(() => $$('[disabled]', f).forEach(i => { i.disabled = false; }), 50);
    }));

    // selection of rows
    const bulk = all('.bulk')[0];
    if (bulk) {
      const lines = $$('input[data-row]', el), every = $('input[data-all]', el);
      const show = () => {
        const n = lines.filter(r => r.checked).length;
        bulk.classList.toggle('on', n > 0);
        $$('[data-n]', bulk).forEach(x => { x.textContent = n; });
        $('[data-one]', bulk).hidden = n !== 1; $('[data-many]', bulk).hidden = n === 1;
        if (every) { every.checked = n > 0 && n === lines.length; every.indeterminate = n > 0 && n < lines.length; }
      };
      every?.addEventListener('change', () => { lines.forEach(r => { r.checked = every.checked; }); show(); });
      let last = null;
      lines.forEach((r, i) => r.addEventListener('click', e => {
        if (e.shiftKey && last !== null) lines.slice(Math.min(last, i), Math.max(last, i) + 1).forEach(x => { x.checked = r.checked; });
        last = i; show();
      }));
      show();
    }

    // country names in the language of the page
    if (window.Intl?.DisplayNames) {
      const names = new Intl.DisplayNames([root.lang], { type: 'region' });
      all('[data-iso]').forEach(x => {
        let name; try { name = names.of(x.dataset.iso); } catch (e) { return; }
        if (x.dataset.count !== undefined) x.dataset.tip = `${name} : ${x.dataset.count}`; else x.textContent = name;
      });
    }

    // the end date is only asked when the decision needs it
    all('select[data-until]').forEach(s => {
      const f = s.form, go = e => {
        const v = s.value, n = $('[data-reason]', f), d = $('[data-date]', f);
        if (n) n.hidden = v === 'remediate';
        if (!d) return;
        const i = $('input', d), risk = v === 'risk_accepted';
        d.hidden = v === 'remediate' || v === 'let_expire'; i.required = risk; $('[data-optional]', d).hidden = risk;
        if (e) i.value = risk || v === 'intended' ? i.dataset.default : '';   // only an accepted risk must end
      };
      s.addEventListener('change', go); go();
    });

    // fields shown for some choices only, groups of domains
    all('select[data-how]').forEach(s => {
      const go = () => $$('[data-when]', s.form).forEach(x => { x.hidden = !x.dataset.when.split(' ').includes(s.value); });
      s.addEventListener('change', go); go();
    });
    all('form[data-choices]').forEach(f => {
      const go = () => $$('[data-if]', f).forEach(x => { x.hidden = !x.dataset.if.split(' ').includes($('.choice input:checked,input[name=kind]:checked', f)?.value); });
      f.addEventListener('change', go); go();
    });
    all('[data-tick]').forEach(b => b.addEventListener('click', () => {
      const ids = b.dataset.tick.split(' '), boxes = ids.map(i => $(`input[name=domain][value="${i}"]`)).filter(Boolean);
      const some = boxes.some(x => !x.checked);
      boxes.forEach(x => { x.checked = some; });
    }));

    // running scans: the page or the record follows them
    all('[data-poll]').forEach(x => {
      const before = x.dataset.state;
      const go = async () => {
        if (!x.isConnected) { clearInterval(timer); return; }
        if (document.hidden) return;
        let d; try { const r = await fetch(x.dataset.poll, { headers: { Accept: 'application/json' } }); if (!r.ok) return; d = await r.json(); } catch (e) { return; }
        const live = $('[data-live]'); if (live && d.text !== undefined) { live.hidden = !d.running; const l = $('[data-live-text]'); if (l) l.textContent = d.text; }
        (d.scans || []).forEach(s => {
          const p = $(`[data-scan="${s.id}"]`); if (!p) return;
          $('.prog i', p).style.width = s.percent + '%'; $('[data-step]', p).textContent = s.step; $('[data-count]', p).textContent = s.count; $('[data-since]', p).textContent = s.since;
        });
        const mine = (d.scans || []).find(s => String(s.id) === x.dataset.watch);   // the page of one scan follows its steps
        if (before === undefined || (String(d.state) === before && !(mine && mine.mark !== x.dataset.mark)) || $('dialog[open]') || typing(document.activeElement)?.closest('main,.side')) return;
        if (side?.contains(x)) { const res = await fetch(shown, { headers: { 'X-Side': '1' } }); if (res.ok) { await fill(res, shown); renew(); } } else if (side && !side.hidden) renew(); else location.reload();
      };
      const timer = setInterval(go, 6000); if (before === undefined) go();
    });
  };
  messages(document); wire(document);
})();
