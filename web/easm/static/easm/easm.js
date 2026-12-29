/* EASM interface. Every page works from the server; this file only makes it nicer:
   theme, language, menus, confirmations, selections, tooltips, running scans. */
(() => {
  const root = document.documentElement;
  const $ = (s, el = document) => el.querySelector(s);
  const $$ = (s, el = document) => [...el.querySelectorAll(s)];
  const keep = (k, v) => { document.cookie = `easm_${k}=${v};path=/;max-age=31536000;samesite=lax${location.protocol === 'https:' ? ';secure' : ''}`; };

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
  $('[data-fold]')?.addEventListener('click', () => {
    const v = root.dataset.nav === 'mini' ? 'full' : 'mini';
    root.dataset.nav = v; keep('nav', v);
  });
  $('[data-project]')?.addEventListener('change', e => { location.href = e.target.value; });

  // --- menus and keyboard
  document.addEventListener('click', e => $$('details.menu[open]').forEach(d => { if (!d.contains(e.target)) d.open = false; }));
  document.addEventListener('keydown', e => {
    if (e.key === 'Escape') $$('details.menu[open]').forEach(d => { d.open = false; $('summary', d).focus(); });
    if (e.key === '/' && !e.ctrlKey && !e.metaKey && !e.target.closest('input,textarea,select,[contenteditable]')) {
      e.preventDefault(); $('#find')?.focus();
    }
  });

  // --- messages
  document.addEventListener('click', e => { if (e.target.closest('[data-close]')) e.target.closest('.msg').remove(); });

  // --- filters: apply on change
  $$('form[data-auto]').forEach(f => f.addEventListener('change', e => {
    if (e.target.matches('select,input[type=checkbox],input[type=radio]')) f.requestSubmit();
  }));
  $$('form[data-auto],form[method=get]').forEach(f => f.addEventListener('submit', () => {
    $$('input,select', f).forEach(i => { if (!i.value && i.name) i.disabled = true; });   // short addresses
    setTimeout(() => $$('[disabled]', f).forEach(i => { i.disabled = false; }), 50);
  }));

  // --- confirmations
  const box = $('#ask');
  document.addEventListener('submit', e => {
    const f = e.target, by = e.submitter;
    const text = by?.dataset.confirm || f.dataset.confirm;
    if (text && !f.dataset.sure && box) {
      e.preventDefault();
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
      if (f.dataset.sent) { e.preventDefault(); return; }
      if (by?.dataset.file !== undefined) return;   // a file: the page stays as it is
      f.dataset.sent = 1;
      if (by?.dataset.wait) by.textContent = by.dataset.wait;
      setTimeout(() => { delete f.dataset.sent; delete f.dataset.sure; }, 8000);
    }
  });

  // --- selection of rows
  const bulk = $('.bulk');
  if (bulk) {
    const rows = () => $$('input[data-row]');
    const all = $('input[data-all]');
    const show = () => {
      const n = rows().filter(r => r.checked).length;
      bulk.classList.toggle('on', n > 0);
      $$('[data-n]', bulk).forEach(x => { x.textContent = n; });
      $('[data-one]', bulk).hidden = n !== 1; $('[data-many]', bulk).hidden = n === 1;
      if (all) { all.checked = n > 0 && n === rows().length; all.indeterminate = n > 0 && n < rows().length; }
    };
    all?.addEventListener('change', () => { rows().forEach(r => { r.checked = all.checked; }); show(); });
    let last = null;
    rows().forEach((r, i) => r.addEventListener('click', e => {
      if (e.shiftKey && last !== null) rows().slice(Math.min(last, i), Math.max(last, i) + 1).forEach(x => { x.checked = r.checked; });
      last = i; show();
    }));
    show();
  }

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

  // --- country names in the language of the page
  if (window.Intl?.DisplayNames) {
    const names = new Intl.DisplayNames([root.lang], { type: 'region' });
    $$('[data-iso]').forEach(el => {
      let name; try { name = names.of(el.dataset.iso); } catch (e) { return; }
      if (el.dataset.count !== undefined) el.dataset.tip = `${name} : ${el.dataset.count}`; else el.textContent = name;
    });
  }

  // --- copy, images, dialogs
  document.addEventListener('click', async e => {
    const c = e.target.closest('[data-copy]');
    if (c) {
      try { await navigator.clipboard.writeText($(c.dataset.copy).textContent); } catch (err) { return; }
      const t = c.textContent; c.textContent = c.dataset.done; setTimeout(() => { c.textContent = t; }, 1600);
    }
    const z = e.target.closest('[data-zoom]');
    if (z) { const d = $('#zoom'); $('img', d).src = z.dataset.zoom; $('[data-t]', d).textContent = z.dataset.name || ''; d.showModal(); }
    const o = e.target.closest('[data-open]');
    if (o) $(o.dataset.open).showModal();
    if (e.target.closest('[data-print]')) window.print();
    if (e.target.closest('[data-x]')) e.target.closest('dialog').close();
    if (e.target.matches('dialog')) e.target.close();
  });

  // --- the end date is only asked when the decision needs it
  $$('select[data-until]').forEach(s => {
    const f = s.form, go = e => {
      const v = s.value, n = $('[data-reason]', f), d = $('[data-date]', f);
      if (n) n.hidden = v === 'remediate';
      if (!d) return;
      const i = $('input', d), risk = v === 'risk_accepted';
      d.hidden = v === 'remediate'; i.required = risk; $('[data-optional]', d).hidden = risk;
      if (e) i.value = risk ? i.dataset.default : '';   // only an accepted risk must end
    };
    s.addEventListener('change', go); go();
  });

  // --- fields shown for some choices only, groups of domains
  $$('select[data-how]').forEach(s => {
    const go = () => $$('[data-if]', s.form).forEach(x => { x.hidden = !x.dataset.if.split(' ').includes(s.value); });
    s.addEventListener('change', go); go();
  });
  $$('[data-tick]').forEach(b => b.addEventListener('click', () => {
    const ids = b.dataset.tick.split(' '), boxes = ids.map(i => $(`input[name=domain][value="${i}"]`)).filter(Boolean);
    const on = boxes.some(x => !x.checked);
    boxes.forEach(x => { x.checked = on; });
  }));

  // --- running scans: the page follows them
  $$('[data-poll]').forEach(el => {
    const before = el.dataset.state;
    const go = async () => {
      if (document.hidden) return;
      let d; try { const r = await fetch(el.dataset.poll, { headers: { Accept: 'application/json' } }); if (!r.ok) return; d = await r.json(); } catch (e) { return; }
      const live = $('[data-live]'); if (live) { live.hidden = !d.running; const l = $('[data-live-text]'); if (l) l.textContent = d.text; }
      (d.scans || []).forEach(s => {
        const p = $(`[data-scan="${s.id}"]`); if (!p) return;
        $('.prog i', p).style.width = s.percent + '%'; $('[data-step]', p).textContent = s.step; $('[data-count]', p).textContent = s.count; $('[data-since]', p).textContent = s.since;
      });
      const mine = (d.scans || []).find(s => String(s.id) === el.dataset.watch);   // the page of one scan follows its steps
      if (before !== undefined && (String(d.state) !== before || (mine && mine.mark !== el.dataset.mark)) && !$('dialog[open]') && !document.activeElement?.closest('main input,main textarea,main select')) location.reload();
    };
    setInterval(go, 6000); if (before === undefined) go();
  });
})();
