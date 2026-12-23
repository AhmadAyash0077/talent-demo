// Access rules for the shared demo. The server decides what each account
// may see and change; the page never receives other families' data.
import crypto from 'node:crypto';

const ADMIN_PHONE = '0500000999';
const clone = (x) => JSON.parse(JSON.stringify(x));
const same = (a, b) => JSON.stringify(a) === JSON.stringify(b);

// ---------- identity ----------
export const SUPPORT_PHONE = 'support'; // the service provider's temporary login, only while the manager's approval lasts
export function supportActive(db, now = Date.now()) {
  const a = db.support && db.support.active;
  return a && Number(a.until) > now ? a : null;
}
export function rolesFor(db, phone) {
  if (phone === SUPPORT_PHONE) return supportActive(db) ? [{ type: 'admin', phone, support: true }] : [];
  const roles = [];
  const coach = db.coaches.find((c) => c.phone === phone);
  if (coach) roles.push({ type: 'coach', id: coach.id, phone });
  if (db.parents[phone]) roles.push({ type: 'parent', phone });
  const acc = (db.accountants || []).find((a) => a.phone === phone);
  if (acc) roles.push({ type: 'accountant', id: acc.id, phone });
  if (phone === ADMIN_PHONE) roles.push({ type: 'admin', phone });
  return roles;
}

export function resolveIdentity(db, phone, roleType) {
  if (!phone) return { type: 'guest' };
  const role = rolesFor(db, phone).find((r) => r.type === roleType);
  if (!role) throw httpError(403, 'هذا الحساب ما عنده هالصلاحية.');
  return role;
}

export function httpError(status, message) {
  const e = new Error(message); e.status = status; return e;
}

// ---------- tokens (HMAC, no third-party auth needed for the demo) ----------
const b64u = (buf) => Buffer.from(buf).toString('base64url');
export function signToken(phone, secret, days = 30, exp) {
  const body = b64u(JSON.stringify({ phone, exp: exp || Date.now() + days * 864e5 }));
  const mac = b64u(crypto.createHmac('sha256', secret).update(body).digest());
  return body + '.' + mac;
}
export function readToken(token, secret) {
  if (!token || typeof token !== 'string' || !token.includes('.')) return null;
  const [body, mac] = token.split('.');
  const good = b64u(crypto.createHmac('sha256', secret).update(body).digest());
  if (mac.length !== good.length || !crypto.timingSafeEqual(Buffer.from(mac), Buffer.from(good))) return null;
  try {
    const p = JSON.parse(Buffer.from(body, 'base64url').toString());
    return p.exp > Date.now() ? p.phone : null;
  } catch { return null; }
}

// ---------- encryption at rest ----------
const keyOf = (secret) => crypto.createHash('sha256').update('state:' + secret).digest();
export function encrypt(obj, secret) {
  const iv = crypto.randomBytes(12);
  const c = crypto.createCipheriv('aes-256-gcm', keyOf(secret), iv);
  const data = Buffer.concat([c.update(JSON.stringify(obj), 'utf8'), c.final()]);
  return Buffer.concat([iv, c.getAuthTag(), data]);
}
export function decrypt(buf, secret) {
  const iv = buf.subarray(0, 12), tag = buf.subarray(12, 28), data = buf.subarray(28);
  const d = crypto.createDecipheriv('aes-256-gcm', keyOf(secret), iv);
  d.setAuthTag(tag);
  return JSON.parse(Buffer.concat([d.update(data), d.final()]).toString('utf8'));
}

// ---------- what each account receives ----------
const COLL_ARRAY = ['coaches', 'players', 'tickets', 'payments', 'events', 'awards', 'pending'];
const COLL_MAP = ['parents', 'threads'];

function coachPublic(c) { return { id: c.id, n: c.n, b: c.b, cats: c.cats, inbox: [] }; }
function playerStub(db, p) {
  const honor = db.parents[p.parent]?.honor;
  return { id: p.id, stub: true, n: honor ? p.n : null, cat: p.cat, b: p.b, coach: p.coach, parent: null,
    att: '', skills: {}, note: '', sub: {}, notifs: [], history: [] };
}

// the accountant works on money only: no attendance, ratings, notes, messages or parents' phones
function playerFinance(p) {
  return { id: p.id, n: p.n, cat: p.cat, b: p.b, coach: p.coach, parent: p.parent ? 'f' + crypto.createHash('sha256').update('fam:' + p.parent).digest('hex').slice(0, 10) : null,
    att: '', skills: {}, note: '', sub: clone(p.sub || {}), notifs: [], history: [], since: p.since };
}

export function viewFor(db, who) {
  if (who.type === 'admin') {
    const all = clone(db); delete all.accounts;
    all.audit = (db.audit || []).slice(0, 200); // the full log is in the backup file
    return all;
  }
  if (who.type === 'accountant') {
    return { week: db.week, month: db.month, prices: clone(db.prices), offers: clone(db.offers || []), coupons: clone(db.coupons || []),
      support: null, coaches: db.coaches.map(coachPublic), players: db.players.map(playerFinance), parents: {}, threads: {},
      tickets: [], payments: clone(db.payments), events: [], awards: [], pending: [], coachLog: {},
      accountants: (db.accountants || []).filter((a) => a.id === who.id).map(clone) };
  }
  const base = { week: db.week, month: db.month, prices: db.prices, support: null,
    coaches: db.coaches.map(coachPublic), players: [], parents: {}, threads: {},
    tickets: [], payments: [], events: [], awards: [], pending: [], coachLog: {}, offers: clone(db.offers || []) };
  if (who.type === 'guest') {
    base.events = db.events.filter((e) => !e.team).map(clone);
    return base;
  }
  const mine = who.type === 'coach'
    ? db.players.filter((p) => p.coach === who.id)
    : db.players.filter((p) => p.parent === who.phone);
  const mineIds = new Set(mine.map((p) => p.id));
  const awarded = new Set(db.awards.map((a) => a.pid));
  base.players = [
    ...mine.map(clone),
    ...db.players.filter((p) => !mineIds.has(p.id) && awarded.has(p.id)).map((p) => playerStub(db, p)),
  ];
  base.awards = clone(db.awards);
  for (const p of mine) {
    if (db.threads[p.id]) base.threads[p.id] = clone(db.threads[p.id]);
    if (p.parent && db.parents[p.parent]) base.parents[p.parent] = clone(db.parents[p.parent]);
  }
  if (who.type === 'coach') {
    const me = db.coaches.find((c) => c.id === who.id);
    base.coaches = db.coaches.map((c) => (c.id === who.id ? clone(me) : coachPublic(c)));
    base.tickets = db.tickets.filter((t) => t.coachId === who.id).map(clone);
    base.coachLog = { [who.id]: clone((db.coachLog || {})[who.id] || []) };
    base.events = db.events.filter((e) => !e.team || e.team === who.id).map(clone);
  } else {
    base.parents[who.phone] = clone(db.parents[who.phone]);
    base.tickets = db.tickets.filter((t) => t.phone === who.phone).map(clone);
    base.payments = db.payments.filter((x) => mineIds.has(x.pid)).map(clone);
    const teams = new Set(mine.map((p) => p.coach));
    base.events = db.events.filter((e) => !e.team || teams.has(e.team)).map((e) => {
      const c = clone(e);
      if (c.team) {
        c.squad = (c.squad || []).filter((id) => mineIds.has(id));
        c.rsvp = Object.fromEntries(Object.entries(c.rsvp || {}).filter(([id]) => mineIds.has(id)));
      }
      return c;
    });
  }
  return base;
}

// ---------- applying changes from a page ----------
const PREPEND = new Set(['notifs', 'inbox']);
const APPEND = new Set(['msgs', 'history', 'replies', 'requests', 'log']);
const KEYMERGE = new Set(['rsvp', 'unread', 'skills']);

// three-way merge of one record: only fields the page changed are touched,
// and list fields only gain the new entries (nobody's messages get wiped)
function mergeRecord(server, before, after, allowed) {
  const out = clone(server);
  const keys = new Set([...Object.keys(before || {}), ...Object.keys(after || {})]);
  for (const k of keys) {
    const b = before?.[k], a = after?.[k];
    if (same(b, a)) continue;
    if (allowed && !allowed.has(k)) throw httpError(403, 'تعديل غير مسموح لهذا الحساب.');
    if (Array.isArray(a) && (PREPEND.has(k) || APPEND.has(k))) {
      const seen = new Set((b || []).map((x) => JSON.stringify(x)));
      const added = a.filter((x) => !seen.has(JSON.stringify(x)));
      const cur = Array.isArray(out[k]) ? out[k] : [];
      out[k] = PREPEND.has(k) ? [...added, ...cur] : [...cur, ...added];
      // edits/removals inside a list are only honoured when the page owns the record fully
      if (!allowed && (b || []).some((x) => !a.some((y) => same(x, y)))) out[k] = a;
    } else if (KEYMERGE.has(k) && a && typeof a === 'object' && !Array.isArray(a)) {
      const cur = { ...(out[k] || {}) };
      for (const sk of new Set([...Object.keys(b || {}), ...Object.keys(a)])) {
        if (same(b?.[sk], a[sk])) continue;
        if (a[sk] === undefined) delete cur[sk]; else cur[sk] = a[sk];
      }
      out[k] = cur;
    } else if (a === undefined) {
      delete out[k];
    } else {
      out[k] = a;
    }
  }
  return out;
}

const keyOfItem = (coll, item) => (COLL_MAP.includes(coll) ? null : item.id);

const SINGLE = ['support', 'prices', 'offers', 'coupons', 'accountants']; // admin-only settings, replaced whole
function getItem(db, coll, key) {
  if (SINGLE.includes(coll)) return db[coll];
  if (COLL_MAP.includes(coll)) return db[coll][key];
  return db[coll].find((x) => x.id === key);
}
function putItem(db, coll, key, val) {
  if (SINGLE.includes(coll)) { db[coll] = val; return; }
  if (COLL_MAP.includes(coll)) { if (val === null) delete db[coll][key]; else db[coll][key] = val; return; }
  const i = db[coll].findIndex((x) => x.id === key);
  if (val === null) { if (i >= 0) db[coll].splice(i, 1); return; }
  if (i >= 0) db[coll][i] = val; else if (coll === 'pending' || coll === 'tickets' || coll === 'payments') db[coll].unshift(val); else db[coll].push(val);
}

// may this account create / change / delete this record, and which fields?
function rule(db, who, coll, key, server, after) {
  const deny = () => { throw httpError(403, 'هذا الحساب ما يقدر يعدّل هالبيانات.'); };
  const create = !server, del = after === null;
  if (who.type === 'admin') return null; // everything, full replace semantics
  const owns = (pid) => {
    const p = db.players.find((x) => x.id === pid);
    if (!p) return false;
    return who.type === 'coach' ? p.coach === who.id : p.parent === who.phone;
  };
  if (who.type === 'guest') {
    if (coll === 'pending' && create && !del) return 'create';
    deny();
  }
  if (who.type === 'accountant') {
    // payments in full; on a player only the subscription, receipts and the history line
    if (coll === 'payments') { if (del) deny(); return create ? 'create' : null; }
    if (coll === 'players' && !create && !del) return new Set(['sub', 'notifs', 'history']);
    deny();
  }
  switch (coll) {
    case 'players':
      if (create || del || !owns(key)) deny();
      return new Set(who.type === 'coach' ? ['att', 'skills', 'note', 'notifs', 'history'] : ['sub', 'notifs']);
    case 'parents':
      if (who.type === 'parent' && key === who.phone && !create && !del) return new Set(['consent', 'honor']);
      deny();
    case 'coaches':
      if (create || del) deny();
      if (who.type === 'coach' && key === who.id) return new Set(['inbox']);
      return new Set(['inbox']); // others may only drop a note into a coach's inbox
    case 'threads':
      if (del || !owns(key)) deny();
      return create ? 'create' : new Set(['msgs', 'unread']);
    case 'tickets':
      if (create && !del) return 'create';
      deny();
    case 'payments':
      if (who.type === 'parent' && create && !del && owns(after.pid)) return 'create';
      deny();
    case 'awards':
      if (who.type === 'coach' && create && !del && after.coach === who.id && owns(after.pid)) return 'create';
      deny();
    case 'events': {
      if (who.type === 'coach') {
        const team = (server || after)?.team;
        if (team !== who.id || (after && after.team !== who.id)) deny();
        return del ? 'delete' : create ? 'create' : null;
      }
      if (create || del) deny();
      return new Set(['rsvp']);
    }
    case 'pending':
      if (create && !del) return 'create';
      deny();
    default:
      deny();
  }
}

export function applyChanges(db, who, changes) {
  if (!Array.isArray(changes)) throw httpError(400, 'طلب غير صحيح.');
  if (changes.length > 60) throw httpError(413, 'تغييرات كثيرة في طلب واحد.');
  const next = clone(db);
  for (const ch of changes) {
    const { c: coll, k: key, before = null, after = null } = ch || {};
    if (![...COLL_ARRAY, ...COLL_MAP, ...SINGLE].includes(coll)) throw httpError(400, 'طلب غير صحيح.');
    if (SINGLE.includes(coll)) {
      if (who.type !== 'admin') throw httpError(403, 'هذي للإدارة بس.');
      if (coll === 'prices' && (!after || typeof after !== 'object' || Array.isArray(after))) throw httpError(400, 'طلب غير صحيح.');
      if ((coll === 'offers' || coll === 'coupons' || coll === 'accountants') && !Array.isArray(after)) throw httpError(400, 'طلب غير صحيح.');
      if (coll === 'accountants' && after.some((a) => !a || !/^05\d{8}$/.test(String(a.phone)) || !String(a.n || '').trim())) throw httpError(400, 'بيانات المحاسب غير صحيحة.');
      putItem(next, coll, key, clone(after));
      continue;
    }
    const server = getItem(next, coll, key) || null;
    const r = rule(next, who, coll, key, server, after);
    if (r === 'create' || (server === null && after)) {
      if (server) continue; // already exists: ignore duplicate create
      const item = clone(after);
      if (coll === 'tickets') { if (who.type === 'parent') item.phone = who.phone; if (who.type === 'coach') item.coachId = who.id; }
      if (coll === 'events' && who.type === 'parent') throw httpError(403, 'غير مسموح.');
      if (coll === 'pending') { item.w = 'الآن'; if (JSON.stringify(item).length > 2000) throw httpError(413, 'طلب كبير.'); }
      if (coll === 'payments') {
        if (item.disc && item.disc.code) {
          const c = couponState(next, item.disc.code);
          if (!c.ok) throw httpError(400, c.why);
          const sub = Number(item.disc.base) || 0, cap = c.coupon.pct ? Math.round(sub * c.coupon.pct / 100) : Math.min(sub, Number(c.coupon.amt) || 0);
          if ((Number(item.disc.cpn) || 0) > cap) throw httpError(400, 'خصم الكوبون أكبر من المسموح.');
          item.disc.code = c.coupon.code;
        }
        if (who.type === 'accountant') item.by = 'المحاسب: ' + ((next.accountants || []).find((a) => a.id === who.id)?.n || '');
      }
      putItem(next, coll, key, item);
    } else if (after === null) {
      if (r !== null && r !== 'delete') throw httpError(403, 'الحذف غير مسموح.');
      putItem(next, coll, key, null);
    } else if (r === null && (who.type === 'admin' || who.type === 'accountant')) {
      const merged = before ? mergeRecord(server, before, after, null) : clone(after);
      if (coll === 'payments' && who.type === 'accountant' && merged.status !== server.status) merged.by = 'المحاسب: ' + ((next.accountants || []).find((a) => a.id === who.id)?.n || '');
      putItem(next, coll, key, merged);
    } else {
      putItem(next, coll, key, mergeRecord(server, before, after, r instanceof Set ? r : null));
    }
  }
  return next;
}

// ---------- coach check-in / check-out (time comes from the server, not the phone) ----------
export function riyadhNow(now = new Date()) {
  const f = new Intl.DateTimeFormat('en-CA', { timeZone: 'Asia/Riyadh', year: 'numeric', month: '2-digit', day: '2-digit', hour: '2-digit', minute: '2-digit', hourCycle: 'h23' });
  const p = Object.fromEntries(f.formatToParts(now).map((x) => [x.type, x.value]));
  return { d: `${p.year}-${p.month}-${p.day}`, t: `${p.hour}:${p.minute}` };
}
export function clockCoach(db, who, kind, now) {
  if (who.type !== 'coach') throw httpError(403, 'تسجيل الحضور للمدربين بس.');
  if (kind !== 'in' && kind !== 'out') throw httpError(400, 'طلب غير صحيح.');
  const next = clone(db);
  next.coachLog = next.coachLog || {};
  const log = next.coachLog[who.id] = next.coachLog[who.id] || [];
  const { d, t } = riyadhNow(now);
  const today = log.find((x) => x.d === d);
  if (kind === 'in') {
    if (today) throw httpError(400, 'سجلت حضورك اليوم من قبل.');
    log.push({ d, in: t, out: null });
  } else {
    if (!today) throw httpError(400, 'سجّل حضورك أول.');
    if (today.out) throw httpError(400, 'سجلت انصرافك اليوم من قبل.');
    today.out = t;
  }
  if (log.length > 400) log.splice(0, log.length - 400);
  return next;
}

// ---------- coupons ----------
export function couponState(db, code) {
  const k = String(code || '').trim().toUpperCase();
  if (!k || k.length > 24) return { ok: false, why: 'اكتب كود الخصم.' };
  const c = (db.coupons || []).find((x) => String(x.code).toUpperCase() === k);
  if (!c || !c.active) return { ok: false, why: 'كود الخصم غير صحيح أو موقوف.' };
  if (c.until && c.until < riyadhNow().d) return { ok: false, why: 'كود الخصم منتهي.' };
  const used = (db.payments || []).filter((x) => x.disc && String(x.disc.code || '').toUpperCase() === k && x.status !== 'مرفوض').length;
  if (c.max && used >= Number(c.max)) return { ok: false, why: 'كود الخصم استُخدم بالكامل.' };
  return { ok: true, coupon: c, used };
}

// ---------- audit log: written by the server only, nobody can edit it from a page ----------
const COLL_AR = { players: 'لاعب', coaches: 'مدرب', payments: 'دفعة', events: 'فعالية', awards: 'جائزة', tickets: 'بلاغ',
  pending: 'طلب تسجيل', parents: 'ولي أمر', threads: 'محادثة', support: 'وصول الدعم الفني', prices: 'الأسعار والباقات',
  offers: 'العروض', coupons: 'كوبونات الخصم', accountants: 'المحاسبين' };
function actorOf(db, who) {
  if (who.support) return 'الدعم الفني · مقدّم الخدمة';
  if (who.type === 'provider') return 'مقدّم الخدمة';
  if (who.type === 'admin') return 'مدير الأكاديمية';
  if (who.type === 'coach') return 'المدرب ' + (db.coaches.find((c) => c.id === who.id)?.n || '');
  if (who.type === 'accountant') return 'المحاسب ' + ((db.accountants || []).find((a) => a.id === who.id)?.n || '');
  if (who.type === 'parent') return 'ولي الأمر ' + (db.parents[who.phone]?.n || '');
  return 'زائر';
}
function stamp() { const n = riyadhNow(); return { d: n.d, t: n.t }; }
export function auditNote(db, who, op, text) {
  db.audit = [{ id: crypto.randomBytes(5).toString('hex'), ...stamp(), who: actorOf(db, who), r: who.type, op, txt: text }, ...(db.audit || [])].slice(0, 1000);
}
function labelOf(db, coll, key, rec) {
  if (coll === 'players') return rec?.n || '';
  if (coll === 'payments') { const p = db.players.find((x) => x.id === rec?.pid); return '#' + key + (p ? ' · ' + p.n : '') + (rec?.amount ? ' · ' + rec.amount + ' ريال' : ''); }
  if (coll === 'coaches') return rec?.n || '';
  if (coll === 'events') return rec?.t || rec?.n || '';
  if (coll === 'pending') return rec?.n || '';
  if (coll === 'threads') { const p = db.players.find((x) => x.id === key); return p ? p.n : ''; }
  return '';
}
const FIELD_AR = { sub: 'الاشتراك', att: 'الحضور', skills: 'التقييم', note: 'ملاحظة المدرب', notifs: 'إشعار', history: 'السجل', coach: 'المدرب',
  status: 'الحالة', amount: 'المبلغ', rest: 'الباقي', consent: 'الموافقة', honor: 'لوحة الشرف', inbox: 'تنبيه', msgs: 'رسالة', rsvp: 'تأكيد حضور',
  b: 'الفرع', cat: 'الفئة', n: 'الاسم', phone: 'الجوال', parent: 'ولي الأمر', squad: 'القائمة', replies: 'رد',
  renew: 'سعر التجديد', new: 'سعر الاشتراك الجديد', uniform: 'سعر الطقم', socks: 'سعر الشراب', m3: 'باقة ٣ شهور', m6: 'باقة ٦ شهور', m12: 'باقة ١٢ شهر', sib: 'خصم الإخوان', on: 'الحالة', until: 'المدة' };
export function auditFor(before, after, who, changes) {
  const out = [], s = stamp(), by = actorOf(after, who);
  for (const ch of changes || []) {
    const { c: coll, k: key } = ch || {};
    const was = SINGLE.includes(coll) ? before[coll] : COLL_MAP.includes(coll) ? before[coll]?.[key] : (before[coll] || []).find((x) => x.id === key);
    const now = SINGLE.includes(coll) ? after[coll] : COLL_MAP.includes(coll) ? after[coll]?.[key] : (after[coll] || []).find((x) => x.id === key);
    if (same(was, now)) continue;
    if (SINGLE.includes(coll) && (Array.isArray(was) || Array.isArray(now))) { // a settings list: one line per item that changed
      const a = new Map((was || []).map((x) => [x.id, x])), b = new Map((now || []).map((x) => [x.id, x]));
      const name = (x) => coll === 'coupons' ? String(x.code || '') : String(x.n || '');
      const what = (x) => coll === 'coupons' ? (x.pct ? 'خصم ' + x.pct + '٪' : 'خصم ' + x.amt + ' ريال') + (x.active === false ? ' · موقوف' : '')
        : coll === 'offers' ? (x.months + ' شهور بـ ' + x.price + ' ريال') + (x.active === false ? ' · موقوف' : '') : '';
      const row = (op, x, extra) => out.push({ id: crypto.randomBytes(5).toString('hex'), ...s, who: by, r: who.type, op, c: coll, k: String(x.id || ''), n: name(x), f: [], x: extra });
      for (const [id, x] of b) { const o = a.get(id); if (!o) row('create', x, what(x)); else if (!same(o, x)) row('update', x, what(x)); }
      for (const [id, o] of a) if (!b.has(id)) row('delete', o, '');
      continue;
    }
    const op = !was ? 'create' : !now ? 'delete' : 'update';
    let fields = [];
    if (op === 'update' && was && now && typeof was === 'object' && !Array.isArray(was)) {
      fields = [...new Set([...Object.keys(was), ...Object.keys(now)])].filter((f) => !same(was[f], now[f]));
      if (coll === 'threads' && fields.every((f) => f === 'unread')) continue; // reading a message is not an operation
    }
    let extra = '';
    if (coll === 'payments' && op === 'update' && was?.status !== now?.status) extra = 'الحالة: ' + (was?.status || '') + ' ← ' + (now?.status || '');
    if (coll === 'players' && fields.includes('sub') && now?.sub?.freeze && !was?.sub?.freeze) extra = 'تجميد الاشتراك';
    if (coll === 'players' && fields.includes('sub') && was?.sub?.freeze && !now?.sub?.freeze) extra = 'إلغاء التجميد';
    out.push({ id: crypto.randomBytes(5).toString('hex'), ...s, who: by, r: who.type, op, c: coll, k: String(key ?? ''),
      n: labelOf(after, coll, key, now || was), f: fields.slice(0, 6).map((f) => FIELD_AR[f] || f), x: extra });
  }
  return out.slice(0, 60);
}

// ---------- restore: only a backup made by this app, with the shape the app expects ----------
export function validateRestore(b) {
  const bad = () => { throw httpError(400, 'هذا الملف مو نسخة احتياطية صالحة من التطبيق.'); };
  if (!b || b.app !== 'talent' || b.v !== 1 || !b.data || typeof b.data !== 'object') bad();
  const d = clone(b.data);
  for (const k of COLL_ARRAY) if (!Array.isArray(d[k])) bad();
  for (const k of COLL_MAP) if (!d[k] || typeof d[k] !== 'object' || Array.isArray(d[k])) bad();
  if (JSON.stringify(d).length > 4e6) throw httpError(413, 'الملف كبير.');
  delete d.accounts; delete d.audit;
  return d;
}

// ---- the service provider's monthly bill: counts only, never a name or any player's data
export const PER_PLAYER = 5; // riyals per active player per month (same as the manager's billing card)
export function providerBill(db) {
  const ps = db.players || [];
  const active = ps.filter((p) => (p.sub && p.sub.st) !== 'bad');
  const byBranch = {};
  for (const p of active) byBranch[p.b || 'بدون فرع'] = (byBranch[p.b || 'بدون فرع'] || 0) + 1;
  return { active: active.length, total: ps.length, perPlayer: PER_PLAYER, amount: active.length * PER_PLAYER, byBranch };
}

// ---- maintenance requests and support access: the manager decides, the provider never edits this directly
export const SUPPORT_HOURS = [1, 2, 4, 8, 24];
const AR_DIGITS = (x) => String(x).replace(/\d/g, (d) => '٠١٢٣٤٥٦٧٨٩'[d]);
export function whenLabel(now = new Date()) {
  const n = riyadhNow(now); const [h, m] = n.t.split(':').map(Number);
  return AR_DIGITS(n.d.slice(5).split('-').reverse().join('/')) + ' · ' + AR_DIGITS(((h + 11) % 12 + 1) + ':' + String(m).padStart(2, '0')) + (h < 12 ? ' ص' : ' م');
}
function supportOf(db) {
  const sp = db.support || {};
  return { active: sp.active || null, requests: sp.requests || [], log: sp.log || [], tickets: sp.tickets || [] };
}
export function providerSupport(db, now = Date.now()) {
  const sp = supportOf(db), a = supportActive(db, now);
  const pending = sp.requests.find((r) => r.status === 'بانتظار الموافقة');
  return {
    tickets: sp.tickets.filter((t) => t.status !== 'تم').slice(0, 20).map((t) => ({ id: t.id, text: t.text, w: t.w })),
    pending: pending ? { reason: pending.reason, hours: pending.hours, w: pending.w } : null,
    active: a ? { reason: a.reason, hours: a.hours, until: a.until } : null,
    last: sp.log.slice(0, 5).map((l) => ({ t: l.t, w: l.w })),
  };
}
export function supportAct(db, who, act, input, now = Date.now()) {
  const next = clone(db);
  const sp = next.support = supportOf(next);
  const w = whenLabel(new Date(now));
  const text = (v, min, max, what) => { const t = String(v || '').trim().replace(/\s+/g, ' '); if (t.length < min || t.length > max) throw httpError(400, what); return t; };
  if (act === 'request') {
    if (who.type !== 'provider') throw httpError(403, 'هذا لمقدّم الخدمة بس.');
    if (supportActive(next, now)) throw httpError(400, 'عندك وصول مفتوح الحين.');
    if (sp.requests.some((r) => r.status === 'بانتظار الموافقة')) throw httpError(400, 'عندك طلب ينتظر موافقة المدير.');
    const hours = Number(input.hours);
    if (!SUPPORT_HOURS.includes(hours)) throw httpError(400, 'اختر مدة من القائمة.');
    const reason = text(input.reason, 5, 300, 'اكتب سبب الدخول (من ٥ إلى ٣٠٠ حرف).');
    sp.requests = [{ id: now, reason, hours, w, status: 'بانتظار الموافقة' }, ...sp.requests].slice(0, 50);
    auditNote(next, who, 'support', 'طلب وصول دعم فني ' + hours + ' ساعة: ' + reason);
    return next;
  }
  if (act === 'finish') {
    // the provider says the maintenance is done: access closes now, it can never be extended this way
    if (!who.support) throw httpError(403, 'هذا للدعم الفني بس.');
    if (!sp.active) throw httpError(400, 'ما فيه وصول مفتوح.');
    sp.active = null;
    sp.log = [{ t: 'انتهت الصيانة وقفل الدخول بطلب مقدّم الخدمة', who: 'مقدّم الخدمة', w }, ...sp.log].slice(0, 100);
    auditNote(next, who, 'support', 'مقدّم الخدمة أنهى الصيانة وقفل الدخول');
    return next;
  }
  if (who.type !== 'admin' || who.support) throw httpError(403, 'هذا لمدير الأكاديمية بس.');
  if (act === 'ticket') {
    const t = text(input.text, 5, 500, 'اكتب المشكلة (من ٥ إلى ٥٠٠ حرف).');
    sp.tickets = [{ id: now, text: t, w, status: 'جديد' }, ...sp.tickets].slice(0, 50);
    auditNote(next, who, 'support', 'طلب صيانة: ' + t);
    // the manager asking for maintenance is also the approval to get in, for the time they pick
    const hours = Number(input.hours);
    if (hours) {
      if (!SUPPORT_HOURS.includes(hours)) throw httpError(400, 'اختر مدة من القائمة.');
      sp.requests = sp.requests.map((r) => r.status === 'بانتظار الموافقة' ? { ...r, status: 'تمت الموافقة' } : r);
      sp.active = { id: now, reason: t, hours, from: now, until: now + hours * 3600e3, w };
      sp.log = [{ t: 'وصول دعم فني لمدة ' + AR_DIGITS(hours) + ' ساعة: ' + t, who: 'بطلب صيانة من مدير الأكاديمية', w }, ...sp.log].slice(0, 100);
      auditNote(next, who, 'support', 'فتح وصول الدعم الفني ' + hours + ' ساعة مع طلب الصيانة');
    }
    return next;
  }
  if (act === 'ticketDone') {
    const t = sp.tickets.find((x) => x.id === Number(input.id)); if (!t) throw httpError(404, 'الطلب غير موجود.');
    t.status = 'تم'; t.doneW = w;
    auditNote(next, who, 'support', 'إغلاق طلب صيانة: ' + t.text);
    return next;
  }
  if (act === 'decide') {
    const r = sp.requests.find((x) => x.id === Number(input.id) && x.status === 'بانتظار الموافقة'); if (!r) throw httpError(404, 'الطلب غير موجود أو انتهى.');
    if (input.ok) {
      r.status = 'تمت الموافقة';
      sp.active = { id: r.id, reason: r.reason, hours: r.hours, from: now, until: now + r.hours * 3600e3, w };
      sp.log = [{ t: 'وصول دعم فني لمدة ' + AR_DIGITS(r.hours) + ' ساعة: ' + r.reason, who: 'مقدّم الخدمة · بموافقة مدير الأكاديمية', w }, ...sp.log].slice(0, 100);
      auditNote(next, who, 'support', 'موافقة على وصول الدعم الفني ' + r.hours + ' ساعة');
    } else {
      r.status = 'مرفوض';
      sp.log = [{ t: 'طلب وصول مرفوض: ' + r.reason, who: 'مدير الأكاديمية', w }, ...sp.log].slice(0, 100);
      auditNote(next, who, 'support', 'رفض طلب وصول الدعم الفني');
    }
    return next;
  }
  if (act === 'end') {
    if (!sp.active) throw httpError(400, 'ما فيه وصول مفتوح.');
    sp.active = null;
    sp.log = [{ t: 'انتهى وصول الدعم الفني بقرار الإدارة', who: 'مدير الأكاديمية', w }, ...sp.log].slice(0, 100);
    auditNote(next, who, 'support', 'إنهاء وصول الدعم الفني');
    return next;
  }
  throw httpError(400, 'طلب غير معروف.');
}

// ---- player photos: children's pictures, seen only by the player's own parent, their coach and the academy's management
export function photoAccess(db, who, pid, write) {
  const p = db.players.find((x) => x.id === pid);
  if (!p) throw httpError(404, 'اللاعب غير موجود.');
  if (who.type === 'admin' && !(write && who.support)) return p;
  if (who.type === 'parent' && p.parent === who.phone) return p;
  if (!write && who.type === 'coach' && p.coach === who.id) return p;
  throw httpError(403, write ? 'صورة اللاعب يغيّرها ولي أمره أو الإدارة بس.' : 'ما تقدر تشوف صورة هذا اللاعب.');
}
export function setPhotoVersion(db, who, pid, v) {
  const next = clone(db);
  const p = next.players.find((x) => x.id === pid);
  p.photo = v || null;
  auditNote(next, who, 'photo', (v ? 'تحديث صورة اللاعب ' : 'حذف صورة اللاعب ') + p.n);
  return next;
}
