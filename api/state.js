// Single endpoint for the shared demo: login, read my view, save my changes, reset.
import { rolesFor, resolveIdentity, httpError, signToken, readToken, encrypt, decrypt, viewFor, applyChanges, clockCoach, auditFor, auditNote, couponState, providerBill, validateRestore, providerSupport, supportAct, supportActive, SUPPORT_PHONE, whenLabel, photoAccess, setPhotoVersion } from './_core.js';
import seed from './_seed.js';
import crypto from 'node:crypto';

const pinHash = (phone, pin) => crypto.createHmac('sha256', SECRET).update(phone + ':' + pin).digest('hex');

// Production keeps the club's data; every other build (preview links, local) gets its own copy,
// so testing a new version never touches what the club is using.
const ENV = process.env.VERCEL_ENV || 'local';
const PATH = ENV === 'production' ? 'talent/state.bin' : 'talent/state-' + ENV + '.bin';
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const backoff = (n) => sleep(Math.min(200 * 2 ** n, 2000) + Math.floor(Math.random() * 150));
const SECRET = process.env.APP_SECRET || '';
const VERSION = (process.env.VERCEL_GIT_COMMIT_SHA || 'local').slice(0, 12); // open pages reload when a new version goes live
let cache = null; // { etag, db } per warm instance

async function store() {
  if (process.env.LOCAL_STATE_FILE) {
    const fs = await import('node:fs');
    const f = process.env.LOCAL_STATE_FILE;
    return {
      async read() {
        if (!fs.existsSync(f)) return null;
        const buf = fs.readFileSync(f);
        return { etag: String(fs.statSync(f).mtimeMs), db: decrypt(buf, SECRET) };
      },
      async write(db, etag) {
        if (etag && fs.existsSync(f) && String(fs.statSync(f).mtimeMs) !== etag) throw Object.assign(new Error('conflict'), { conflict: true });
        fs.writeFileSync(f, encrypt(db, SECRET));
        return String(fs.statSync(f).mtimeMs);
      },
      async photoGet(pid) { const pf = f + '.photos/' + pid + '.bin'; return fs.existsSync(pf) ? decrypt(fs.readFileSync(pf), SECRET).d : null; },
      async photoPut(pid, data) { fs.mkdirSync(f + '.photos', { recursive: true }); fs.writeFileSync(f + '.photos/' + pid + '.bin', encrypt({ d: data }, SECRET)); },
    };
  }
  const { get, put, BlobPreconditionFailedError } = await import('@vercel/blob');
  // data lives in the Frankfurt store (BLOB_READ_WRITE_TOKEN); the first read after the move copies it over
  // from the old US store (OLD_BLOB_TOKEN), which stays untouched as a backup
  const token = process.env.BLOB_READ_WRITE_TOKEN;
  const oldToken = process.env.OLD_BLOB_TOKEN || null;
  async function migrate() {
    if (!oldToken) return null;
    const r = await get(PATH, { access: 'private', useCache: false, token: oldToken });
    if (!r) return null;
    const buf = Buffer.from(await new Response(r.stream).arrayBuffer());
    const db = decrypt(buf, SECRET); // proves the copy is whole before it is written
    try { await put(PATH, buf, { access: 'private', addRandomSuffix: false, allowOverwrite: false, contentType: 'application/octet-stream', token }); }
    catch (e) { console.warn('migrate put', e.message); }
    console.log('moved academy data to the Frankfurt store');
    return db;
  }
  const photoPath = (pid) => 'talent/photos/' + (ENV === 'production' ? 'prod' : ENV) + '/' + pid + '.bin';
  return {
    async photoGet(pid) {
      const r = await get(photoPath(pid), { access: 'private', useCache: false, token });
      if (!r) return null;
      return decrypt(Buffer.from(await new Response(r.stream).arrayBuffer()), SECRET).d;
    },
    async photoPut(pid, data) {
      await put(photoPath(pid), encrypt({ d: data }, SECRET), { access: 'private', addRandomSuffix: false, allowOverwrite: true, contentType: 'application/octet-stream', token });
    },
    async read() {
      // storage can take a moment to show a fresh write everywhere: re-read a short/garbled copy
      let lastErr;
      for (let i = 0; i < 5; i++) {
        const r = await get(PATH, { access: 'private', useCache: false, token });
        if (!r) { if (await migrate()) continue; return null; }
        const buf = Buffer.from(await new Response(r.stream).arrayBuffer());
        // a compressed download reports a weak ETag (W/"..."); conditional writes need the strong form
        const etag = String(r.blob.etag || '').replace(/^W\//, '');
        try { if (buf.length >= 29) return { etag, db: decrypt(buf, SECRET) }; lastErr = new Error('short read ' + buf.length); }
        catch (e) { lastErr = e; }
        await sleep(150 * (i + 1));
      }
      throw lastErr;
    },
    async write(db, etag) {
      try {
        const res = await put(PATH, encrypt(db, SECRET), {
          access: 'private', addRandomSuffix: false, allowOverwrite: true, token,
          contentType: 'application/octet-stream', ...(etag ? { ifMatch: etag } : {}),
        });
        return res.etag;
      } catch (e) {
        if (e instanceof BlobPreconditionFailedError) throw Object.assign(new Error('conflict'), { conflict: true });
        throw e;
      }
    },
  };
}

async function load(s) {
  let cur = await s.read();
  if (!cur) { const etag = await s.write(seed, null); cur = { etag, db: JSON.parse(JSON.stringify(seed)) }; }
  cache = { ...cur, at: Date.now() };
  return cur;
}

function accounts() {
  try { return JSON.parse(process.env.ACCOUNTS || '{}'); } catch { return {}; }
}

const tries = new Map(); // crude brute-force brake per phone per instance
function slowDown(phone) {
  const t = tries.get(phone) || { n: 0, at: Date.now() };
  if (Date.now() - t.at > 10 * 60e3) { t.n = 0; t.at = Date.now(); }
  t.n += 1; tries.set(phone, t);
  if (t.n > 8) throw httpError(429, 'محاولات كثيرة. حاول بعد ١٠ دقائق.');
}

export default async function handler(req, res) {
  res.setHeader('Cache-Control', 'no-store');
  res.setHeader('X-Robots-Tag', 'noindex');
  try {
    if (req.method !== 'POST') throw httpError(405, 'POST only');
    if (!SECRET) throw httpError(500, 'السيرفر غير مهيأ.');
    const body = typeof req.body === 'string' ? JSON.parse(req.body || '{}') : (req.body || {});
    const s = await store();
    const action = body.action;

    const providerOk = () => {
      const want = process.env.PROVIDER_CODE || process.env.PROVIDER_KEY || ''; // PROVIDER_CODE can be revealed by the owner in Vercel
      const key = String(body.key || '');
      slowDown('provider');
      const ok = want && key.length === want.length && crypto.timingSafeEqual(Buffer.from(key), Buffer.from(want));
      if (!ok) throw httpError(401, 'الرمز غير صحيح.');
      tries.delete('provider');
    };
    // write with retries when someone else saved at the same moment
    const mutate = async (fn) => {
      for (let attempt = 0; attempt < 7; attempt++) {
        const cur = await load(s);
        const next = fn(cur.db);
        try { const etag = await s.write(next, cur.etag); cache = { etag, db: next, at: Date.now() }; return { next, etag }; }
        catch (e) { if (!e.conflict) throw e; cache = null; await backoff(attempt); }
      }
      throw httpError(409, 'التخزين مشغول، حاول مرة ثانية بعد ثواني.');
    };

    if (action === 'providerBill') {
      // the service provider sees counts, the bill and maintenance requests, never player data
      providerOk();
      const { db } = await load(s);
      return res.status(200).json({ academy: 'أكاديمية المواهب', at: new Date().toISOString(), ...providerBill(db), support: providerSupport(db) });
    }
    if (action === 'providerRequest') {
      providerOk();
      const { next } = await mutate((db) => supportAct(db, { type: 'provider' }, 'request', body));
      return res.status(200).json({ support: providerSupport(next) });
    }
    if (action === 'providerEnter') {
      // a login that only works until the approved time ends, or until the manager ends it
      providerOk();
      const { db } = await load(s);
      const a = supportActive(db);
      if (!a) throw httpError(403, 'ما فيه موافقة سارية من المدير.');
      const { next } = await mutate((d) => { const n = JSON.parse(JSON.stringify(d));
        n.support.log = [{ t: 'دخول الدعم الفني', who: 'مقدّم الخدمة', w: whenLabel() }, ...(n.support.log || [])].slice(0, 100);
        auditNote(n, { type: 'provider' }, 'support', 'دخول الدعم الفني للتطبيق'); return n; });
      const roles = [{ type: 'admin', phone: SUPPORT_PHONE, support: true }];
      return res.status(200).json({ token: signToken(SUPPORT_PHONE, SECRET, 0, Number(supportActive(next).until)), phone: SUPPORT_PHONE, roles, until: supportActive(next).until });
    }

    if (action === 'login') {
      const phone = String(body.phone || '').replace(/\D/g, '');
      const pin = String(body.pin || '');
      slowDown(phone);
      const acc = accounts();
      const { db } = await load(s);
      const issued = db.accounts && db.accounts[phone];
      const good = (acc[phone] && acc[phone] === pin) || (issued && crypto.timingSafeEqual(Buffer.from(issued), Buffer.from(pinHash(phone, pin))));
      if (!good) throw httpError(401, 'رقم الجوال أو الرمز السري غير صحيح.');
      const roles = rolesFor(db, phone);
      if (!roles.length) throw httpError(401, 'هذا الرقم مو مسجل عند الأكاديمية.');
      tries.delete(phone);
      return res.status(200).json({ token: signToken(phone, SECRET), phone, roles });
    }

    const phone = body.token ? readToken(body.token, SECRET) : null;
    if (body.token && !phone) throw httpError(401, 'انتهت الجلسة. سجّل دخول من جديد.');

    if (action === 'view') {
      // a page asking "anything new?" every few seconds: answer from this instance's fresh copy
      // when it was read within the last 2 seconds, so storage isn't read on every check
      if (body.etag && body.sameRole && cache && cache.etag === body.etag && Date.now() - (cache.at || 0) < 2000) {
        resolveIdentity(cache.db, phone, body.role);
        return res.status(200).json({ unchanged: true, etag: cache.etag, v: VERSION });
      }
      const cur = await load(s);
      const who = resolveIdentity(cur.db, phone, body.role);
      if (body.etag && body.etag === cur.etag && body.sameRole) return res.status(200).json({ unchanged: true, etag: cur.etag, v: VERSION });
      return res.status(200).json({ v: VERSION, state: viewFor(cur.db, who), etag: cur.etag, roles: phone ? rolesFor(cur.db, phone) : [], env: ENV === 'production' ? 'production' : 'test' });
    }

    if (action === 'support') {
      const cur = await load(s);
      const who = resolveIdentity(cur.db, phone, body.role);
      const { next, etag } = await mutate((db) => supportAct(db, who, body.act, body));
      return res.status(200).json({ state: viewFor(next, who), etag });
    }

    if (action === 'photoGet') {
      const cur = await load(s);
      const who = resolveIdentity(cur.db, phone, body.role);
      const p = photoAccess(cur.db, who, String(body.pid || ''), false);
      if (!p.photo) return res.status(200).json({ pid: p.id, v: null, data: null });
      res.setHeader('Cache-Control', 'private, no-store');
      return res.status(200).json({ pid: p.id, v: p.photo, data: await s.photoGet(p.id) });
    }
    if (action === 'photoPut') {
      const cur = await load(s);
      const who = resolveIdentity(cur.db, phone, body.role);
      const pid = String(body.pid || '');
      photoAccess(cur.db, who, pid, true);
      const data = body.data == null ? null : String(body.data);
      if (data !== null && (!/^data:image\/jpeg;base64,[A-Za-z0-9+/=]+$/.test(data) || data.length > 300000)) throw httpError(400, 'الصورة كبيرة أو نوعها غير مدعوم.');
      const v = data ? Date.now() : null;
      if (data) await s.photoPut(pid, data);
      const { next, etag } = await mutate((db) => setPhotoVersion(db, who, pid, v));
      return res.status(200).json({ state: viewFor(next, who), etag });
    }

    if (phone === SUPPORT_PHONE && ['issuePin', 'reset', 'backup', 'restore'].includes(action)) throw httpError(403, 'هذي للإدارة بس، مو للدعم الفني.');

    if (action === 'issuePin') {
      // admin gives a coach or parent a new 6-digit code; only the hash is stored
      const target = String(body.phone || '').replace(/\D/g, '');
      if (!/^05\d{8}$/.test(target)) throw httpError(400, 'رقم جوال غير صحيح.');
      for (let attempt = 0; attempt < 7; attempt++) {
        const cur = await load(s);
        const who = resolveIdentity(cur.db, phone, body.role);
        if (who.type !== 'admin') throw httpError(403, 'هذي للإدارة بس.');
        if (accounts()[target]) throw httpError(400, 'هذا رقم حساب تجريبي، ورمزه ثابت.');
        const pin = String(crypto.randomInt(100000, 1000000));
        const next = JSON.parse(JSON.stringify(cur.db));
        next.accounts = { ...(next.accounts || {}), [target]: pinHash(target, pin) };
        auditNote(next, who, 'pin', 'إصدار رمز دخول للرقم ' + '•••••' + target.slice(-4));
        try {
          const etag = await s.write(next, cur.etag);
          cache = { etag, db: next, at: Date.now() };
          return res.status(200).json({ phone: target, pin });
        } catch (e) { if (!e.conflict) throw e; cache = null; console.warn('issuePin conflict', attempt); await backoff(attempt); }
      }
      throw httpError(409, 'التخزين مشغول، حاول مرة ثانية بعد ثواني.');
    }

    if (action === 'clock') {
      for (let attempt = 0; attempt < 7; attempt++) {
        const cur = await load(s);
        const who = resolveIdentity(cur.db, phone, body.role);
        const next = clockCoach(cur.db, who, body.kind);
        auditNote(next, who, 'clock', body.kind === 'in' ? 'تسجيل حضور مدرب' : 'تسجيل انصراف مدرب');
        try {
          const etag = await s.write(next, cur.etag);
          cache = { etag, db: next, at: Date.now() };
          return res.status(200).json({ state: viewFor(next, who), etag });
        } catch (e) { if (!e.conflict) throw e; cache = null; console.warn('clock conflict', attempt); await backoff(attempt); }
      }
      throw httpError(409, 'التخزين مشغول، حاول مرة ثانية بعد ثواني.');
    }

    if (action === 'save' || action === 'reset') {
      for (let attempt = 0; attempt < 7; attempt++) {
        const cur = await load(s);
        const who = resolveIdentity(cur.db, phone, body.role);
        let next;
        if (action === 'reset') {
          if (who.type !== 'admin') throw httpError(403, 'إعادة البيانات للإدارة بس.');
          next = JSON.parse(JSON.stringify(seed));
          next.audit = (cur.db.audit || []).slice(0, 999);
          auditNote(next, who, 'reset', 'إعادة البيانات التجريبية لأول حالها');
        } else {
          // access approvals only change through the 'support' action, so an old screen can't overwrite them
          const changes = (Array.isArray(body.changes) ? body.changes : []).filter((c) => c && c.c !== 'support');
          body.changes = changes;
          next = applyChanges(cur.db, who, changes);
          next.audit = [...auditFor(cur.db, next, who, body.changes), ...(cur.db.audit || [])].slice(0, 1000);
        }
        try {
          const etag = await s.write(next, cur.etag);
          cache = { etag, db: next, at: Date.now() };
          return res.status(200).json({ state: viewFor(next, who), etag });
        } catch (e) {
          if (!e.conflict) throw e;
          cache = null; // someone saved meanwhile (or storage is catching up): wait, re-read, re-apply
          console.warn('save conflict', attempt);
          await backoff(attempt);
        }
      }
      throw httpError(409, 'فيه تعديلات كثيرة بنفس الوقت. حاول مرة ثانية.');
    }
    if (action === 'coupon') {
      // a family checks a discount code; only the result comes back, never the list of codes
      const cur = await load(s);
      const who = resolveIdentity(cur.db, phone, body.role);
      if (who.type === 'guest') throw httpError(401, 'سجّل دخول أول.');
      slowDown('coupon:' + (phone || ''));
      const c = couponState(cur.db, body.code);
      if (!c.ok) throw httpError(400, c.why);
      return res.status(200).json({ code: c.coupon.code, pct: c.coupon.pct || 0, amt: c.coupon.amt || 0 });
    }

    if (action === 'backup') {
      const cur = await load(s);
      const who = resolveIdentity(cur.db, phone, body.role);
      if (who.type !== 'admin') throw httpError(403, 'النسخة الاحتياطية للإدارة بس.');
      const data = JSON.parse(JSON.stringify(cur.db)); delete data.accounts; // login codes never leave the server
      return res.status(200).json({ app: 'talent', v: 1, at: new Date().toISOString(), data });
    }

    if (action === 'restore') {
      for (let attempt = 0; attempt < 7; attempt++) {
        const cur = await load(s);
        const who = resolveIdentity(cur.db, phone, body.role);
        if (who.type !== 'admin') throw httpError(403, 'الاسترجاع للإدارة بس.');
        const data = validateRestore(body.backup);
        const next = { ...data, accounts: cur.db.accounts || {}, audit: (cur.db.audit || []).slice(0, 999) };
        auditNote(next, who, 'restore', 'استرجاع نسخة احتياطية بتاريخ ' + String(body.backup.at || '').slice(0, 10));
        try {
          const etag = await s.write(next, cur.etag);
          cache = { etag, db: next, at: Date.now() };
          return res.status(200).json({ state: viewFor(next, who), etag });
        } catch (e) { if (!e.conflict) throw e; cache = null; await backoff(attempt); }
      }
      throw httpError(409, 'التخزين مشغول، حاول مرة ثانية بعد ثواني.');
    }

    throw httpError(400, 'طلب غير معروف.');
  } catch (e) {
    const status = e.status || 500;
    if (status === 500) console.error(e);
    return res.status(status).json({ error: status === 500 ? 'صار خطأ في السيرفر.' : e.message });
  }
}
