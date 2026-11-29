// Rozvrhy: hlavní rozvrh (heslo EDIT_PASSWORD) a další rozvrhy s vlastním odkazem a nepovinným heslem (?t=odkaz).
// Rozvrh bez hesla (bez hash) může upravovat každý s odkazem, přejmenovat/smazat ho jde jen přes správce.
const crypto = require('crypto');
const URL_ = process.env.KV_REST_API_URL || process.env.UPSTASH_REDIS_REST_URL;
const TOKEN = process.env.KV_REST_API_TOKEN || process.env.UPSTASH_REDIS_REST_TOKEN;
const MAIN_KEY = 'casove-bloky';
const SLUG_RE = /^[a-z0-9]{6}$/;
const MAX_SCHEDULES = 100;

async function redis(cmd) {
  const r = await fetch(URL_, {
    method: 'POST',
    headers: { Authorization: 'Bearer ' + TOKEN },
    body: JSON.stringify(cmd),
  });
  const j = await r.json();
  if (j.error) throw new Error(j.error);
  return j.result;
}

const hash = (pw, salt) => crypto.pbkdf2Sync(pw, salt, 60000, 32, 'sha256').toString('hex');
const same = (a, b) => {
  const x = Buffer.from(a), y = Buffer.from(b);
  return x.length === y.length && crypto.timingSafeEqual(x, y);
};
const validDays = d =>
  Array.isArray(d) && d.length === 7 && d.every(Array.isArray) && JSON.stringify(d).length < 150000;
const validName = n => typeof n === 'string' && n.trim().length >= 2 && n.trim().length <= 40;
const validPw = p => typeof p === 'string' && p.length >= 4 && p.length <= 40;
const newSlug = () => {
  const a = 'abcdefghijklmnopqrstuvwxyz0123456789';
  return [...crypto.randomBytes(6)].map(x => a[x % 36]).join('');
};
async function loadSch(t) {
  const v = await redis(['GET', 'sch:' + t]);
  return v ? JSON.parse(v) : null;
}
async function countSch() {
  let cursor = '0', n = 0;
  do {
    const r = await redis(['SCAN', cursor, 'MATCH', 'sch:*', 'COUNT', '200']);
    cursor = String(r[0]);
    n += r[1].length;
  } while (cursor !== '0' && n < MAX_SCHEDULES);
  return n;
}

module.exports = async (req, res) => {
  try {
    if (!URL_ || !TOKEN) return res.status(500).json({ error: 'Chybí připojení k databázi (Storage).' });

    if (req.method === 'GET') {
      const t = String((req.query && req.query.t) || '');
      if (t) {
        res.setHeader('Cache-Control', 'public, s-maxage=10, stale-while-revalidate=20');
        if (!SLUG_RE.test(t)) return res.status(404).json({ error: 'Rozvrh neexistuje.' });
        const p = await loadSch(t);
        if (!p) return res.status(404).json({ error: 'Rozvrh neexistuje.' });
        return res.status(200).json({ name: p.name, days: p.days, updated: p.updated || 0, protected: !!p.hash });
      }
      res.setHeader('Cache-Control', 'public, s-maxage=10, stale-while-revalidate=20');
      const v = await redis(['GET', MAIN_KEY]);
      const data = v ? JSON.parse(v) : {};
      return res
        .status(200)
        .json({ days: data.days || null, updated: data.updated || 0, protected: !!process.env.EDIT_PASSWORD });
    }

    res.setHeader('Cache-Control', 'no-store');
    if (req.method !== 'POST') return res.status(405).json({ error: 'Metoda není podporována.' });
    const body = typeof req.body === 'string' ? JSON.parse(req.body) : req.body || {};
    const t = String(body.t || '');

    // nový rozvrh
    if (body.action === 'create') {
      if (!validName(body.name)) return res.status(400).json({ error: 'Název musí mít 2 až 40 znaků.' });
      const pwd = body.password == null ? '' : body.password;
      if (pwd !== '' && !validPw(pwd)) return res.status(400).json({ error: 'Heslo musí mít 4 až 40 znaků, nebo ho nech prázdné.' });
      if ((await countSch()) >= MAX_SCHEDULES) return res.status(429).json({ error: 'Je dosažen limit počtu rozvrhů.' });
      let slug = newSlug();
      while (await redis(['GET', 'sch:' + slug])) slug = newSlug();
      const updated = Date.now();
      const p = { name: body.name.trim(), days: [[], [], [], [], [], [], []], updated };
      if (pwd) {
        p.salt = crypto.randomBytes(16).toString('hex');
        p.hash = hash(pwd, p.salt);
      }
      await redis(['SET', 'sch:' + slug, JSON.stringify(p)]);
      return res.status(200).json({ ok: true, slug, name: p.name, updated });
    }

    // úpravy dalšího rozvrhu
    if (t) {
      if (!SLUG_RE.test(t)) return res.status(404).json({ error: 'Rozvrh neexistuje.' });
      const p = await loadSch(t);
      if (!p) return res.status(404).json({ error: 'Rozvrh neexistuje.' });
      if (p.hash) {
        const failKey = 'fail:sch:' + t;
        const fails = Number(await redis(['GET', failKey])) || 0;
        if (fails >= 10) return res.status(429).json({ error: 'Moc nepovedených pokusů. Zkus to za 15 minut.' });
        if (!same(hash(String(body.password || ''), p.salt), p.hash)) {
          await redis(['INCR', failKey]);
          await redis(['EXPIRE', failKey, 900]);
          return res.status(401).json({ error: 'Špatné heslo.' });
        }
        if (fails) await redis(['DEL', failKey]);
      } else if (body.action === 'delete' || body.action === 'update') {
        return res.status(403).json({ error: 'Rozvrh bez hesla může přejmenovat nebo smazat jen správce.' });
      }

      if (body.check) return res.status(200).json({ ok: true, name: p.name });

      if (body.action === 'delete') {
        await redis(['DEL', 'sch:' + t]);
        return res.status(200).json({ ok: true });
      }
      if (body.action === 'update') {
        if (body.newName !== undefined) {
          if (!validName(body.newName)) return res.status(400).json({ error: 'Název musí mít 2 až 40 znaků.' });
          p.name = body.newName.trim();
        }
        if (body.newPassword !== undefined) {
          if (body.newPassword === '') {
            delete p.salt;
            delete p.hash;
          } else {
            if (!validPw(body.newPassword)) return res.status(400).json({ error: 'Heslo musí mít 4 až 40 znaků.' });
            p.salt = crypto.randomBytes(16).toString('hex');
            p.hash = hash(body.newPassword, p.salt);
          }
        }
        await redis(['SET', 'sch:' + t, JSON.stringify(p)]);
        return res.status(200).json({ ok: true, name: p.name });
      }
      if (!validDays(body.days)) return res.status(400).json({ error: 'Neplatná data.' });
      p.days = body.days;
      p.updated = Date.now();
      await redis(['SET', 'sch:' + t, JSON.stringify(p)]);
      return res.status(200).json({ ok: true, updated: p.updated });
    }

    // hlavní rozvrh
    const password = process.env.EDIT_PASSWORD;
    if (password && body.password !== password) return res.status(401).json({ error: 'Špatné heslo.' });
    if (body.check) return res.status(200).json({ ok: true });
    if (!validDays(body.days)) return res.status(400).json({ error: 'Neplatná data.' });
    const updated = Date.now();
    await redis(['SET', MAIN_KEY, JSON.stringify({ days: body.days, updated })]);
    return res.status(200).json({ ok: true, updated });
  } catch (e) {
    return res.status(500).json({ error: 'Chyba serveru.' });
  }
};
