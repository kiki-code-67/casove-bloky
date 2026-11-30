// Osobní profily (jméno + PIN): ukládá osobní rozvrh a obrázky k němu. Data jsou ve stejné databázi Redis.
const crypto = require('crypto');
const URL_ = process.env.KV_REST_API_URL || process.env.UPSTASH_REDIS_REST_URL;
const TOKEN = process.env.KV_REST_API_TOKEN || process.env.UPSTASH_REDIS_REST_TOKEN;
const ADMIN = (process.env.ADMIN_NAME || 'kiki').trim().toLowerCase();
const NAME_RE = /^[\p{L}\p{N} ._-]{2,30}$/u;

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

const hash = (pin, salt) => crypto.pbkdf2Sync(pin, salt, 60000, 32, 'sha256').toString('hex');
const same = (a, b) => {
  const x = Buffer.from(a), y = Buffer.from(b);
  return x.length === y.length && crypto.timingSafeEqual(x, y);
};
const validDays = d =>
  Array.isArray(d) && d.length === 7 && d.every(Array.isArray) && JSON.stringify(d).length < 150000;
// kalendář: bloky na konkrétní data { 'RRRR-MM-DD': { blocks: [...], skip: true/false } }
const validDates = o =>
  !!o && typeof o === 'object' && !Array.isArray(o) && Object.keys(o).length <= 500 &&
  Object.entries(o).every(([k, v]) => /^\d{4}-\d{2}-\d{2}$/.test(k) && v && Array.isArray(v.blocks) && v.blocks.length <= 60) &&
  JSON.stringify(o).length < 150000;
// seznam sdílených rozvrhů, které uživatel vytvořil nebo otevřel přes odkaz: [{t, name}]
const cleanKnown = k =>
  (Array.isArray(k) ? k : [])
    .filter(x => x && /^[a-z0-9]{6}$/.test(x.t) && typeof x.name === 'string')
    .filter((x, i, a) => a.findIndex(y => y.t === x.t) === i)
    .slice(0, 50)
    .map(x => ({ t: x.t, name: x.name.trim().slice(0, 40) }));

module.exports = async (req, res) => {
  res.setHeader('Cache-Control', 'no-store');
  try {
    if (!URL_ || !TOKEN) return res.status(500).json({ error: 'Chybí připojení k databázi (Storage).' });
    if (req.method !== 'POST') return res.status(405).json({ error: 'Metoda není podporována.' });

    const b = typeof req.body === 'string' ? JSON.parse(req.body) : req.body || {};
    const display = String(b.name || '').trim().replace(/\s+/g, ' ');
    const name = display.toLowerCase();
    const pin = String(b.pin || '');
    if (!NAME_RE.test(name))
      return res.status(400).json({ error: 'Jméno musí mít 2 až 30 znaků (písmena, čísla, mezera, tečka, pomlčka).' });
    if (!/^\d{4,8}$/.test(pin)) return res.status(400).json({ error: 'PIN musí mít 4 až 8 číslic.' });

    const key = 'profile:' + name;
    const failKey = 'fail:' + name;
    const raw = await redis(['GET', key]);
    let p = raw ? JSON.parse(raw) : null;

    if (b.action === 'register') {
      if (p) return res.status(409).json({ error: 'Tohle jméno už existuje. Zvol jiné, nebo se přihlas.' });
      const salt = crypto.randomBytes(16).toString('hex');
      p = {
        display, salt, hash: hash(pin, salt),
        days: validDays(b.days) ? b.days : [[], [], [], [], [], [], []],
        dates: validDates(b.dates) ? b.dates : {},
        known: cleanKnown(b.known),
      };
      await redis(['SET', key, JSON.stringify(p)]);
      return res.status(200).json({ ok: true, name: p.display, days: p.days, dates: p.dates || {}, known: p.known, admin: name === ADMIN });
    }

    // všechno ostatní vyžaduje existující profil a správný PIN
    if (!p) return res.status(401).json({ error: 'Špatné jméno nebo PIN.' });
    const fails = Number(await redis(['GET', failKey])) || 0;
    if (fails >= 10) return res.status(429).json({ error: 'Moc nepovedených pokusů. Zkus to za 15 minut.' });
    if (!same(hash(pin, p.salt), p.hash)) {
      await redis(['INCR', failKey]);
      await redis(['EXPIRE', failKey, 900]);
      return res.status(401).json({ error: 'Špatné jméno nebo PIN.' });
    }
    if (fails) await redis(['DEL', failKey]);

    if (b.action === 'login' || b.action === 'load') {
      // při přihlášení se změní velikost písmen ve zobrazeném jménu (KIKI -> Kiki); jméno samo zůstává stejné
      if (b.action === 'login' && display !== p.display) {
        p.display = display;
        await redis(['SET', key, JSON.stringify(p)]);
      }
      return res.status(200).json({ ok: true, name: p.display, days: p.days, dates: p.dates || {}, known: p.known || [], admin: name === ADMIN });
    }

    if (b.action === 'known') {
      p.known = cleanKnown(b.known);
      await redis(['SET', key, JSON.stringify(p)]);
      return res.status(200).json({ ok: true });
    }

    if (b.action === 'save') {
      if (!validDays(b.days)) return res.status(400).json({ error: 'Neplatná data.' });
      if (b.dates !== undefined) {
        if (!validDates(b.dates)) return res.status(400).json({ error: 'Neplatná data kalendáře.' });
        p.dates = b.dates;
      }
      p.days = b.days;
      await redis(['SET', key, JSON.stringify(p)]);
      return res.status(200).json({ ok: true });
    }

    if (b.action === 'image') {
      const d = b.data;
      if (typeof d !== 'string' || !/^data:image\/(jpeg|png|gif|webp);base64,/.test(d))
        return res.status(400).json({ error: 'Neplatný obrázek.' });
      if (d.length > 700000) return res.status(413).json({ error: 'Obrázek je moc velký.' });
      const id = Math.random().toString(36).slice(2, 10) + Date.now().toString(36).slice(-4);
      await redis(['SET', 'img:' + id, d]);
      return res.status(200).json({ id });
    }

    return res.status(400).json({ error: 'Neznámá akce.' });
  } catch (e) {
    return res.status(500).json({ error: 'Chyba serveru.' });
  }
};
