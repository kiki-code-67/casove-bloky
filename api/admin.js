// Správa profilů: seznam, smazání, nový PIN. Smí ji jen správce (profil z ADMIN_NAME, ve výchozím stavu „kiki“).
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

module.exports = async (req, res) => {
  res.setHeader('Cache-Control', 'no-store');
  try {
    if (!URL_ || !TOKEN) return res.status(500).json({ error: 'Chybí připojení k databázi (Storage).' });
    if (req.method !== 'POST') return res.status(405).json({ error: 'Metoda není podporována.' });

    const b = typeof req.body === 'string' ? JSON.parse(req.body) : req.body || {};

    // správce se prokazuje svým profilem (jméno + PIN); smí jen profil z ADMIN_NAME
    const me = String(b.as || '').trim().replace(/\s+/g, ' ').toLowerCase();
    if (me !== ADMIN) return res.status(403).json({ error: 'Správa je dostupná jen správci.' });
    const failKey = 'fail:' + me;
    const fails = Number(await redis(['GET', failKey])) || 0;
    if (fails >= 10) return res.status(429).json({ error: 'Moc nepovedených pokusů. Zkus to za 15 minut.' });
    const rawMe = await redis(['GET', 'profile:' + me]);
    const pMe = rawMe ? JSON.parse(rawMe) : null;
    if (!pMe || !same(hash(String(b.pin || ''), pMe.salt), pMe.hash)) {
      await redis(['INCR', failKey]);
      await redis(['EXPIRE', failKey, 900]);
      return res.status(401).json({ error: 'Přihlášení se nepovedlo.' });
    }

    if (b.action === 'list') {
      const keys = [];
      let cursor = '0';
      do {
        const r = await redis(['SCAN', cursor, 'MATCH', 'profile:*', 'COUNT', '200']);
        cursor = String(r[0]);
        keys.push(...r[1]);
      } while (cursor !== '0' && keys.length < 200);
      const users = [];
      if (keys.length) {
        const vals = await redis(['MGET', ...keys.slice(0, 200)]);
        keys.slice(0, 200).forEach((k, i) => {
          try {
            const p = JSON.parse(vals[i]);
            users.push({ key: k.slice('profile:'.length), name: p.display || k.slice(8), blocks: (Array.isArray(p.mines) ? p.mines.flatMap(m => m.days.flat()) : (p.days || []).flat()).length });
          } catch (e) {}
        });
      }
      users.sort((x, y) => x.name.localeCompare(y.name, 'cs'));
      return res.status(200).json({ users });
    }

    if (b.action === 'listsch') {
      const keys = [];
      let cursor = '0';
      do {
        const r = await redis(['SCAN', cursor, 'MATCH', 'sch:*', 'COUNT', '200']);
        cursor = String(r[0]);
        keys.push(...r[1]);
      } while (cursor !== '0' && keys.length < 200);
      const list = [];
      if (keys.length) {
        const vals = await redis(['MGET', ...keys.slice(0, 200)]);
        keys.slice(0, 200).forEach((k, i) => {
          try {
            const p = JSON.parse(vals[i]);
            list.push({ slug: k.slice(4), name: p.name, blocks: (p.days || []).flat().length });
          } catch (e) {}
        });
      }
      list.sort((x, y) => x.name.localeCompare(y.name, 'cs'));
      return res.status(200).json({ schedules: list });
    }
    if (b.action === 'delsch' || b.action === 'setschpw') {
      const slug = String(b.slug || '');
      if (!/^[a-z0-9]{6}$/.test(slug)) return res.status(400).json({ error: 'Neplatný odkaz.' });
      if (b.action === 'delsch') {
        await redis(['DEL', 'sch:' + slug]);
        await redis(['DEL', 'fail:sch:' + slug]);
        return res.status(200).json({ ok: true });
      }
      const npw = String(b.newpw || '');
      if (npw.length < 4 || npw.length > 40) return res.status(400).json({ error: 'Heslo musí mít 4 až 40 znaků.' });
      const raw = await redis(['GET', 'sch:' + slug]);
      if (!raw) return res.status(404).json({ error: 'Rozvrh neexistuje.' });
      const p = JSON.parse(raw);
      p.salt = crypto.randomBytes(16).toString('hex');
      p.hash = hash(npw, p.salt);
      await redis(['SET', 'sch:' + slug, JSON.stringify(p)]);
      await redis(['DEL', 'fail:sch:' + slug]);
      return res.status(200).json({ ok: true });
    }

    const key = String(b.target || '').trim().toLowerCase();
    if (!NAME_RE.test(key)) return res.status(400).json({ error: 'Neplatné jméno.' });

    if (b.action === 'delete') {
      await redis(['DEL', 'profile:' + key]);
      await redis(['DEL', 'fail:' + key]);
      return res.status(200).json({ ok: true });
    }

    if (b.action === 'setpin') {
      const pin = String(b.newpin || '');
      if (!/^\d{4,8}$/.test(pin)) return res.status(400).json({ error: 'PIN musí mít 4 až 8 číslic.' });
      const raw = await redis(['GET', 'profile:' + key]);
      if (!raw) return res.status(404).json({ error: 'Profil neexistuje.' });
      const p = JSON.parse(raw);
      p.salt = crypto.randomBytes(16).toString('hex');
      p.hash = hash(pin, p.salt);
      await redis(['SET', 'profile:' + key, JSON.stringify(p)]);
      await redis(['DEL', 'fail:' + key]);
      return res.status(200).json({ ok: true });
    }

    return res.status(400).json({ error: 'Neznámá akce.' });
  } catch (e) {
    return res.status(500).json({ error: 'Chyba serveru.' });
  }
};
