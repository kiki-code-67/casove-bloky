// Správa profilů: seznam, smazání, nový PIN. Funguje jen po zadání hesla EDIT_PASSWORD.
const crypto = require('crypto');
const URL_ = process.env.KV_REST_API_URL || process.env.UPSTASH_REDIS_REST_URL;
const TOKEN = process.env.KV_REST_API_TOKEN || process.env.UPSTASH_REDIS_REST_TOKEN;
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
    const adminPw = process.env.EDIT_PASSWORD;
    if (!adminPw) return res.status(403).json({ error: 'Správa je vypnutá. Nastav na Vercelu proměnnou EDIT_PASSWORD.' });
    if (req.method !== 'POST') return res.status(405).json({ error: 'Metoda není podporována.' });

    const b = typeof req.body === 'string' ? JSON.parse(req.body) : req.body || {};
    if (!same(String(b.password || ''), adminPw)) return res.status(401).json({ error: 'Špatné heslo.' });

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
            users.push({ key: k.slice('profile:'.length), name: p.display || k.slice(8), blocks: (p.days || []).flat().length });
          } catch (e) {}
        });
      }
      users.sort((x, y) => x.name.localeCompare(y.name, 'cs'));
      return res.status(200).json({ users });
    }

    const key = String(b.name || '').trim().toLowerCase();
    if (!NAME_RE.test(key)) return res.status(400).json({ error: 'Neplatné jméno.' });

    if (b.action === 'delete') {
      await redis(['DEL', 'profile:' + key]);
      await redis(['DEL', 'fail:' + key]);
      return res.status(200).json({ ok: true });
    }

    if (b.action === 'setpin') {
      const pin = String(b.pin || '');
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
