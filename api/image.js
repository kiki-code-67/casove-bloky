// Ukládá a vrací obrázky bloků. Obrázky jsou v Upstash Redis (stejná databáze jako rozvrh).
const crypto = require('crypto');
const URL_ = process.env.KV_REST_API_URL || process.env.UPSTASH_REDIS_REST_URL;
const TOKEN = process.env.KV_REST_API_TOKEN || process.env.UPSTASH_REDIS_REST_TOKEN;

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
// vrací true, když heslo patří k rozvrhu t (a počítá nepovedené pokusy)
async function schOk(t, password) {
  if (!/^[a-z0-9]{6}$/.test(t)) return false;
  const raw = await redis(['GET', 'sch:' + t]);
  if (!raw) return false;
  const p = JSON.parse(raw);
  if (!p.hash) return true; // rozvrh bez hesla
  const failKey = 'fail:sch:' + t;
  const fails = Number(await redis(['GET', failKey])) || 0;
  if (fails >= 10) return false;
  if (!same(hash(String(password || ''), p.salt), p.hash)) {
    await redis(['INCR', failKey]);
    await redis(['EXPIRE', failKey, 900]);
    return false;
  }
  if (fails) await redis(['DEL', failKey]);
  return true;
}

module.exports = async (req, res) => {
  try {
    if (!URL_ || !TOKEN) return res.status(500).json({ error: 'Chybí připojení k databázi (Storage).' });

    if (req.method === 'GET') {
      const id = String((req.query && req.query.id) || '');
      if (!/^[a-z0-9]{6,20}$/.test(id)) return res.status(400).end();
      const v = await redis(['GET', 'img:' + id]);
      if (!v) return res.status(404).end();
      const m = /^data:([\w/+.-]+);base64,(.+)$/.exec(v);
      if (!m) return res.status(500).end();
      res.setHeader('Content-Type', m[1]);
      res.setHeader('Cache-Control', 'public, max-age=31536000, immutable');
      return res.status(200).send(Buffer.from(m[2], 'base64'));
    }

    if (req.method === 'POST') {
      const body = typeof req.body === 'string' ? JSON.parse(req.body) : req.body || {};
      if (body.t) {
        if (!(await schOk(String(body.t), body.password))) return res.status(401).json({ error: 'Špatné heslo.' });
      } else {
        const password = process.env.EDIT_PASSWORD;
        if (password && body.password !== password) return res.status(401).json({ error: 'Špatné heslo.' });
      }
      const d = body.data;
      if (typeof d !== 'string' || !/^data:image\/(jpeg|png|gif|webp);base64,/.test(d))
        return res.status(400).json({ error: 'Neplatný obrázek.' });
      if (d.length > 700000) return res.status(413).json({ error: 'Obrázek je moc velký.' });
      const id = Math.random().toString(36).slice(2, 10) + Date.now().toString(36).slice(-4);
      await redis(['SET', 'img:' + id, d]);
      return res.status(200).json({ id });
    }

    return res.status(405).json({ error: 'Metoda není podporována.' });
  } catch (e) {
    return res.status(500).json({ error: 'Chyba serveru.' });
  }
};
