// Ukládá a vrací obrázky bloků. Obrázky jsou v Upstash Redis (stejná databáze jako rozvrh).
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
      const password = process.env.EDIT_PASSWORD;
      if (password && body.password !== password) return res.status(401).json({ error: 'Špatné heslo.' });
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
