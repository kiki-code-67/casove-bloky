// Ukládá a vrací sdílený rozvrh. Data jdou do Upstash Redis (připojí se ve Vercelu v záložce Storage).
const URL_ = process.env.KV_REST_API_URL || process.env.UPSTASH_REDIS_REST_URL;
const TOKEN = process.env.KV_REST_API_TOKEN || process.env.UPSTASH_REDIS_REST_TOKEN;
const KEY = 'casove-bloky';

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
  res.setHeader('Cache-Control', req.method === 'GET' ? 'public, s-maxage=10, stale-while-revalidate=20' : 'no-store');
  try {
    if (!URL_ || !TOKEN) return res.status(500).json({ error: 'Chybí připojení k databázi (Storage).' });
    const password = process.env.EDIT_PASSWORD;

    if (req.method === 'GET') {
      const v = await redis(['GET', KEY]);
      const data = v ? JSON.parse(v) : {};
      return res.status(200).json({ days: data.days || null, updated: data.updated || 0, protected: !!password });
    }

    if (req.method === 'POST') {
      const body = typeof req.body === 'string' ? JSON.parse(req.body) : req.body || {};
      if (password && body.password !== password) return res.status(401).json({ error: 'Špatné heslo.' });
      if (body.check) return res.status(200).json({ ok: true });
      if (!Array.isArray(body.days) || body.days.length !== 7) return res.status(400).json({ error: 'Neplatná data.' });
      const updated = Date.now();
      await redis(['SET', KEY, JSON.stringify({ days: body.days, updated })]);
      return res.status(200).json({ ok: true, updated });
    }

    return res.status(405).json({ error: 'Metoda není podporována.' });
  } catch (e) {
    return res.status(500).json({ error: 'Chyba serveru.' });
  }
};
