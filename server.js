import express from 'express';
import Stripe from 'stripe';
import cookieParser from 'cookie-parser';
import multer from 'multer';
import sharp from 'sharp';
import pg from 'pg';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { createHmac, timingSafeEqual } from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

const run = promisify(execFile);
const stripe = new Stripe(process.env.STRIPE_SECRET_KEY);
const BASE = process.env.BASE_URL;
const SECRET = process.env.COOKIE_SECRET;
const PRICES = { pro: process.env.PRICE_PRO, business: process.env.PRICE_BUSINESS };
const PLAN_BY_PRICE = Object.fromEntries(Object.entries(PRICES).map(([k, v]) => [v, k]));
const LIMITS = { free: { mb: 25, day: 5 }, pro: { mb: 500, day: Infinity }, business: { mb: 2000, day: Infinity } };

const pool = new pg.Pool({ connectionString: process.env.DATABASE_URL, ssl: process.env.PGSSL === '1' ? { rejectUnauthorized: false } : false });
await pool.query(`
  create table if not exists customers(id text primary key, email text, plan text not null, sub text, status text);
  create index if not exists customers_email on customers(email);
  create table if not exists events(id text primary key, at timestamptz default now());
  create table if not exists usage(k text primary key, n int not null default 0);`);

const IMG = new Set(['jpg', 'jpeg', 'png', 'webp', 'avif', 'tiff', 'gif']);
const AV = new Set(['mp3', 'wav', 'ogg', 'flac', 'm4a', 'aac', 'mp4', 'webm', 'mov', 'mkv', 'avi', 'gif']);
const DOC = new Set(['pdf', 'docx', 'doc', 'odt', 'rtf', 'txt', 'html', 'xlsx', 'xls', 'ods', 'csv', 'pptx', 'ppt', 'odp']);
const ext = (f) => path.extname(f).slice(1).toLowerCase();

async function syncSub(id) {
  const sub = await stripe.subscriptions.retrieve(id, { expand: ['customer'] }); // objeto fresco
  const plan = PLAN_BY_PRICE[sub.items.data[0]?.price.id] || 'free';
  const live = ['active', 'trialing'].includes(sub.status);
  await pool.query(
    `insert into customers(id,email,plan,sub,status) values($1,$2,$3,$4,$5)
     on conflict(id) do update set email=$2, plan=$3, sub=$4, status=$5`,
    [sub.customer.id, sub.customer.email?.toLowerCase() ?? null, live ? plan : 'free', sub.id, sub.status]);
}

// Enlaces de acceso firmados (15 min)
const sign = (cid, exp) => createHmac('sha256', SECRET).update(`${cid}.${exp}`).digest('base64url');
const makeToken = (cid) => { const exp = Date.now() + 15 * 60e3; return `${cid}.${exp}.${sign(cid, exp)}`; };
function readToken(t = '') {
  const [cid, exp, sig] = t.split('.');
  if (!cid || !exp || !sig || Date.now() > Number(exp)) return null;
  const a = Buffer.from(sig), b = Buffer.from(sign(cid, exp));
  return a.length === b.length && timingSafeEqual(a, b) ? cid : null;
}
const lastMail = new Map();

const app = express();
app.set('trust proxy', 1); // Railway está detrás de un proxy: IP real y cookies seguras

app.post('/webhook', express.raw({ type: 'application/json' }), async (req, res) => {
  let ev;
  try { ev = stripe.webhooks.constructEvent(req.body, req.headers['stripe-signature'], process.env.STRIPE_WEBHOOK_SECRET); }
  catch { return res.sendStatus(400); }
  try {
    if ((await pool.query('select 1 from events where id=$1', [ev.id])).rowCount) return res.sendStatus(200);
    const o = ev.data.object;
    let subId = null;
    if (ev.type === 'checkout.session.completed') subId = o.subscription;
    else if (ev.type.startsWith('customer.subscription.')) subId = o.id;
    else if (ev.type.startsWith('invoice.')) subId = o.parent?.subscription_details?.subscription ?? o.subscription;
    if (subId) await syncSub(subId);
    await pool.query('insert into events(id) values($1) on conflict do nothing', [ev.id]);
    res.sendStatus(200);
  } catch (e) { console.error(e); res.sendStatus(500); } // Stripe reintenta
});

app.use(express.json());
app.use(cookieParser(SECRET));

const html = fs.readFileSync('public/index.html', 'utf8').replaceAll('__BASE__', BASE);
app.get('/', (_, res) => res.type('html').send(html));
app.get('/robots.txt', (_, res) => res.type('text').send(`User-agent: *\nAllow: /\nDisallow: /api/\nSitemap: ${BASE}/sitemap.xml\n`));
app.get('/sitemap.xml', (_, res) => res.type('xml').send(`<?xml version="1.0" encoding="UTF-8"?><urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9"><url><loc>${BASE}/</loc></url></urlset>`));
app.use(express.static('public', { index: false }));

async function getPlan(req) {
  const cid = req.signedCookies.cid;
  if (!cid) return 'free';
  const r = await pool.query('select plan from customers where id=$1', [cid]);
  return r.rows[0]?.plan || 'free';
}
const setSession = (res, cid) => res.cookie('cid', cid, { signed: true, httpOnly: true, sameSite: 'lax', secure: true, maxAge: 3.15e10 });

app.post('/api/checkout', async (req, res) => {
  const price = PRICES[req.body.plan];
  if (!price) return res.status(400).json({ error: 'Plan no válido' });
  try {
    const s = await stripe.checkout.sessions.create({
      mode: 'subscription',
      line_items: [{ price, quantity: 1 }],
      automatic_tax: { enabled: true },
      billing_address_collection: 'required',
      tax_id_collection: { enabled: true },
      success_url: `${BASE}/api/claim?session_id={CHECKOUT_SESSION_ID}`,
      cancel_url: `${BASE}/#planes`,
    });
    res.json({ url: s.url });
  } catch (e) { console.error(e); res.status(502).json({ error: 'No se pudo iniciar el pago' }); }
});

app.get('/api/claim', async (req, res) => {
  try {
    const s = await stripe.checkout.sessions.retrieve(String(req.query.session_id));
    if (s.status !== 'complete' || !s.subscription) return res.redirect('/#planes');
    await syncSub(s.subscription);
    setSession(res, s.customer);
    res.redirect('/?ok=1');
  } catch { res.redirect('/#planes'); }
});

// Entrar con enlace por email (recupera el plan en cualquier dispositivo)
app.post('/api/login', async (req, res) => {
  const email = String(req.body.email || '').trim().toLowerCase();
  res.json({ ok: true }); // misma respuesta exista o no la cuenta
  if (!/^\S+@\S+\.\S+$/.test(email) || Date.now() - (lastMail.get(email) || 0) < 60e3) return;
  lastMail.set(email, Date.now());
  try {
    const r = await pool.query("select id from customers where email=$1 and plan<>'free' limit 1", [email]);
    if (!r.rowCount) return;
    const link = `${BASE}/api/login?token=${encodeURIComponent(makeToken(r.rows[0].id))}`;
    await fetch('https://api.resend.com/emails', {
      method: 'POST',
      headers: { Authorization: `Bearer ${process.env.RESEND_API_KEY}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({ from: process.env.MAIL_FROM, to: email, subject: 'Tu enlace para entrar en Cambia',
        html: `<p>Pulsa para entrar (caduca en 15 minutos):</p><p><a href="${link}">Entrar en Cambia</a></p><p>Si no lo has pedido tú, ignora este correo.</p>` }),
    });
  } catch (e) { console.error(e); }
});
app.get('/api/login', (req, res) => {
  const cid = readToken(String(req.query.token));
  if (!cid) return res.redirect('/?login=caducado');
  setSession(res, cid);
  res.redirect('/?ok=2');
});

app.post('/api/portal', async (req, res) => {
  const cid = req.signedCookies.cid;
  if (!cid) return res.status(401).json({ error: 'Entra primero con tu email' });
  try {
    const s = await stripe.billingPortal.sessions.create({ customer: cid, return_url: BASE });
    res.json({ url: s.url });
  } catch (e) { console.error(e); res.status(502).json({ error: 'No se pudo abrir el portal' }); }
});

app.get('/api/me', async (req, res) => {
  const plan = await getPlan(req);
  res.json({ plan, mb: LIMITS[plan].mb, day: LIMITS[plan].day === Infinity ? null : LIMITS[plan].day });
});

// Rechaza archivos demasiado grandes antes de subirlos al disco
const sizeGate = async (req, res, next) => {
  req.plan = await getPlan(req);
  const len = Number(req.headers['content-length'] || 0);
  if (len > LIMITS[req.plan].mb * 1048576 + 1048576) return res.status(413).json({ error: `Tu plan admite archivos de hasta ${LIMITS[req.plan].mb} MB` });
  next();
};
const upload = multer({ dest: os.tmpdir(), limits: { fileSize: 2000 * 1048576 } });

app.post('/api/convert', sizeGate, upload.single('file'), async (req, res) => {
  const f = req.file;
  const out = f && path.join(os.tmpdir(), `${f.filename}.out`);
  res.on('close', () => { if (f) { fs.rm(f.path, { force: true }, () => {}); fs.rm(out, { force: true }, () => {}); } });
  try {
    if (!f) return res.status(400).json({ error: 'Falta el archivo' });
    const lim = LIMITS[req.plan];
    if (f.size > lim.mb * 1048576) return res.status(413).json({ error: `Tu plan admite archivos de hasta ${lim.mb} MB` });
    const from = ext(f.originalname), to = String(req.body.to || '').toLowerCase();
    if (!/^[a-z0-9]{2,5}$/.test(to)) return res.status(400).json({ error: 'Formato no válido' });
    const target = `${out}.${to}`;
    if (lim.day !== Infinity) {
      const k = `${req.signedCookies.cid || req.ip}:${new Date().toISOString().slice(0, 10)}`;
      const u = await pool.query('insert into usage(k,n) values($1,1) on conflict(k) do update set n=usage.n+1 returning n', [k]);
      if (u.rows[0].n > lim.day) return res.status(429).json({ error: 'Has usado las 5 conversiones de hoy. Pasa a Pro para conversiones ilimitadas.' });
    }
    if (IMG.has(from) && IMG.has(to)) await sharp(f.path, { animated: from === 'gif' }).toFormat(to === 'jpg' ? 'jpeg' : to).toFile(target);
    else if (AV.has(from) && AV.has(to)) await run('ffmpeg', ['-y', '-i', f.path, target], { timeout: 600000 });
    else if (DOC.has(from) && DOC.has(to)) {
      const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'lo-'));
      try {
        const src = path.join(dir, `in.${from}`);
        fs.copyFileSync(f.path, src);
        await run('soffice', ['--headless', '--convert-to', to, '--outdir', dir, src], { timeout: 180000 });
        fs.copyFileSync(path.join(dir, `in.${to}`), target);
      } finally { fs.rmSync(dir, { recursive: true, force: true }); }
    } else return res.status(400).json({ error: `No se puede convertir .${from} a .${to}` });
    res.on('close', () => fs.rm(target, { force: true }, () => {}));
    res.download(target, `${path.parse(f.originalname).name}.${to}`);
  } catch (e) { console.error(e); res.status(500).json({ error: 'La conversión falló. Prueba con otro archivo o formato.' }); }
});

app.listen(process.env.PORT || 3000);
