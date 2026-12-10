const express = require('express'), Database = require('better-sqlite3'), bcrypt = require('bcryptjs');
const crypto = require('crypto'), QRCode = require('qrcode'), cookieParser = require('cookie-parser');

const db = new Database('app.db');
db.exec(`
create table if not exists users(id integer primary key, first text, last text, type_acct text, work_address text,
  phone text unique, role text, pwd text, created_by int);
create table if not exists businesses(id integer primary key, name text, address text, owner_id int);
create table if not exists user_biz(user_id int, business_id int, primary key(user_id, business_id));
create table if not exists ledger(id integer primary key, user_id int, business_id int, type text, ts text,
  work_date text, ip text, device_id text, ua text);
create table if not exists alerts(id integer primary key, business_id int, device_id text, work_date text,
  user_ids text, unique(business_id, device_id, work_date));
`);
if (!db.prepare('select 1 from users where phone=?').get('admin'))
  db.prepare('insert into users(first,last,phone,role,pwd) values(?,?,?,?,?)')
    .run('Super', 'Admin', 'admin', 'SUPERADMIN', bcrypt.hashSync('admin123', 10));

const SECRET = process.env.QR_SECRET || 'dev-secret';
const FLOW = ['CLOCK_IN', 'BREAK_OUT', 'BREAK_IN', 'LUNCH_OUT', 'LUNCH_IN', 'BREAK_OUT', 'BREAK_IN', 'CLOCK_OUT'];
const CAN = { SUPERADMIN: ['OWNER', 'ADMIN', 'USER'], OWNER: ['ADMIN', 'USER'], ADMIN: ['USER'], USER: [] };
const PERIOD_ANCHOR = new Date('2026-01-05T00:00:00'); // start of a pay period
const sessions = new Map();
const today = (d = new Date()) => d.toLocaleDateString('en-CA');
const sign = id => id + '.' + crypto.createHmac('sha256', SECRET).update(String(id)).digest('hex').slice(0, 16);
const unsign = t => { const [id] = String(t).split('.'); return sign(id) === t ? Number(id) : null; };

function hours(rows) {
  let ms = 0, start = null;
  for (const r of rows) {
    if (['CLOCK_IN', 'BREAK_IN', 'LUNCH_IN'].includes(r.type)) start = new Date(r.ts);
    else if (start) { ms += new Date(r.ts) - start; start = null; }
  }
  return +(ms / 3600000).toFixed(2);
}

const app = express();
app.set('trust proxy', 1);
app.use(express.json(), cookieParser(), express.static('public'));
app.use((req, res, next) => { console.log(new Date().toISOString(), req.method, req.url); next(); });
app.get('/health', (req, res) => res.send('ok'));

function auth(req, res, next) {
  const uid = sessions.get(req.cookies.sid);
  const u = uid && db.prepare('select * from users where id=?').get(uid);
  if (!u) return res.status(401).json({ error: 'Not logged in' });
  u.bizIds = u.role === 'SUPERADMIN'
    ? db.prepare('select id from businesses').all().map(b => b.id)
    : db.prepare('select business_id id from user_biz where user_id=?').all(u.id).map(b => b.id);
  req.user = u; next();
}
const need = (...roles) => (req, res, next) =>
  roles.includes(req.user.role) ? next() : res.status(403).json({ error: 'Forbidden' });

// app.post('/api/login', (req, res) => {
//   const u = db.prepare('select * from users where phone=?').get(req.body.phone);
//   if (!u || !bcrypt.compareSync(req.body.pwd || '', u.pwd)) return res.status(401).json({ error: 'Bad credentials' });
//   const sid = crypto.randomUUID(); sessions.set(sid, u.id);
//   res.cookie('sid', sid, { httpOnly: true, sameSite: 'lax', secure: process.env.NODE_ENV === 'production' })

// });
app.post('/api/login', (req, res) => {
  try {
    console.log('login body:', req.body && req.body.phone);
    const u = db.prepare('select * from users where phone=?').get(req.body.phone);
    console.log('user found:', !!u);
    if (!u || !bcrypt.compareSync(req.body.pwd || '', u.pwd)) return res.status(401).json({ error: 'Bad credentials' });
    const sid = crypto.randomUUID(); sessions.set(sid, u.id);
    console.log('login ok');
    res.cookie('sid', sid, { httpOnly: true, sameSite: 'lax', secure: process.env.NODE_ENV === 'production' }).json({ ok: true });
  } catch (e) { console.error('login error', e); res.status(500).json({ error: e.message }); }
});
app.post('/api/logout', (req, res) => { sessions.delete(req.cookies.sid); res.json({ ok: true }); });
app.get('/api/me', auth, (req, res) => {
  const { pwd, ...u } = req.user; res.json(u);
});

app.get('/api/businesses', auth, (req, res) => {
  const ids = req.user.bizIds;
  res.json(ids.length ? db.prepare(`select * from businesses where id in (${ids.join(',')})`).all() : []);
});
app.post('/api/businesses', auth, need('OWNER', 'SUPERADMIN'), (req, res) => {
  const { name, address } = req.body;
  const r = db.prepare('insert into businesses(name,address,owner_id) values(?,?,?)').run(name, address, req.user.id);
  db.prepare('insert or ignore into user_biz values(?,?)').run(req.user.id, r.lastInsertRowid);
  res.json({ id: r.lastInsertRowid });
});
app.get('/api/qr/:id', auth, need('OWNER', 'ADMIN', 'SUPERADMIN'), async (req, res) => {
  const id = Number(req.params.id);
  if (!req.user.bizIds.includes(id)) return res.status(403).json({ error: 'Forbidden' });
  const url = `${req.protocol}://${req.get('host')}/?t=${sign(id)}`;
  res.json({ url, img: await QRCode.toDataURL(url, { width: 300 }) });
});

app.post('/api/users', auth, need('OWNER', 'ADMIN', 'SUPERADMIN'), (req, res) => {
  const b = req.body, ids = (b.businessIds || []).map(Number);
  if (!CAN[req.user.role].includes(b.role)) return res.status(403).json({ error: 'Cannot create that role' });
  if (!ids.every(i => req.user.bizIds.includes(i))) return res.status(403).json({ error: 'Not your business' });
  try {
    const r = db.prepare('insert into users(first,last,type_acct,work_address,phone,role,pwd,created_by) values(?,?,?,?,?,?,?,?)')
      .run(b.first, b.last, b.type_acct, b.work_address, b.phone, b.role, bcrypt.hashSync(b.pwd, 10), req.user.id);
    ids.forEach(i => db.prepare('insert or ignore into user_biz values(?,?)').run(r.lastInsertRowid, i));
    res.json({ id: r.lastInsertRowid });
  } catch (e) { res.status(400).json({ error: e.message }); }
});
app.get('/api/users', auth, need('OWNER', 'ADMIN', 'SUPERADMIN'), (req, res) => {
  const ids = req.user.bizIds; if (!ids.length) return res.json([]);
  res.json(db.prepare(`select distinct u.id,u.first,u.last,u.phone,u.role from users u
    left join user_biz ub on ub.user_id=u.id where ub.business_id in (${ids.join(',')}) or u.created_by=?`).all(req.user.id));
});

app.post('/api/punch', auth, (req, res) => {
  const { token, deviceId } = req.body;
  const biz = unsign(token);
  if (!biz || !req.user.bizIds.includes(biz)) return res.status(403).json({ error: 'Invalid QR or not your location' });
  const wd = today();
  const rows = db.prepare('select * from ledger where user_id=? and work_date=? order by ts').all(req.user.id, wd);
  const type = FLOW[rows.length];
  if (!type) return res.status(409).json({ error: 'Day already complete' });
  const ip = (req.headers['x-forwarded-for'] || req.socket.remoteAddress || '').split(',')[0];
  db.prepare('insert into ledger(user_id,business_id,type,ts,work_date,ip,device_id,ua) values(?,?,?,?,?,?,?,?)')
    .run(req.user.id, biz, type, new Date().toISOString(), wd, ip, deviceId, req.headers['user-agent']);
  const users = db.prepare('select distinct user_id from ledger where device_id=? and work_date=?').all(deviceId, wd);
  if (users.length > 1) {
    db.prepare('insert into alerts(business_id,device_id,work_date,user_ids) values(?,?,?,?) on conflict(business_id,device_id,work_date) do update set user_ids=excluded.user_ids')
      .run(biz, deviceId, wd, users.map(u => u.user_id).join(','));
    console.log(`ALERT: device ${deviceId} used by users ${users.map(u => u.user_id)} on ${wd}`);
  }
  res.json({ ok: true, type });
});

app.get('/api/today', auth, (req, res) => {
  const rows = db.prepare('select type,ts,business_id,ip from ledger where user_id=? and work_date=? order by ts')
    .all(req.user.id, today());
  res.json({ rows, totalHours: hours(rows), next: FLOW[rows.length] || null });
});

app.get('/api/timesheet', auth, (req, res) => {
  const uid = req.query.userId && req.user.role !== 'USER' ? Number(req.query.userId) : req.user.id;
  const days = Math.floor((new Date(today() + 'T00:00:00') - PERIOD_ANCHOR) / 86400000);
  const start = new Date(PERIOD_ANCHOR); start.setDate(start.getDate() + Math.floor(days / 14) * 14);
  const out = []; let total = 0;
  for (let i = 0; i < 14; i++) {
    const d = new Date(start); d.setDate(d.getDate() + i);
    const rows = db.prepare('select type,ts from ledger where user_id=? and work_date=? order by ts').all(uid, today(d));
    const h = hours(rows); total += h; out.push({ date: today(d), hours: h });
  }
  res.json({ start: today(start), days: out, total: +total.toFixed(2) });
});

app.get('/api/ledger', auth, need('OWNER', 'ADMIN', 'SUPERADMIN'), (req, res) => {
  const ids = req.user.bizIds; if (!ids.length) return res.json([]);
  res.json(db.prepare(`select l.*, u.first||' '||u.last name from ledger l join users u on u.id=l.user_id
    where business_id in (${ids.join(',')}) and work_date=? order by ts desc`).all(req.query.date || today()));
});
app.get('/api/alerts', auth, need('OWNER', 'ADMIN', 'SUPERADMIN'), (req, res) => {
  const ids = req.user.bizIds; if (!ids.length) return res.json([]);
  res.json(db.prepare(`select * from alerts where business_id in (${ids.join(',')}) order by work_date desc`).all());
});

app.listen(process.env.PORT || 3000, '0.0.0.0', () => console.log('running'));
