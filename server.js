// Node 22.5+ . БД: встроенный SQLite (файл game.db), без ключей и localStorage.
// Почта: задайте SMTP_USER и SMTP_PASS (для Gmail — пароль приложения). Без них код печатается в консоль.
const http=require('http'),fs=require('fs'),path=require('path'),crypto=require('crypto');
const {DatabaseSync}=require('node:sqlite');
let mail=null;
if(process.env.SMTP_USER){try{mail=require('nodemailer').createTransport({host:process.env.SMTP_HOST||'smtp.gmail.com',port:465,secure:true,auth:{user:process.env.SMTP_USER,pass:process.env.SMTP_PASS}})}catch{console.log('Выполните: npm i nodemailer')}}
const db=new DatabaseSync(path.join(__dirname,'game.db'));
db.exec(`CREATE TABLE IF NOT EXISTS users(email TEXT PRIMARY KEY,name TEXT,hash TEXT,verified INTEGER DEFAULT 0);
CREATE TABLE IF NOT EXISTS codes(email TEXT PRIMARY KEY,code TEXT,exp INTEGER,tries INTEGER DEFAULT 0);
CREATE TABLE IF NOT EXISTS sessions(token TEXT PRIMARY KEY,email TEXT);
CREATE TABLE IF NOT EXISTS scores(email TEXT PRIMARY KEY,best INTEGER)`);
const q=(s,...a)=>db.prepare(s).get(...a),run=(s,...a)=>db.prepare(s).run(...a);
const sha=s=>crypto.createHash('sha256').update(s).digest('hex');
const hashPw=(p,salt=crypto.randomBytes(16).toString('hex'))=>salt+':'+crypto.scryptSync(p,salt,32).toString('hex');
const okPw=(p,h)=>{const[s,x]=h.split(':');return crypto.timingSafeEqual(Buffer.from(x),Buffer.from(hashPw(p,s).split(':')[1]))};
const norm=e=>String(e||'').trim().toLowerCase();
async function sendCode(email){
  const r=q('SELECT exp FROM codes WHERE email=?',email);
  if(r&&r.exp-Date.now()>270000)return;            // повторно можно не чаще раза в 30 с
  const code=String(crypto.randomInt(0,10000)).padStart(4,'0');
  run('INSERT OR REPLACE INTO codes VALUES(?,?,?,0)',email,sha(code+email),Date.now()+300000);
  if(mail)await mail.sendMail({from:process.env.SMTP_USER,to:email,subject:'Код подтверждения: '+code,text:'Ваш код: '+code+'. Действует 5 минут.'});
  else console.log(`\n[DEV] код для ${email}: ${code}\n`);
}
const session=email=>{const t=crypto.randomBytes(24).toString('hex');run('INSERT INTO sessions VALUES(?,?)',t,email);return t};
const authed=req=>{const t=(req.headers.authorization||'').slice(7),s=t&&q('SELECT email FROM sessions WHERE token=?',t);return s&&q('SELECT * FROM users WHERE email=?',s.email)};
const API={
 'POST /api/register':async b=>{const email=norm(b.email),nm=String(b.name||'').trim();
  if(!/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(email))return[400,{error:'Invalid email'}];
  if(nm.length<2||nm.length>20)return[400,{error:'Name: 2–20 characters'}];
  if(String(b.password||'').length<6)return[400,{error:'Password: 6+ characters'}];
  const u=q('SELECT verified FROM users WHERE email=?',email);
  if(u&&u.verified)return[409,{error:'Email already registered'}];
  run('INSERT OR REPLACE INTO users VALUES(?,?,?,0)',email,nm,hashPw(String(b.password)));
  await sendCode(email);return[200,{}]},
 'POST /api/resend':async b=>{const email=norm(b.email);if(q('SELECT 1 FROM users WHERE email=?',email))await sendCode(email);return[200,{}]},
 'POST /api/verify':async b=>{const email=norm(b.email),c=q('SELECT * FROM codes WHERE email=?',email);
  if(!c||c.exp<Date.now())return[400,{error:'Code expired. Resend it'}];
  if(c.tries>=5){run('DELETE FROM codes WHERE email=?',email);return[429,{error:'Too many tries. Resend'}]}
  if(c.code!==sha(String(b.code)+email)){run('UPDATE codes SET tries=tries+1 WHERE email=?',email);return[400,{error:'Wrong code'}]}
  run('DELETE FROM codes WHERE email=?',email);run('UPDATE users SET verified=1 WHERE email=?',email);
  return[200,{token:session(email),name:q('SELECT name FROM users WHERE email=?',email).name}]},
 'POST /api/login':async b=>{const email=norm(b.email),u=q('SELECT * FROM users WHERE email=?',email);
  if(!u||!okPw(String(b.password||''),u.hash))return[401,{error:'Wrong email or password'}];
  if(!u.verified)return[403,{needVerify:true,error:'Verify your email'}];
  return[200,{token:session(email),name:u.name}]},
 'POST /api/score':async(b,u)=>{if(!u)return[401,{error:'Login required'}];
  run('INSERT INTO scores VALUES(?,?) ON CONFLICT(email) DO UPDATE SET best=MAX(best,excluded.best)',u.email,Math.max(0,Math.min(1e6,(b.score|0))));return[200,{}]},
 'GET /api/leaderboard':async()=>[200,db.prepare('SELECT u.name,s.best FROM scores s JOIN users u USING(email) ORDER BY s.best DESC LIMIT 5').all()]
};
http.createServer(async(req,res)=>{
  const send=(c,o)=>{res.writeHead(c,{'Content-Type':'application/json'});res.end(JSON.stringify(o))};
  const key=req.method+' '+req.url.split('?')[0];
  if(key=='GET /'||key=='GET /index.html'){
    const f=[path.join(__dirname,'public/index.html'),path.join(__dirname,'index.html')].find(fs.existsSync);
    if(!f)return send(404,{error:'index.html not found'});
    res.writeHead(200,{'Content-Type':'text/html; charset=utf-8'});return fs.createReadStream(f).pipe(res)}
  const h=API[key];if(!h)return send(404,{error:'Not found'});
  let body='';for await(const c of req){body+=c;if(body.length>1e4)return send(413,{error:'Too large'})}
  try{const[c,o]=await h(body?JSON.parse(body):{},authed(req));send(c,o)}catch(e){console.error(e);send(500,{error:'Server error'})}
}).listen(3000,()=>console.log('Game: http://127.0.0.1:3000'));
