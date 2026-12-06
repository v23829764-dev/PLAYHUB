const http=require('node:http'), crypto=require('node:crypto'), fs=require('node:fs');
const {DatabaseSync}=require('node:sqlite');
const db=new DatabaseSync('playhub.db'); db.exec('CREATE TABLE IF NOT EXISTS users(name TEXT PRIMARY KEY COLLATE NOCASE,salt TEXT NOT NULL,hash TEXT NOT NULL)');
const sessions=new Map();
let windowStart=Date.now(), attempts=0;
const hash=(p,s)=>crypto.scryptSync(p,s,64).toString('hex');
const page=fs.readFileSync('index.html');
http.createServer(async(req,res)=>{res.setHeader('X-Content-Type-Options','nosniff');res.setHeader('Cache-Control','no-store');const send=(status,obj)=>{res.writeHead(status,{'Content-Type':'application/json; charset=utf-8'});res.end(JSON.stringify(obj))}; const token=(req.headers.cookie||'').match(/(?:^|; )sid=([a-f0-9]+)/)?.[1]; const user=sessions.get(token);try{
if(req.method==='GET'&&req.url==='/'){res.writeHead(200,{'Content-Type':'text/html; charset=utf-8'});return res.end(page)}
if(req.method==='GET'&&req.url==='/me')return send(200,{name:user||null});
if(req.method!=='POST'||!['/register','/login','/logout'].includes(req.url))return send(404,{error:'Не найдено'});
if(req.headers.origin!==(process.env.RENDER_EXTERNAL_URL || 'http://localhost:3000'))return send(403,{error:'Открой сайт по адресу сервера'});
if(req.url==='/logout'){sessions.delete(token);res.setHeader('Set-Cookie','sid=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0');return send(200,{ok:true})}
if(Date.now()-windowStart>60000){windowStart=Date.now();attempts=0}if(++attempts>30)return send(429,{error:'Повтори через минуту'});
let raw='';for await(const chunk of req){raw+=chunk;if(raw.length>4096)return send(413,{error:'Слишком много данных'})}const {name,password}=JSON.parse(raw);if(typeof name!=='string'||typeof password!=='string'||!/^[\p{L}\p{N}_-]{3,24}$/u.test(name)||password.length<8||password.length>128)return send(400,{error:'Ник: 3–24 символа, пароль: 8–128 символов'});
let row=db.prepare('SELECT * FROM users WHERE name=?').get(name);if(req.url==='/register'){if(row)return send(409,{error:'Ник уже занят'});const salt=crypto.randomBytes(16).toString('hex');db.prepare('INSERT INTO users VALUES (?,?,?)').run(name,salt,hash(password,salt));row={name}}else if(!row||!crypto.timingSafeEqual(Buffer.from(row.hash,'hex'),Buffer.from(hash(password,row.salt),'hex')))return send(401,{error:'Неверный ник или пароль'});
sessions.delete(token);const id=crypto.randomBytes(32).toString('hex');sessions.set(id,row.name);res.setHeader('Set-Cookie',`sid=${id}; ${process.env.RENDER ? 'Secure; ' : ''}HttpOnly; SameSite=Strict; Path=/`);send(200,{name:row.name});
}catch(e){send(400,{error:'Не удалось выполнить запрос'})}}).listen(Number(process.env.PORT || 3000),'0.0.0.0',()=>console.log('PLAYHUB: http://localhost:3000'));
