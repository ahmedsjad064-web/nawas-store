require("dotenv").config();
const express = require("express");
const helmet = require("helmet");
const session = require("express-session");
const SQLiteStore = require("connect-sqlite3")(session);
const Database = require("better-sqlite3");
const bcrypt = require("bcryptjs");
const rateLimit = require("express-rate-limit");
const crypto = require("crypto");
const path = require("path");

const app = express();
const db = new Database(path.join(__dirname, "nawas.sqlite"));
const PORT = Number(process.env.PORT || 3000);
const isProd = process.env.NODE_ENV === "production";

if (!process.env.SESSION_SECRET || process.env.SESSION_SECRET.length < 32) {
  console.error("Set SESSION_SECRET (at least 32 characters) in .env before starting.");
  process.exit(1);
}
if (!process.env.ADMIN_PASSWORD || process.env.ADMIN_PASSWORD.length < 14 ||
    process.env.ADMIN_PASSWORD === "ChangeThisAdminPasswordNow123!") {
  console.error("Set a unique ADMIN_PASSWORD (at least 14 characters) in .env.");
  process.exit(1);
}

db.pragma("journal_mode = WAL");
db.exec(`
CREATE TABLE IF NOT EXISTS admins (
 id INTEGER PRIMARY KEY,
 username TEXT UNIQUE NOT NULL,
 password_hash TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS products (
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 game TEXT NOT NULL,
 title TEXT NOT NULL,
 price_iqd INTEGER NOT NULL CHECK(price_iqd > 0),
 supplier_sku TEXT,
 active INTEGER NOT NULL DEFAULT 1
);
CREATE TABLE IF NOT EXISTS orders (
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 code TEXT UNIQUE NOT NULL,
 game TEXT NOT NULL,
 product_id INTEGER NOT NULL,
 product_title TEXT NOT NULL,
 price_iqd INTEGER NOT NULL,
 player_id TEXT NOT NULL,
 payment_method TEXT NOT NULL,
 status TEXT NOT NULL DEFAULT 'awaiting_payment',
 supplier_reference TEXT,
 created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
 FOREIGN KEY(product_id) REFERENCES products(id)
);
`);
const adminCount = db.prepare("SELECT COUNT(*) n FROM admins").get().n;
if (!adminCount) {
  const hash = bcrypt.hashSync(process.env.ADMIN_PASSWORD, 12);
  db.prepare("INSERT INTO admins(username,password_hash) VALUES(?,?)")
    .run(process.env.ADMIN_USERNAME || "admin", hash);
}
const productCount = db.prepare("SELECT COUNT(*) n FROM products").get().n;
if (!productCount) {
  const insert = db.prepare("INSERT INTO products(game,title,price_iqd,supplier_sku) VALUES(?,?,?,?)");
  const seed = db.transaction(() => {
    insert.run("ببجي موبايل", "باقة تجريبية - 60 UC", 0 + 1000, "SET_PUBG_SKU");
    insert.run("ببجي موبايل", "باقة تجريبية - 325 UC", 5000, "SET_PUBG_SKU");
    insert.run("موبايل ليجند", "باقة تجريبية - 86 Diamonds", 2000, "SET_ML_SKU");
    insert.run("موبايل ليجند", "باقة تجريبية - 172 Diamonds", 4000, "SET_ML_SKU");
  });
  seed();
}

app.use(helmet({ contentSecurityPolicy: false }));
app.use(express.json({ limit: "20kb" }));
app.use(express.urlencoded({ extended: false, limit: "20kb" }));
app.use(session({
  store: new SQLiteStore({ db: "sessions.sqlite", dir: __dirname }),
  secret: process.env.SESSION_SECRET,
  resave: false,
  saveUninitialized: false,
  cookie: { httpOnly: true, sameSite: "lax", secure: isProd, maxAge: 8 * 60 * 60 * 1000 }
}));
app.use(express.static(path.join(__dirname, "public")));
const loginLimiter = rateLimit({ windowMs: 15 * 60 * 1000, limit: 8, standardHeaders: true, legacyHeaders: false });

function requireAdmin(req, res, next) {
  if (req.session && req.session.adminId) return next();
  return res.status(401).json({ error: "يلزم تسجيل دخول الإدارة" });
}
function cleanText(v, max=80) {
  return String(v || "").trim().replace(/[<>]/g, "").slice(0, max);
}
function safeOrder(row) {
  return { code: row.code, game: row.game, product: row.product_title,
    price_iqd: row.price_iqd, payment_method: row.payment_method,
    status: row.status, created_at: row.created_at };
}
app.get("/api/health", (req,res)=>res.json({ok:true, service:"Nawas Store", livePayments:false, liveSupplier:false}));
app.get("/api/products", (req,res)=>{
  const rows = db.prepare("SELECT id,game,title,price_iqd FROM products WHERE active=1 ORDER BY game,id").all();
  res.json(rows);
});
app.post("/api/orders", (req,res)=>{
  const productId = Number(req.body.product_id);
  const playerId = cleanText(req.body.player_id, 40);
  const payment = cleanText(req.body.payment_method, 30);
  if (!Number.isInteger(productId) || !playerId || !/^[A-Za-z0-9_-]{4,40}$/.test(playerId)) {
    return res.status(400).json({error:"تحقق من الباقة ومعرّف اللاعب"});
  }
  if (!["Qi Card / SuperQi","زين كاش","بطاقة إلكترونية","تحويل يدوي"].includes(payment)) {
    return res.status(400).json({error:"طريقة الدفع غير مدعومة"});
  }
  const product = db.prepare("SELECT * FROM products WHERE id=? AND active=1").get(productId);
  if (!product) return res.status(404).json({error:"الباقة غير موجودة"});
  const code = "NW-" + crypto.randomBytes(4).toString("hex").toUpperCase();
  const result = db.prepare(`INSERT INTO orders(code,game,product_id,product_title,price_iqd,player_id,payment_method)
    VALUES(?,?,?,?,?,?,?)`).run(code,product.game,product.id,product.title,product.price_iqd,playerId,payment);
  // No payment is collected and no top-up is sent in this starter version.
  res.status(201).json({order_code:code, status:"awaiting_payment",
    message:"تم إنشاء الطلب. الدفع والشحن الحقيقيان غير مفعّلين بعد."});
});
app.get("/api/orders/:code", (req,res)=>{
  const code = cleanText(req.params.code, 20).toUpperCase();
  const row = db.prepare("SELECT * FROM orders WHERE code=?").get(code);
  if (!row) return res.status(404).json({error:"الطلب غير موجود"});
  res.json(safeOrder(row));
});

app.post("/api/admin/login", loginLimiter, (req,res)=>{
  const username = cleanText(req.body.username, 60);
  const password = String(req.body.password || "");
  const admin = db.prepare("SELECT * FROM admins WHERE username=?").get(username);
  if (!admin || !bcrypt.compareSync(password, admin.password_hash)) {
    return res.status(401).json({error:"بيانات الدخول غير صحيحة"});
  }
  req.session.regenerate(err=>{
    if (err) return res.status(500).json({error:"تعذر بدء الجلسة"});
    req.session.adminId = admin.id;
    res.json({ok:true});
  });
});
app.post("/api/admin/logout", requireAdmin, (req,res)=>req.session.destroy(()=>res.json({ok:true})));
app.get("/api/admin/orders", requireAdmin, (req,res)=>{
  const rows = db.prepare("SELECT id,code,game,product_title,price_iqd,player_id,payment_method,status,created_at FROM orders ORDER BY id DESC LIMIT 250").all();
  res.json(rows);
});
app.patch("/api/admin/orders/:id", requireAdmin, (req,res)=>{
  const allowed = ["awaiting_payment","paid","processing","completed","rejected","refunded"];
  const status = cleanText(req.body.status, 30);
  if (!allowed.includes(status)) return res.status(400).json({error:"حالة غير صحيحة"});
  const result = db.prepare("UPDATE orders SET status=? WHERE id=?").run(status, Number(req.params.id));
  if (!result.changes) return res.status(404).json({error:"الطلب غير موجود"});
  res.json({ok:true});
});
app.post("/api/admin/products", requireAdmin, (req,res)=>{
  const game=cleanText(req.body.game,60), title=cleanText(req.body.title,100), price=Number(req.body.price_iqd);
  const sku=cleanText(req.body.supplier_sku,100);
  if (!game || !title || !Number.isInteger(price) || price<1) return res.status(400).json({error:"بيانات المنتج غير صحيحة"});
  const result=db.prepare("INSERT INTO products(game,title,price_iqd,supplier_sku) VALUES(?,?,?,?)").run(game,title,price,sku||null);
  res.status(201).json({id:result.lastInsertRowid});
});
app.get("/api/admin/summary", requireAdmin, (req,res)=>{
  const total=db.prepare("SELECT COUNT(*) n FROM orders").get().n;
  const paid=db.prepare("SELECT COALESCE(SUM(price_iqd),0) n FROM orders WHERE status IN ('paid','processing','completed')").get().n;
  const pending=db.prepare("SELECT COUNT(*) n FROM orders WHERE status='awaiting_payment'").get().n;
  res.json({orders:total, paid_order_value_iqd:paid, pending});
});

// Integration boundary: enable only after supplier approval and verified API documentation.
// Never expose supplier credentials to browser JavaScript.
async function sendTopupToApprovedSupplier(order) {
  if (process.env.SUPPLIER_ENABLED !== "true") throw new Error("Supplier integration disabled");
  throw new Error("Implement this adapter against the supplier's official API documentation.");
}
app.listen(PORT, ()=>console.log(`Nawas Store running on http://localhost:${PORT}`));
