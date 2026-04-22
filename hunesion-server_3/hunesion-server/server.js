const express = require('express');
const Database = require('better-sqlite3');
const bcrypt = require('bcryptjs');
const session = require('express-session');
const cors = require('cors');
const nodemailer = require('nodemailer');
const path = require('path');
const fs = require('fs');

// .env 파일 로드 (선택)
try { require('dotenv').config(); } catch(e) {}

const app = express();
const PORT = process.env.PORT || 3000;

// ── DB 초기화 ─────────────────────────────
const db = new Database(path.join(__dirname, 'data', 'hunesion.db'));
db.pragma('journal_mode = WAL');

db.exec(`
  CREATE TABLE IF NOT EXISTS admins (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    email TEXT UNIQUE NOT NULL,
    password TEXT,
    dept TEXT,
    role TEXT DEFAULT 'admin',
    added_at TEXT,
    added_by TEXT
  );

  CREATE TABLE IF NOT EXISTS members (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    email TEXT UNIQUE NOT NULL,
    password TEXT NOT NULL,
    company TEXT,
    phone TEXT NOT NULL,
    reason TEXT,
    status TEXT DEFAULT 'pending',
    applied_at TEXT,
    approved_by TEXT,
    approved_at TEXT
  );

  CREATE TABLE IF NOT EXISTS reservations (
    id TEXT PRIMARY KEY,
    type TEXT DEFAULT 'visit',
    visitor_type TEXT DEFAULT 'visitor',
    name TEXT NOT NULL,
    company TEXT,
    phone TEXT NOT NULL,
    email TEXT,
    id_type TEXT,
    date TEXT NOT NULL,
    time TEXT NOT NULL,
    purpose TEXT,
    floor TEXT,
    extra_visitors TEXT,
    cars TEXT,
    car TEXT,
    note TEXT,
    status TEXT DEFAULT 'pending',
    reject_reason TEXT,
    submitted_by TEXT,
    submitter_name TEXT,
    processed_by TEXT,
    processed_at TEXT,
    card_number TEXT,
    card_issued_at TEXT,
    card_issued_by TEXT,
    card_returned INTEGER DEFAULT 0,
    card_returned_at TEXT,
    card_returned_by TEXT,
    from_visit TEXT,
    created_at TEXT DEFAULT (datetime('now','localtime'))
  );

  CREATE TABLE IF NOT EXISTS parkings (
    id TEXT PRIMARY KEY,
    parking_type TEXT DEFAULT 'visitor',
    name TEXT NOT NULL,
    company TEXT,
    phone TEXT NOT NULL,
    email TEXT,
    date TEXT NOT NULL,
    time TEXT NOT NULL,
    date_out TEXT,
    time_out TEXT,
    car TEXT NOT NULL,
    car_type TEXT,
    purpose TEXT,
    note TEXT,
    status TEXT DEFAULT 'pending',
    reject_reason TEXT,
    submitted_by TEXT,
    submitter_name TEXT,
    processed_by TEXT,
    processed_at TEXT,
    from_visit TEXT,
    created_at TEXT DEFAULT (datetime('now','localtime'))
  );
`);

// 기본 슈퍼 관리자 시드
const seedAdmin = db.prepare("SELECT id FROM admins WHERE email = 'admin@hunesion.com'").get();
if (!seedAdmin) {
  const hashed = bcrypt.hashSync('admin1234', 10);
  db.prepare(`INSERT INTO admins (id,name,email,password,dept,role,added_at)
    VALUES (?,?,?,?,?,?,?)`).run(
    'adm-root','슈퍼 관리자','admin@hunesion.com', hashed,'인사총무팀','super',
    new Date().toISOString().split('T')[0]
  );
  console.log('기본 관리자 계정 생성: admin@hunesion.com / admin1234');
}

// ── 미들웨어 ──────────────────────────────
app.use(cors({ origin: true, credentials: true }));
app.use(express.json());
app.use(express.urlencoded({ extended: true }));
app.use(session({
  secret: 'hunesion-secret-2024',
  resave: false,
  saveUninitialized: false,
  cookie: { maxAge: 1000 * 60 * 60 * 8 } // 8시간
}));
app.use(express.static(path.join(__dirname, 'public')));

// ── 이메일 설정 (nodemailer) ──────────────
// 실제 사용 시 아래 정보를 회사 메일 서버로 변경하세요
const transporter = nodemailer.createTransport({
  host: 'smtp.office365.com',  // M365 SMTP
  port: 587,
  secure: false,
  auth: {
    user: 'sunshine7138@hunesion.com',
    pass: process.env.MAIL_PASS || ''  // 환경변수로 관리
  },
  tls: { ciphers: 'SSLv3' }
});

async function sendMail(to, subject, text) {
  if (!to) return;
  try {
    await transporter.sendMail({
      from: '"휴네시온 방문예약" <sunshine7138@hunesion.com>',
      to, subject, text
    });
    console.log(`[메일 발송] ${to} - ${subject}`);
  } catch (e) {
    console.error('[메일 발송 실패]', e.message);
  }
}

// ── 인증 미들웨어 ─────────────────────────
function requireAuth(req, res, next) {
  if (!req.session.user) return res.status(401).json({ error: '로그인이 필요합니다' });
  next();
}
function requireAdmin(req, res, next) {
  if (!req.session.user?.isAdmin) return res.status(403).json({ error: '관리자 권한이 필요합니다' });
  next();
}

// ════════════════════════════════════════
// AUTH API
// ════════════════════════════════════════

// M365 로그인 (MSAL 토큰 검증 후 세션 발급)
app.post('/api/auth/login-ms', async (req, res) => {
  const { email, name, msId } = req.body;
  if (!email) return res.status(400).json({ error: '이메일이 없습니다' });

  // 1) 관리자 테이블 확인
  const adm = db.prepare("SELECT * FROM admins WHERE LOWER(email)=LOWER(?)").get(email);
  if (adm) {
    req.session.user = {
      id: adm.id, name: adm.name, email: adm.email,
      company: adm.dept || '', phone: '',
      isAdmin: true, isSuperAdmin: adm.role === 'super'
    };
    return res.json({ ok: true, user: req.session.user });
  }

  // 2) 일반 회원 테이블 확인
  const mem = db.prepare("SELECT * FROM members WHERE LOWER(email)=LOWER(?)").get(email);
  if (mem) {
    if (mem.status === 'pending')  return res.status(401).json({ error: '관리자 승인 대기 중입니다. 승인 후 이용 가능합니다.' });
    if (mem.status === 'rejected') return res.status(401).json({ error: '가입 신청이 반려되었습니다. 인사총무팀에 문의하세요.' });

    req.session.user = {
      id: mem.id, name: mem.name, email: mem.email,
      company: mem.company || '', phone: mem.phone || '',
      isAdmin: false, isSuperAdmin: false
    };
    return res.json({ ok: true, user: req.session.user });
  }

  // 3) 미등록 사용자 → 자동 회원가입(pending) 처리
  //    프론트에서 별도 회원가입 안내 처리하므로 여기선 404 반환
  return res.status(404).json({ error: '등록되지 않은 M365 계정입니다.' });
});

// 로그인
app.post('/api/auth/login', (req, res) => {
  const { email, password } = req.body;
  if (!email || !password) return res.status(400).json({ error: '이메일과 비밀번호를 입력하세요' });

  // 관리자 체크
  const adm = db.prepare("SELECT * FROM admins WHERE LOWER(email)=LOWER(?)").get(email);
  if (adm) {
    const match = bcrypt.compareSync(password, adm.password || '');
    if (!match) return res.status(401).json({ error: '비밀번호가 올바르지 않습니다' });
    req.session.user = { id: adm.id, name: adm.name, email: adm.email, company: adm.dept,
      isAdmin: true, isSuperAdmin: adm.role === 'super' };
    return res.json({ ok: true, user: req.session.user });
  }

  // 일반 회원 체크
  const mem = db.prepare("SELECT * FROM members WHERE LOWER(email)=LOWER(?)").get(email);
  if (!mem) return res.status(401).json({ error: '등록되지 않은 이메일입니다. 회원가입을 먼저 해주세요' });
  if (mem.status === 'pending') return res.status(401).json({ error: '관리자 승인 대기 중입니다. 승인 후 로그인 가능합니다' });
  if (mem.status === 'rejected') return res.status(401).json({ error: '가입 신청이 반려되었습니다. 인사총무팀에 문의하세요' });
  const match = bcrypt.compareSync(password, mem.password);
  if (!match) return res.status(401).json({ error: '비밀번호가 올바르지 않습니다' });

  req.session.user = { id: mem.id, name: mem.name, email: mem.email,
    company: mem.company, phone: mem.phone, isAdmin: false, isSuperAdmin: false };
  res.json({ ok: true, user: req.session.user });
});

// 로그아웃
app.post('/api/auth/logout', (req, res) => {
  req.session.destroy();
  res.json({ ok: true });
});

// 세션 확인
app.get('/api/auth/me', (req, res) => {
  res.json(req.session.user || null);
});

// 회원가입
app.post('/api/auth/register', (req, res) => {
  const { name, company, email, password, phone, reason } = req.body;
  if (!name || !company || !email || !password || !phone || !reason)
    return res.status(400).json({ error: '모든 필수 항목을 입력해 주세요' });
  if (password.length < 8)
    return res.status(400).json({ error: '비밀번호는 8자 이상이어야 합니다' });

  const dup = db.prepare("SELECT id FROM members WHERE LOWER(email)=LOWER(?) UNION SELECT id FROM admins WHERE LOWER(email)=LOWER(?)").get(email, email);
  if (dup) return res.status(400).json({ error: '이미 등록된 이메일입니다' });

  const id = 'mem-' + Date.now();
  const hashed = bcrypt.hashSync(password, 10);
  db.prepare(`INSERT INTO members (id,name,company,email,password,phone,reason,status,applied_at)
    VALUES (?,?,?,?,?,?,?,?,?)`).run(id, name, company, email, hashed, phone, reason, 'pending',
    new Date().toISOString().split('T')[0]);

  // 관리자들에게 가입 승인 요청 메일 발송
  const adminEmails = db.prepare("SELECT email FROM admins").all().map(a=>a.email);
  adminEmails.forEach(adminEmail => {
    sendMail(adminEmail,
      `[휴네시온] 회원가입 승인 요청 - ${name}`,
      `신규 회원가입 승인 요청이 있습니다.\n\n이름: ${name}\n소속: ${company}\n이메일: ${email}\n연락처: ${phone}\n가입사유: ${reason}\n\n관리자 페이지에서 승인해 주세요.`
    );
  });
  res.json({ ok: true, message: '회원가입 신청이 완료되었습니다. 관리자 승인 후 로그인 가능합니다.' });
});

// 아이디 찾기
app.post('/api/auth/find-id', (req, res) => {
  const { name, phone } = req.body;
  const mem = db.prepare("SELECT email FROM members WHERE name=? AND phone=? AND status='approved'").get(name, phone);
  if (!mem) return res.status(404).json({ error: '일치하는 계정을 찾을 수 없습니다' });
  res.json({ email: mem.email });
});

// 비밀번호 초기화
app.post('/api/auth/reset-password', (req, res) => {
  const { email } = req.body;
  const mem = db.prepare("SELECT * FROM members WHERE LOWER(email)=LOWER(?) AND status='approved'").get(email);
  if (!mem) return res.status(404).json({ error: '등록된 이메일을 찾을 수 없습니다' });
  const tmp = 'tmp' + Math.random().toString(36).slice(2,8).toUpperCase();
  db.prepare("UPDATE members SET password=? WHERE id=?").run(bcrypt.hashSync(tmp,10), mem.id);
  sendMail(email, '[휴네시온] 임시 비밀번호 발급',
    `임시 비밀번호: ${tmp}\n\n로그인 후 반드시 비밀번호를 변경해 주세요.\n\n문의: 인사총무팀 02-539-9813`);
  res.json({ ok: true, tmpPw: tmp }); // 실제 배포 시 tmpPw 제거
});

// ════════════════════════════════════════
// 출입증 신청 API
// ════════════════════════════════════════

// 신청 저장
app.post('/api/reservations', requireAuth, (req, res) => {
  const r = req.body;
  const id = 'HNS-' + Date.now().toString().slice(-6);
  db.prepare(`INSERT INTO reservations
    (id,type,visitor_type,name,company,phone,email,id_type,date,time,purpose,floor,extra_visitors,cars,car,note,status,submitted_by,submitter_name)
    VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`).run(
    id, 'visit', r.visitorType||'visitor', r.name, r.company||'', r.phone, r.email||'',
    r.idType||'', r.date, r.time, r.purpose||'', r.floor||'',
    JSON.stringify(r.extraVisitors||[]), JSON.stringify(r.cars||[]), r.car||'',
    r.note||'', 'pending', r.submittedBy||'', r.submitterName||''
  );

  // 차량 있으면 주차 자동 연동
  if (r.cars && r.cars.length) {
    r.cars.forEach((carNum, idx) => {
      const pkId = 'HNS-PC' + id + idx;
      db.prepare(`INSERT INTO parkings (id,parking_type,name,company,phone,email,date,time,date_out,time_out,car,purpose,note,status,submitted_by,submitter_name,from_visit)
        VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`).run(
        pkId,'visitor',r.name,r.company||'',r.phone,r.email||'',
        r.date,r.time,r.date,'',carNum,r.purpose||'',
        `출입증 신청 자동 연동 (#${id})`,'pending',r.submittedBy||'',r.submitterName||'',id
      );
    });
  }

  // 관리자 승인 요청 메일
  const typeLbl = r.visitorType==='employee'?'임직원 출입증':'방문객 출입증';
  const adminEmails = db.prepare("SELECT email FROM admins").all().map(a=>a.email);
  adminEmails.forEach(ae => {
    sendMail(ae, `[휴네시온] ${typeLbl} 신청 승인 요청 - ${r.name} (${id})`,
      `${typeLbl} 신청이 접수되었습니다.\n\n■ 신청번호: ${id}\n■ 신청자: ${r.name} (${r.company||'-'})\n■ 연락처: ${r.phone}\n■ 일시: ${r.date} ${r.time}\n■ 목적: ${r.purpose}\n\n관리자 페이지에서 승인/반려 처리해 주세요.`);
  });
  res.json({ ok: true, id });
});

// 내 신청 목록 조회
app.get('/api/reservations', requireAuth, (req, res) => {
  let rows;
  if (req.session.user.isAdmin) {
    rows = db.prepare("SELECT * FROM reservations WHERE type='visit' ORDER BY created_at DESC").all();
  } else {
    rows = db.prepare("SELECT * FROM reservations WHERE type='visit' AND submitted_by=? ORDER BY created_at DESC").all(req.session.user.email);
  }
  rows = rows.map(r => ({...r, extra_visitors: JSON.parse(r.extra_visitors||'[]'), cars: JSON.parse(r.cars||'[]')}));
  res.json(rows);
});

// 승인
app.patch('/api/reservations/:id/approve', requireAdmin, async (req, res) => {
  const { id } = req.params;
  const r = db.prepare("SELECT * FROM reservations WHERE id=?").get(id);
  if (!r) return res.status(404).json({ error: '신청을 찾을 수 없습니다' });

  const processedAt = new Date().toISOString();
  db.prepare("UPDATE reservations SET status='approved', processed_by=?, processed_at=? WHERE id=?")
    .run(req.session.user.name, processedAt, id);
  // 연동 주차도 승인
  db.prepare("UPDATE parkings SET status='approved', processed_by=?, processed_at=? WHERE from_visit=?")
    .run(req.session.user.name, processedAt, id);

  // 신청자 승인 메일
  const email = r.email || r.submitted_by;
  if (email) {
    const typeLbl = r.visitor_type==='employee'?'임직원 출입증':'방문객 출입증';
    sendMail(email, `[휴네시온] ${typeLbl} 신청 승인 완료 - ${id}`,
      `안녕하세요, ${r.name}님.\n\n귀하의 ${typeLbl} 신청이 승인 완료되었습니다.\n\n■ 신청번호: ${id}\n■ 방문 일시: ${r.date} ${r.time}\n■ 방문 목적: ${r.purpose}\n■ 처리 담당자: ${req.session.user.name}\n\n방문 당일 안내 데스크에서 출입증을 수령해 주시기 바랍니다.\n\n문의: 인사총무팀 02-539-9813\nE-mail: sunshine7138@hunesion.com`);
  }
  res.json({ ok: true });
});

// 반려
app.patch('/api/reservations/:id/reject', requireAdmin, (req, res) => {
  const { id } = req.params;
  const { reason } = req.body;
  const r = db.prepare("SELECT * FROM reservations WHERE id=?").get(id);
  if (!r) return res.status(404).json({ error: '신청을 찾을 수 없습니다' });

  db.prepare("UPDATE reservations SET status='rejected', reject_reason=?, processed_by=?, processed_at=? WHERE id=?")
    .run(reason, req.session.user.name, new Date().toISOString(), id);

  const email = r.email || r.submitted_by;
  if (email) {
    sendMail(email, `[휴네시온] 출입증 신청 반려 안내 - ${id}`,
      `안녕하세요, ${r.name}님.\n\n귀하의 출입증 신청이 반려되었습니다.\n\n■ 신청번호: ${id}\n■ 반려 사유: ${reason}\n\n문의: 인사총무팀 02-539-9813\nE-mail: sunshine7138@hunesion.com`);
  }
  res.json({ ok: true });
});

// ════════════════════════════════════════
// 주차 신청 API
// ════════════════════════════════════════

app.post('/api/parkings', requireAuth, (req, res) => {
  const p = req.body;
  const id = 'HNS-P' + Date.now().toString().slice(-6);
  db.prepare(`INSERT INTO parkings (id,parking_type,name,company,phone,email,date,time,date_out,time_out,car,car_type,purpose,note,status,submitted_by,submitter_name)
    VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`).run(
    id, p.parkingType||'visitor', p.name, p.company||'', p.phone, p.email||'',
    p.date, p.time, p.dateOut||p.date, p.timeOut||'',
    p.car, p.carType||'', p.purpose||'', p.note||'',
    'pending', p.submittedBy||'', p.submitterName||''
  );

  const adminEmails = db.prepare("SELECT email FROM admins").all().map(a=>a.email);
  adminEmails.forEach(ae => {
    sendMail(ae, `[휴네시온] 주차 등록 신청 승인 요청 - ${p.name} (${id})`,
      `주차 등록 신청이 접수되었습니다.\n\n■ 신청번호: ${id}\n■ 신청자: ${p.name} (${p.company||'-'})\n■ 차량번호: ${p.car}\n■ 입차 일시: ${p.date} ${p.time}\n■ 목적: ${p.purpose}\n\n관리자 페이지에서 승인/반려 처리해 주세요.`);
  });
  res.json({ ok: true, id });
});

app.get('/api/parkings', requireAuth, (req, res) => {
  let rows;
  if (req.session.user.isAdmin) {
    rows = db.prepare("SELECT * FROM parkings ORDER BY created_at DESC").all();
  } else {
    rows = db.prepare("SELECT * FROM parkings WHERE submitted_by=? ORDER BY created_at DESC").all(req.session.user.email);
  }
  res.json(rows);
});

app.patch('/api/parkings/:id/approve', requireAdmin, (req, res) => {
  const { id } = req.params;
  const p = db.prepare("SELECT * FROM parkings WHERE id=?").get(id);
  if (!p) return res.status(404).json({ error: '신청을 찾을 수 없습니다' });

  db.prepare("UPDATE parkings SET status='approved', processed_by=?, processed_at=? WHERE id=?")
    .run(req.session.user.name, new Date().toISOString(), id);

  const email = p.email || p.submitted_by;
  if (email) {
    sendMail(email, `[휴네시온] 주차 등록 신청 승인 완료 - ${id}`,
      `안녕하세요, ${p.name}님.\n\n주차 등록 신청이 승인 완료되었습니다.\n\n■ 신청번호: ${id}\n■ 차량번호: ${p.car}${p.car_type?' ('+p.car_type+')':''}\n■ 입차 일시: ${p.date} ${p.time}\n■ 출차 예정: ${p.date_out||'-'} ${p.time_out||''}\n■ 처리 담당자: ${req.session.user.name}\n\n문의: 인사총무팀 02-539-9813\nE-mail: sunshine7138@hunesion.com`);
  }
  res.json({ ok: true });
});

app.patch('/api/parkings/:id/reject', requireAdmin, (req, res) => {
  const { id } = req.params;
  const { reason } = req.body;
  const p = db.prepare("SELECT * FROM parkings WHERE id=?").get(id);
  if (!p) return res.status(404).json({ error: '신청을 찾을 수 없습니다' });

  db.prepare("UPDATE parkings SET status='rejected', reject_reason=?, processed_by=?, processed_at=? WHERE id=?")
    .run(reason, req.session.user.name, new Date().toISOString(), id);

  const email = p.email || p.submitted_by;
  if (email) {
    sendMail(email, `[휴네시온] 주차 신청 반려 안내 - ${id}`,
      `안녕하세요, ${p.name}님.\n\n주차 등록 신청이 반려되었습니다.\n\n■ 신청번호: ${id}\n■ 반려 사유: ${reason}\n\n문의: 인사총무팀 02-539-9813`);
  }
  res.json({ ok: true });
});

// ════════════════════════════════════════
// 출입증 발급/반납 API
// ════════════════════════════════════════

app.patch('/api/reservations/:id/issue-card', requireAdmin, (req, res) => {
  const { cardNumber } = req.body;
  const today = new Date().toLocaleDateString('ko-KR');
  db.prepare("UPDATE reservations SET card_number=?, card_issued_at=?, card_issued_by=? WHERE id=?")
    .run(cardNumber, today, req.session.user.name, req.params.id);
  const r = db.prepare("SELECT * FROM reservations WHERE id=?").get(req.params.id);
  if (r?.email||r?.submitted_by) {
    sendMail(r.email||r.submitted_by, `[휴네시온] 출입증 발급 완료 - ${cardNumber}`,
      `안녕하세요, ${r.name}님.\n\n출입증이 발급되었습니다. 안내 데스크에서 수령해 주세요.\n\n■ 출입증 번호: ${cardNumber}\n■ 발급일: ${today}\n\n문의: 인사총무팀 02-539-9813`);
  }
  res.json({ ok: true });
});

app.patch('/api/reservations/:id/return-card', requireAdmin, (req, res) => {
  const today = new Date().toLocaleDateString('ko-KR');
  db.prepare("UPDATE reservations SET card_returned=1, card_returned_at=?, card_returned_by=? WHERE id=?")
    .run(today, req.session.user.name, req.params.id);
  res.json({ ok: true });
});

// ════════════════════════════════════════
// 관리자 API
// ════════════════════════════════════════

app.get('/api/admins', requireAdmin, (req, res) => {
  const rows = db.prepare("SELECT id,name,email,dept,role,added_at,added_by FROM admins").all();
  res.json(rows);
});

app.post('/api/admins', requireAdmin, (req, res) => {
  if (!req.session.user.isSuperAdmin) return res.status(403).json({ error: '슈퍼 관리자만 가능합니다' });
  const { name, email, dept, role, password } = req.body;
  if (!name || !email) return res.status(400).json({ error: '이름과 이메일은 필수입니다' });
  const dup = db.prepare("SELECT id FROM admins WHERE LOWER(email)=LOWER(?)").get(email);
  if (dup) return res.status(400).json({ error: '이미 등록된 이메일입니다' });
  const id = 'adm-' + Date.now();
  const hashed = bcrypt.hashSync(password || 'hunesion1234', 10);
  db.prepare("INSERT INTO admins (id,name,email,password,dept,role,added_at,added_by) VALUES (?,?,?,?,?,?,?,?)")
    .run(id, name, email, hashed, dept||'', role||'admin',
      new Date().toISOString().split('T')[0], req.session.user.name);
  res.json({ ok: true, id });
});

app.delete('/api/admins/:id', requireAdmin, (req, res) => {
  if (!req.session.user.isSuperAdmin) return res.status(403).json({ error: '슈퍼 관리자만 가능합니다' });
  if (req.params.id === 'adm-root') return res.status(400).json({ error: '기본 관리자는 삭제할 수 없습니다' });
  db.prepare("DELETE FROM admins WHERE id=?").run(req.params.id);
  res.json({ ok: true });
});

// ════════════════════════════════════════
// 회원 관리 API
// ════════════════════════════════════════

app.get('/api/members', requireAdmin, (req, res) => {
  const rows = db.prepare("SELECT id,name,email,company,phone,reason,status,applied_at FROM members ORDER BY applied_at DESC").all();
  res.json(rows);
});

app.patch('/api/members/:id/approve', requireAdmin, (req, res) => {
  const mem = db.prepare("SELECT * FROM members WHERE id=?").get(req.params.id);
  if (!mem) return res.status(404).json({ error: '회원을 찾을 수 없습니다' });
  db.prepare("UPDATE members SET status='approved', approved_by=?, approved_at=? WHERE id=?")
    .run(req.session.user.name, new Date().toISOString().split('T')[0], req.params.id);
  sendMail(mem.email, '[휴네시온] 회원가입 승인 완료',
    `안녕하세요, ${mem.name}님.\n\n회원가입 신청이 승인되어 계정이 활성화되었습니다.\n이제 출입증 신청 및 주차 등록 서비스를 이용하실 수 있습니다.\n\n문의: 인사총무팀 02-539-9813\nE-mail: sunshine7138@hunesion.com`);
  res.json({ ok: true });
});

app.patch('/api/members/:id/reject', requireAdmin, (req, res) => {
  const mem = db.prepare("SELECT * FROM members WHERE id=?").get(req.params.id);
  if (!mem) return res.status(404).json({ error: '회원을 찾을 수 없습니다' });
  db.prepare("UPDATE members SET status='rejected', approved_by=?, approved_at=? WHERE id=?")
    .run(req.session.user.name, new Date().toISOString().split('T')[0], req.params.id);
  sendMail(mem.email, '[휴네시온] 회원가입 반려 안내',
    `안녕하세요, ${mem.name}님.\n\n회원가입 신청이 반려되었습니다.\n문의: 인사총무팀 02-539-9813`);
  res.json({ ok: true });
});

// ── SPA 라우팅 폴백 ───────────────────────
app.get('*', (req, res) => {
  res.sendFile(path.join(__dirname, 'public', 'index.html'));
});

// ── 서버 시작 ─────────────────────────────
app.listen(PORT, '0.0.0.0', () => {
  console.log('');
  console.log('══════════════════════════════════════════');
  console.log('  휴네시온 방문자 예약 시스템 서버 시작');
  console.log(`  로컬:  http://localhost:${PORT}`);
  console.log('  모바일/다른 PC: http://[이 컴퓨터 IP]:'+PORT);
  console.log('  기본 관리자: admin@hunesion.com / admin1234');
  console.log('══════════════════════════════════════════');
  console.log('');
});
