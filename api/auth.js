// تسجيل دخول الأدمن على السيرفر — لا تُخزَّن بيانات الأدمن في الواجهة
// POST { username, password } → { ok, token, expiresAt }
// يُستخدم التوكن في Authorization: Bearer <token> لعمليات الأدمن

import { kv } from '@vercel/kv';
import crypto from 'crypto';

const ADMIN_USERNAME = process.env.ADMIN_USERNAME || 'yassin201016171819-+}{system:admin}';
const ADMIN_PASSWORD = process.env.ADMIN_PASSWORD || 'xmgjkdfkpadsd';
const ADMIN_SECRET = process.env.ADMIN_SECRET || 'tfs-admin-secret-change-me-in-production-2026';
const TOKEN_TTL_MS = 12 * 60 * 60 * 1000; // 12 ساعة

function sign(payload) {
  const data = Buffer.from(JSON.stringify(payload)).toString('base64url');
  const sig = crypto.createHmac('sha256', ADMIN_SECRET).update(data).digest('base64url');
  return `${data}.${sig}`;
}

function verify(token) {
  if (!token || typeof token !== 'string') return null;
  const parts = token.split('.');
  if (parts.length !== 2) return null;
  const [data, sig] = parts;
  const expected = crypto.createHmac('sha256', ADMIN_SECRET).update(data).digest('base64url');
  if (sig !== expected) return null;
  try {
    const payload = JSON.parse(Buffer.from(data, 'base64url').toString());
    if (!payload || payload.role !== 'admin') return null;
    if (payload.exp && Date.now() > payload.exp) return null;
    return payload;
  } catch {
    return null;
  }
}

export function verifyAdminToken(req) {
  const h = req.headers.authorization || req.headers.Authorization || '';
  const m = String(h).match(/^Bearer\s+(.+)$/i);
  if (!m) return null;
  return verify(m[1].trim());
}

export default async function handler(req, res) {
  res.setHeader('Access-Control-Allow-Origin', '*');
  res.setHeader('Access-Control-Allow-Methods', 'POST, OPTIONS');
  res.setHeader('Access-Control-Allow-Headers', 'Content-Type, Authorization');

  if (req.method === 'OPTIONS') return res.status(204).end();

  if (req.method !== 'POST') {
    res.setHeader('Allow', ['POST']);
    return res.status(405).json({ error: 'طريقة غير مسموحة' });
  }

  try {
    const { username, password, action } = req.body || {};

    // التحقق من توكن موجود
    if (action === 'verify') {
      const payload = verifyAdminToken(req);
      if (!payload) return res.status(401).json({ ok: false, error: 'غير مصرح' });
      return res.status(200).json({ ok: true, role: 'admin', exp: payload.exp });
    }

    if (!username || !password) {
      return res.status(400).json({ error: 'اسم المستخدم وكلمة المرور مطلوبان' });
    }

    if (username !== ADMIN_USERNAME || password !== ADMIN_PASSWORD) {
      return res.status(401).json({ error: 'بيانات الدخول غير صحيحة' });
    }

    const exp = Date.now() + TOKEN_TTL_MS;
    const token = sign({ role: 'admin', u: ADMIN_USERNAME, exp });

    // تسجيل اختياري في KV (للمراجعة)
    try {
      await kv.set('tfs_admin_last_login', { at: Date.now(), exp }, { ex: 60 * 60 * 24 * 7 });
    } catch (_) {}

    return res.status(200).json({
      ok: true,
      token,
      expiresAt: exp,
      username: ADMIN_USERNAME
    });
  } catch (err) {
    console.error('API /api/auth error:', err);
    return res.status(500).json({ error: 'حدث خطأ في السيرفر' });
  }
}
