// API مشترك لقراءة/حفظ البيانات عبر Vercel KV
// المفاتيح العامة للقراءة للجميع
// الكتابة على مفاتيح حساسة تتطلب توكن أدمن

import { kv } from '@vercel/kv';
import crypto from 'crypto';

const ADMIN_SECRET = process.env.ADMIN_SECRET || 'tfs-admin-secret-change-me-in-production-2026';

const PUBLIC_READ_KEYS = new Set([
  'tfs_users',
  'tfs_posts',
  'tfs_avatars',
  'tfs_bot_chats',
  'tfs_site_config'
]);

// مفاتيح يمكن لأي زائر مسجّل كتابتها (مجتمع)
const PUBLIC_WRITE_KEYS = new Set([
  'tfs_users',
  'tfs_posts',
  'tfs_avatars',
  'tfs_bot_chats'
]);

// مفاتيح للأدمن فقط
const ADMIN_ONLY_KEYS = new Set([
  'tfs_site_config'
]);

function verifyAdminToken(req) {
  const h = req.headers.authorization || req.headers.Authorization || '';
  const m = String(h).match(/^Bearer\s+(.+)$/i);
  if (!m) return null;
  const token = m[1].trim();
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

export default async function handler(req, res) {
  res.setHeader('Access-Control-Allow-Origin', '*');
  res.setHeader('Access-Control-Allow-Methods', 'GET, POST, OPTIONS');
  res.setHeader('Access-Control-Allow-Headers', 'Content-Type, Authorization');

  if (req.method === 'OPTIONS') return res.status(204).end();

  try {
    if (req.method === 'GET') {
      const key = req.query.key;
      if (!PUBLIC_READ_KEYS.has(key)) {
        return res.status(400).json({ error: 'مفتاح غير مسموح' });
      }
      const value = await kv.get(key);
      return res.status(200).json({ key, value: value ?? null });
    }

    if (req.method === 'POST') {
      const { key, value } = req.body || {};
      if (!key) {
        return res.status(400).json({ error: 'المفتاح مطلوب' });
      }

      if (ADMIN_ONLY_KEYS.has(key)) {
        const admin = verifyAdminToken(req);
        if (!admin) {
          return res.status(401).json({ error: 'يتطلب صلاحية أدمن' });
        }
      } else if (!PUBLIC_WRITE_KEYS.has(key)) {
        return res.status(400).json({ error: 'مفتاح غير مسموح' });
      }

      await kv.set(key, value);
      return res.status(200).json({ ok: true });
    }

    res.setHeader('Allow', ['GET', 'POST']);
    return res.status(405).json({ error: 'طريقة غير مسموحة' });
  } catch (err) {
    console.error('API /api/data error:', err);
    return res.status(500).json({ error: 'حدث خطأ في السيرفر، حاول مرة أخرى' });
  }
}
