import 'dotenv/config';
import express from 'express';
import cors from 'cors';
import helmet from 'helmet';
import rateLimit from 'express-rate-limit';
import { createClient } from '@supabase/supabase-js';

const app = express();
const PORT = process.env.PORT || 4000;

const SUPABASE_URL = process.env.SUPABASE_URL;
const SUPABASE_SECRET_KEY = process.env.SUPABASE_SECRET_KEY;

if (!SUPABASE_URL || !SUPABASE_SECRET_KEY) {
  console.error('❌ Missing SUPABASE_URL or SUPABASE_SECRET_KEY in environment variables.');
  process.exit(1);
}

const supabaseAdmin = createClient(SUPABASE_URL, SUPABASE_SECRET_KEY, {
  auth: { autoRefreshToken: false, persistSession: false },
});

const allowedOrigins = (process.env.FRONTEND_URL || '')
  .split(',')
  .map((s) => s.trim())
  .filter(Boolean);

app.use(helmet());
app.use(
  cors({
    origin: (origin, cb) => {
      if (!origin || allowedOrigins.length === 0 || allowedOrigins.includes(origin) || origin.endsWith('.vercel.app')) {
        return cb(null, true);
      }
      return cb(new Error('Not allowed by CORS'));
    },
    credentials: true,
  })
);
app.use(express.json({ limit: '5mb' }));
app.use(rateLimit({ windowMs: 15 * 60 * 1000, max: 300 }));

async function requireAuth(req, res, next) {
  try {
    const auth = req.headers.authorization || '';
    const token = auth.startsWith('Bearer ') ? auth.slice(7) : null;
    if (!token) return res.status(401).json({ message: 'مطلوب تسجيل الدخول أولاً.' });

    const { data: authData, error: authErr } = await supabaseAdmin.auth.getUser(token);
    if (authErr || !authData?.user) return res.status(401).json({ message: 'جلسة غير صالحة أو منتهية.' });

    const { data: dbUser, error: userErr } = await supabaseAdmin
      .from('users')
      .select('*')
      .eq('id', authData.user.id)
      .single();

    if (userErr || !dbUser) return res.status(403).json({ message: 'حساب المستخدم غير مكتمل.' });
    if (dbUser.is_banned) return res.status(403).json({ message: 'هذا الحساب محظور إدارياً.' });

    req.user = dbUser;
    next();
  } catch (err) {
    res.status(500).json({ message: 'خطأ في التحقق من الهوية.' });
  }
}

const requireRoles = (roles) => (req, res, next) => {
  if (!req.user || !roles.includes(req.user.role)) {
    return res.status(403).json({ message: 'ليس لديك صلاحية تنفيذ هذا الإجراء.' });
  }
  next();
};

async function writeAudit(actor, action, targetType, targetId, details) {
  await supabaseAdmin.from('audit_logs').insert({
    actor_id: actor.id,
    actor_name: actor.name,
    actor_role: actor.role,
    action,
    target_type: targetType,
    target_id: String(targetId),
    details,
  });
}

// Health check
app.get('/health', (_req, res) => res.json({ ok: true, service: 'madar-backend' }));

// 1. Public Store Snapshot
app.get('/api/store/bootstrap', async (_req, res) => {
  const [cats, apps, versions, banners, reviews, settings] = await Promise.all([
    supabaseAdmin.from('categories').select('*').eq('is_active', true).order('sort_order'),
    supabaseAdmin.from('apps').select('*').eq('status', 'PUBLISHED').order('sort_order'),
    supabaseAdmin.from('app_versions').select('*').order('release_date', { ascending: false }),
    supabaseAdmin.from('home_banners').select('*').eq('is_active', true).order('sort_order'),
    supabaseAdmin.from('app_reviews').select('*, users(name, avatar_url)').order('created_at', { ascending: false }).limit(100),
    supabaseAdmin.from('store_settings').select('*').eq('id', 1).single(),
  ]);

  if (apps.error) return res.status(500).json({ message: apps.error.message });
  res.json({
    categories: cats.data || [],
    apps: apps.data || [],
    versions: versions.data || [],
    banners: banners.data || [],
    reviews: reviews.data || [],
    settings: settings.data || null,
  });
});

// 2. High-Speed Direct Download (Signed Storage URL or External Mirror)
app.post('/api/apps/:id/download', async (req, res) => {
  const { versionId } = req.body || {};
  const { data: appRow } = await supabaseAdmin.from('apps').select('*').eq('id', req.params.id).single();
  if (!appRow || appRow.status !== 'PUBLISHED') return res.status(404).json({ message: 'التطبيق غير متاح.' });
  if (appRow.is_download_disabled) return res.status(403).json({ message: 'التحميل معطل مؤقتاً.' });

  let verQuery = supabaseAdmin.from('app_versions').select('*').eq('app_id', appRow.id);
  verQuery = versionId ? verQuery.eq('id', versionId) : verQuery.eq('is_current', true);
  const { data: ver } = await verQuery.limit(1).single();
  if (!ver) return res.status(404).json({ message: 'ملف الإصدار غير موجود.' });

  let downloadUrl = ver.mirror_url || '';
  if (!downloadUrl && ver.object_key) {
    const { data: signed, error: signErr } = await supabaseAdmin.storage
      .from('app-packages')
      .createSignedUrl(ver.object_key, 600, { download: `${appRow.slug}-v${ver.version_name}.${ver.format.toLowerCase()}` });
    if (signErr) return res.status(500).json({ message: signErr.message });
    downloadUrl = signed.signedUrl;
  }

  await supabaseAdmin.from('apps').update({ downloads_count: Number(appRow.downloads_count || 0) + 1 }).eq('id', appRow.id);
  res.json({ downloadUrl, version: ver });
});

// 3. Reviews & Reports
app.post('/api/apps/:id/reviews', requireAuth, async (req, res) => {
  const rating = Number(req.body?.rating);
  const comment = String(req.body?.comment || '').trim();
  if (!comment || rating < 1 || rating > 5) return res.status(400).json({ message: 'بيانات المراجعة غير صالحة.' });

  const { data, error } = await supabaseAdmin
    .from('app_reviews')
    .insert({ app_id: req.params.id, user_id: req.user.id, rating, comment })
    .select('*, users(name, avatar_url)')
    .single();
  if (error) return res.status(400).json({ message: error.message });

  const { data: allRevs } = await supabaseAdmin.from('app_reviews').select('rating').eq('app_id', req.params.id);
  if (allRevs?.length) {
    const avg = Number((allRevs.reduce((s, r) => s + r.rating, 0) / allRevs.length).toFixed(2));
    await supabaseAdmin.from('apps').update({ rating_avg: avg, rating_count: allRevs.length }).eq('id', req.params.id);
  }
  res.json(data);
});

app.post('/api/apps/:id/reports', requireAuth, async (req, res) => {
  const { reason, details } = req.body || {};
  const { error } = await supabaseAdmin.from('app_reports').insert({
    app_id: req.params.id, reporter_id: req.user.id, reason: String(reason || 'مشكلة'), details: String(details || ''),
  });
  if (error) return res.status(400).json({ message: error.message });
  res.json({ ok: true });
});

// 4. Developer Portal Routes
app.post('/api/developer/apply', requireAuth, async (req, res) => {
  const { studioName, website, supportEmail, bio } = req.body || {};
  const { data, error } = await supabaseAdmin
    .from('developers')
    .upsert({ user_id: req.user.id, studio_name: studioName, website, support_email: supportEmail, bio, status: 'PENDING' }, { onConflict: 'user_id' })
    .select()
    .single();
  if (error) return res.status(400).json({ message: error.message });
  res.json(data);
});

app.post('/api/developer/signed-upload', requireAuth, requireRoles(['DEVELOPER', 'ADMIN', 'OWNER']), async (req, res) => {
  const { bucket, filePath } = req.body || {};
  if (!['app-assets', 'app-packages'].includes(bucket) || !filePath) {
    return res.status(400).json({ message: 'بيانات الرفع غير صالحة.' });
  }
  const { data, error } = await supabaseAdmin.storage.from(bucket).createSignedUploadUrl(filePath);
  if (error) return res.status(400).json({ message: error.message });
  res.json(data);
});

app.get('/api/developer/my-apps', requireAuth, requireRoles(['DEVELOPER', 'ADMIN', 'OWNER']), async (req, res) => {
  const { data: dev } = await supabaseAdmin.from('developers').select('*').eq('user_id', req.user.id).maybeSingle();
  const appsQuery = dev
    ? supabaseAdmin.from('apps').select('*').eq('developer_id', dev.id).order('updated_at', { ascending: false })
    : supabaseAdmin.from('apps').select('*').order('updated_at', { ascending: false });
  const { data: apps } = await appsQuery;
  res.json({ developer: dev, apps: apps || [] });
});

app.post('/api/developer/apps', requireAuth, requireRoles(['DEVELOPER', 'ADMIN', 'OWNER']), async (req, res) => {
  const b = req.body || {};
  let { data: dev } = await supabaseAdmin.from('developers').select('*').eq('user_id', req.user.id).maybeSingle();
  if (!dev) {
    const { data: created } = await supabaseAdmin.from('developers').insert({
      user_id: req.user.id, studio_name: req.user.name, support_email: req.user.email, status: 'APPROVED', verified: true,
    }).select().single();
    dev = created;
  }

  const { data: cfg } = await supabaseAdmin.from('store_settings').select('require_app_review_before_publish').eq('id', 1).single();
  const enforcedStatus = cfg?.require_app_review_before_publish === false && ['ADMIN', 'OWNER'].includes(req.user.role)
    ? 'PUBLISHED' : 'PENDING_REVIEW';

  const { data: appRow, error: appErr } = await supabaseAdmin.from('apps').insert({
    slug: `${String(b.name || 'app').toLowerCase().replace(/[^a-z0-9\u0600-\u06FF]+/g, '-')}-${Date.now().toString().slice(-4)}`,
    package_name: b.packageName || null,
    name: b.name,
    short_description: b.shortDescription,
    full_description: b.fullDescription,
    icon_url: b.iconUrl,
    cover_url: b.coverUrl || b.iconUrl,
    screenshots: b.screenshots || [],
    category_id: b.categoryId,
    developer_id: dev.id,
    developer_name: dev.studio_name,
    status: enforcedStatus,
    is_mod: Boolean(b.isMod),
    mod_features: b.modFeatures || [],
    abi_arch: b.abiArch || 'Universal (arm64-v8a)',
    requirements: b.requirements || ['Android 9.0+'],
    tags: b.tags || [],
  }).select().single();

  if (appErr) return res.status(400).json({ message: appErr.message });

  await supabaseAdmin.from('app_versions').insert({
    app_id: appRow.id,
    version_name: b.versionName || '1.0.0',
    version_code: Number(b.versionCode || 100),
    format: ['APK', 'AAB', 'XAPK'].includes(b.format) ? b.format : 'APK',
    size_bytes: Number(b.sizeBytes || 0),
    size_label: b.sizeLabel || '0 MB',
    changelog: b.changelog || 'الإصدار الأولي',
    object_key: b.objectKey || null,
    mirror_url: b.mirrorUrl || null,
    sha256_checksum: b.sha256Checksum || null,
    is_current: true,
  });

  res.status(201).json(appRow);
});

app.post('/api/developer/apps/:id/versions', requireAuth, requireRoles(['DEVELOPER', 'ADMIN', 'OWNER']), async (req, res) => {
  const b = req.body || {};
  await supabaseAdmin.from('app_versions').update({ is_current: false }).eq('app_id', req.params.id);
  const { data, error } = await supabaseAdmin.from('app_versions').insert({
    app_id: req.params.id,
    version_name: b.versionName,
    version_code: Number(b.versionCode || 101),
    format: ['APK', 'AAB', 'XAPK'].includes(b.format) ? b.format : 'APK',
    size_bytes: Number(b.sizeBytes || 0),
    size_label: b.sizeLabel || '0 MB',
    changelog: b.changelog || '',
    object_key: b.objectKey || null,
    mirror_url: b.mirrorUrl || null,
    is_current: true,
  }).select().single();
  if (error) return res.status(400).json({ message: error.message });
  await supabaseAdmin.from('apps').update({ updated_at: new Date().toISOString() }).eq('id', req.params.id);
  res.status(201).json(data);
});

// 5. Admin Panel Protected Routes
app.get('/api/admin/overview', requireAuth, requireRoles(['OWNER', 'ADMIN', 'MODERATOR']), async (_req, res) => {
  const [apps, users, developers, categories, banners, reports, reviews, logs, settings] = await Promise.all([
    supabaseAdmin.from('apps').select('*').order('created_at', { ascending: false }),
    supabaseAdmin.from('users').select('*').order('created_at', { ascending: false }),
    supabaseAdmin.from('developers').select('*').order('created_at', { ascending: false }),
    supabaseAdmin.from('categories').select('*').order('sort_order'),
    supabaseAdmin.from('home_banners').select('*').order('sort_order'),
    supabaseAdmin.from('app_reports').select('*, apps(name)').order('created_at', { ascending: false }),
    supabaseAdmin.from('app_reviews').select('*, users(name)').order('created_at', { ascending: false }),
    supabaseAdmin.from('audit_logs').select('*').order('created_at', { ascending: false }).limit(100),
    supabaseAdmin.from('store_settings').select('*').eq('id', 1).single(),
  ]);
  res.json({
    apps: apps.data || [], users: users.data || [], developers: developers.data || [],
    categories: categories.data || [], banners: banners.data || [], reports: reports.data || [],
    reviews: reviews.data || [], auditLogs: logs.data || [], settings: settings.data,
  });
});

app.patch('/api/admin/apps/:id', requireAuth, requireRoles(['OWNER', 'ADMIN', 'MODERATOR']), async (req, res) => {
  const { data, error } = await supabaseAdmin.from('apps').update({ ...req.body, updated_at: new Date().toISOString() }).eq('id', req.params.id).select().single();
  if (error) return res.status(400).json({ message: error.message });
  await writeAudit(req.user, 'UPDATE_APP', 'APP', req.params.id, `تحديث حالة/خصائص التطبيق ${data.name}`);
  res.json(data);
});

app.delete('/api/admin/apps/:id', requireAuth, requireRoles(['OWNER', 'ADMIN']), async (req, res) => {
  const { error } = await supabaseAdmin.from('apps').delete().eq('id', req.params.id);
  if (error) return res.status(400).json({ message: error.message });
  await writeAudit(req.user, 'DELETE_APP', 'APP', req.params.id, 'حذف تطبيق نهائياً');
  res.json({ ok: true });
});

app.patch('/api/admin/developers/:id', requireAuth, requireRoles(['OWNER', 'ADMIN', 'MODERATOR']), async (req, res) => {
  const { status } = req.body || {};
  const { data, error } = await supabaseAdmin.from('developers').update({ status, verified: status === 'APPROVED' }).eq('id', req.params.id).select().single();
  if (error) return res.status(400).json({ message: error.message });
  if (status === 'APPROVED' && data.user_id) {
    await supabaseAdmin.from('users').update({ role: 'DEVELOPER' }).eq('id', data.user_id).eq('role', 'USER');
  }
  await writeAudit(req.user, 'UPDATE_DEVELOPER', 'DEVELOPER', req.params.id, `حالة المطور: ${status}`);
  res.json(data);
});

app.patch('/api/admin/users/:id', requireAuth, requireRoles(['OWNER', 'ADMIN']), async (req, res) => {
  const updates = { ...req.body };
  if (updates.role && req.user.role !== 'OWNER') return res.status(403).json({ message: 'تغيير الأدوار متاح للمالك OWNER فقط.' });
  const { data, error } = await supabaseAdmin.from('users').update(updates).eq('id', req.params.id).select().single();
  if (error) return res.status(400).json({ message: error.message });
  await writeAudit(req.user, 'UPDATE_USER', 'USER', req.params.id, JSON.stringify(updates));
  res.json(data);
});

app.post('/api/admin/categories', requireAuth, requireRoles(['OWNER', 'ADMIN']), async (req, res) => {
  const { data, error } = await supabaseAdmin.from('categories').upsert(req.body).select().single();
  if (error) return res.status(400).json({ message: error.message });
  res.json(data);
});

app.delete('/api/admin/categories/:id', requireAuth, requireRoles(['OWNER', 'ADMIN']), async (req, res) => {
  await supabaseAdmin.from('categories').delete().eq('id', req.params.id);
  res.json({ ok: true });
});

app.post('/api/admin/banners', requireAuth, requireRoles(['OWNER', 'ADMIN']), async (req, res) => {
  const { data, error } = await supabaseAdmin.from('home_banners').upsert(req.body).select().single();
  if (error) return res.status(400).json({ message: error.message });
  res.json(data);
});

app.delete('/api/admin/banners/:id', requireAuth, requireRoles(['OWNER', 'ADMIN']), async (req, res) => {
  await supabaseAdmin.from('home_banners').delete().eq('id', req.params.id);
  res.json({ ok: true });
});

app.patch('/api/admin/reports/:id', requireAuth, requireRoles(['OWNER', 'ADMIN', 'MODERATOR']), async (req, res) => {
  const { data } = await supabaseAdmin.from('app_reports').update({ status: req.body.status }).eq('id', req.params.id).select().single();
  res.json(data);
});

app.delete('/api/admin/reviews/:id', requireAuth, requireRoles(['OWNER', 'ADMIN', 'MODERATOR']), async (req, res) => {
  await supabaseAdmin.from('app_reviews').delete().eq('id', req.params.id);
  res.json({ ok: true });
});

app.patch('/api/admin/settings', requireAuth, requireRoles(['OWNER']), async (req, res) => {
  const { data, error } = await supabaseAdmin.from('store_settings').update(req.body).eq('id', 1).select().single();
  if (error) return res.status(400).json({ message: error.message });
  await writeAudit(req.user, 'UPDATE_SETTINGS', 'SETTINGS', '1', 'تحديث إعدادات المتجر');
  res.json(data);
});

app.listen(PORT, () => console.log(`🚀 MADAR Backend running on port ${PORT}`));
