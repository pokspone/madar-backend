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
  console.error('❌ Missing SUPABASE_URL or SUPABASE_SECRET_KEY');
  process.exit(1);
}

const supabaseAdmin = createClient(SUPABASE_URL, SUPABASE_SECRET_KEY, {
  auth: { autoRefreshToken: false, persistSession: false },
});

const allowedOrigins = (process.env.FRONTEND_URL || '').split(',').map((s) => s.trim()).filter(Boolean);

app.use(helmet());
app.use(cors({
  origin: (origin, cb) => {
    if (!origin || allowedOrigins.length === 0 || allowedOrigins.includes(origin) || origin.endsWith('.vercel.app')) return cb(null, true);
    return cb(new Error('Not allowed by CORS'));
  },
  credentials: true,
}));
app.use(express.json({ limit: '10mb' }));
app.use(rateLimit({ windowMs: 15 * 60 * 1000, max: 500 }));

async function resolveUserFromToken(req) {
  const auth = req.headers.authorization || '';
  const token = auth.startsWith('Bearer ') ? auth.slice(7) : null;
  if (!token) return null;
  const { data: authData, error } = await supabaseAdmin.auth.getUser(token);
  if (error || !authData?.user) return null;
  const { data: dbUser } = await supabaseAdmin.from('users').select('*').eq('id', authData.user.id).single();
  return dbUser || null;
}

async function requireAuth(req, res, next) {
  try {
    const dbUser = await resolveUserFromToken(req);
    if (!dbUser) return res.status(401).json({ message: 'مطلوب تسجيل الدخول أولاً.' });
    if (dbUser.is_banned) return res.status(403).json({ message: 'هذا الحساب محظور إدارياً.' });
    req.user = dbUser;
    next();
  } catch { res.status(500).json({ message: 'خطأ في التحقق من الجلسة.' }); }
}

const requireRoles = (roles) => (req, res, next) => {
  if (!req.user || !roles.includes(req.user.role)) return res.status(403).json({ message: 'صلاحية غير كافية.' });
  next();
};

async function writeAudit(actor, action, targetType, targetId, details) {
  await supabaseAdmin.from('audit_logs').insert({
    actor_id: actor.id, actor_name: actor.name, actor_role: actor.role,
    action, target_type: targetType, target_id: String(targetId), details,
  });
}

async function pushGlobalNotification(type, title, message, link, userId = null) {
  await supabaseAdmin.from('notifications').insert({ user_id: userId, type, title, message, link });
}

app.get('/health', (_req, res) => res.json({ ok: true, service: 'madar-backend', version: '2.0.0' }));

// Public store snapshot with cache header
app.get('/api/store/bootstrap', async (_req, res) => {
  const [cats, apps, versions, banners, reviews, settings, notifs] = await Promise.all([
    supabaseAdmin.from('categories').select('*').eq('is_active', true).order('sort_order'),
    supabaseAdmin.from('apps').select('*').eq('status', 'PUBLISHED').order('sort_order'),
    supabaseAdmin.from('app_versions').select('*').order('release_date', { ascending: false }),
    supabaseAdmin.from('home_banners').select('*').eq('is_active', true).order('sort_order'),
    supabaseAdmin.from('app_reviews').select('*, users(name, avatar_url)').order('created_at', { ascending: false }).limit(150),
    supabaseAdmin.from('store_settings').select('*').eq('id', 1).single(),
    supabaseAdmin.from('notifications').select('*').is('user_id', null).order('created_at', { ascending: false }).limit(20),
  ]);
  if (apps.error) return res.status(500).json({ message: apps.error.message });
  res.set('Cache-Control', 'public, max-age=15, stale-while-revalidate=60');
  res.json({
    categories: cats.data || [], apps: apps.data || [], versions: versions.data || [],
    banners: banners.data || [], reviews: reviews.data || [], settings: settings.data || null,
    notifications: notifs.data || [],
  });
});

// Download + persistent history if logged in
app.post('/api/apps/:id/download', async (req, res) => {
  const { versionId } = req.body || {};
  const { data: appRow } = await supabaseAdmin.from('apps').select('*').eq('id', req.params.id).single();
  if (!appRow || appRow.status !== 'PUBLISHED') return res.status(404).json({ message: 'التطبيق غير متاح.' });
  if (appRow.is_download_disabled) return res.status(403).json({ message: 'التحميل معطل مؤقتاً.' });

  let q = supabaseAdmin.from('app_versions').select('*').eq('app_id', appRow.id);
  q = versionId ? q.eq('id', versionId) : q.eq('is_current', true);
  const { data: ver } = await q.limit(1).single();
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
  const user = await resolveUserFromToken(req);
  if (user) {
    await supabaseAdmin.from('user_downloads').insert({ user_id: user.id, app_id: appRow.id, version_name: ver.version_name });
  }
  res.json({ downloadUrl, version: ver });
});

// User Library Sync (Favorites, Follows, Downloads, Notifications)
app.get('/api/user/library', requireAuth, async (req, res) => {
  const [favs, follows, downloads, notifs] = await Promise.all([
    supabaseAdmin.from('user_favorites').select('app_id').eq('user_id', req.user.id),
    supabaseAdmin.from('user_follows').select('app_id').eq('user_id', req.user.id),
    supabaseAdmin.from('user_downloads').select('*').eq('user_id', req.user.id).order('downloaded_at', { ascending: false }).limit(50),
    supabaseAdmin.from('notifications').select('*').or(`user_id.is.null,user_id.eq.${req.user.id}`).order('created_at', { ascending: false }).limit(30),
  ]);
  res.json({
    favorites: (favs.data || []).map((x) => x.app_id),
    follows: (follows.data || []).map((x) => x.app_id),
    downloads: downloads.data || [],
    notifications: notifs.data || [],
  });
});

app.post('/api/user/favorites/:appId', requireAuth, async (req, res) => {
  const { data: exists } = await supabaseAdmin.from('user_favorites').select('*').eq('user_id', req.user.id).eq('app_id', req.params.appId).maybeSingle();
  if (exists) {
    await supabaseAdmin.from('user_favorites').delete().eq('user_id', req.user.id).eq('app_id', req.params.appId);
    return res.json({ favorited: false });
  }
  await supabaseAdmin.from('user_favorites').insert({ user_id: req.user.id, app_id: req.params.appId });
  res.json({ favorited: true });
});

app.post('/api/user/follows/:appId', requireAuth, async (req, res) => {
  const { data: exists } = await supabaseAdmin.from('user_follows').select('*').eq('user_id', req.user.id).eq('app_id', req.params.appId).maybeSingle();
  if (exists) {
    await supabaseAdmin.from('user_follows').delete().eq('user_id', req.user.id).eq('app_id', req.params.appId);
    return res.json({ following: false });
  }
  await supabaseAdmin.from('user_follows').insert({ user_id: req.user.id, app_id: req.params.appId });
  res.json({ following: true });
});

app.post('/api/user/notifications/read', requireAuth, async (req, res) => {
  const { id } = req.body || {};
  if (id) await supabaseAdmin.from('notifications').update({ is_read: true }).eq('id', id).eq('user_id', req.user.id);
  else await supabaseAdmin.from('notifications').update({ is_read: true }).eq('user_id', req.user.id);
  res.json({ ok: true });
});

// Reviews & Reports
app.post('/api/apps/:id/reviews', requireAuth, async (req, res) => {
  const rating = Number(req.body?.rating);
  const comment = String(req.body?.comment || '').trim();
  if (!comment || rating < 1 || rating > 5) return res.status(400).json({ message: 'بيانات المراجعة غير صالحة.' });
  const { data, error } = await supabaseAdmin.from('app_reviews').insert({ app_id: req.params.id, user_id: req.user.id, rating, comment }).select('*, users(name, avatar_url)').single();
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
  const { error } = await supabaseAdmin.from('app_reports').insert({ app_id: req.params.id, reporter_id: req.user.id, reason: String(reason || 'مشكلة'), details: String(details || '') });
  if (error) return res.status(400).json({ message: error.message });
  res.json({ ok: true });
});

// Developer Routes
app.post('/api/developer/apply', requireAuth, async (req, res) => {
  const { studioName, website, supportEmail, bio } = req.body || {};
  const { data, error } = await supabaseAdmin.from('developers').upsert({ user_id: req.user.id, studio_name: studioName, website, support_email: supportEmail, bio, status: 'PENDING' }, { onConflict: 'user_id' }).select().single();
  if (error) return res.status(400).json({ message: error.message });
  res.json(data);
});

app.post('/api/developer/signed-upload', requireAuth, requireRoles(['DEVELOPER', 'ADMIN', 'OWNER']), async (req, res) => {
  const { bucket, filePath } = req.body || {};
  if (!['app-assets', 'app-packages'].includes(bucket) || !filePath) return res.status(400).json({ message: 'بيانات الرفع غير صالحة.' });
  const { data, error } = await supabaseAdmin.storage.from(bucket).createSignedUploadUrl(filePath);
  if (error) return res.status(400).json({ message: error.message });
  res.json(data);
});

app.get('/api/developer/my-apps', requireAuth, requireRoles(['DEVELOPER', 'ADMIN', 'OWNER']), async (req, res) => {
  const { data: dev } = await supabaseAdmin.from('developers').select('*').eq('user_id', req.user.id).maybeSingle();
  const q = dev ? supabaseAdmin.from('apps').select('*').eq('developer_id', dev.id).order('updated_at', { ascending: false }) : supabaseAdmin.from('apps').select('*').order('updated_at', { ascending: false });
  const [{ data: apps }, { data: versions }] = await Promise.all([q, supabaseAdmin.from('app_versions').select('*').order('release_date', { ascending: false })]);
  res.json({ developer: dev, apps: apps || [], versions: versions || [] });
});

app.post('/api/developer/apps', requireAuth, requireRoles(['DEVELOPER', 'ADMIN', 'OWNER']), async (req, res) => {
  const b = req.body || {};
  let { data: dev } = await supabaseAdmin.from('developers').select('*').eq('user_id', req.user.id).maybeSingle();
  if (!dev) {
    const { data: created } = await supabaseAdmin.from('developers').insert({ user_id: req.user.id, studio_name: req.user.name, support_email: req.user.email, status: 'APPROVED', verified: true }).select().single();
    dev = created;
  }
  const { data: cfg } = await supabaseAdmin.from('store_settings').select('require_app_review_before_publish').eq('id', 1).single();
  const isAdmin = ['ADMIN', 'OWNER'].includes(req.user.role);
  const status = isAdmin && b.status ? b.status : (cfg?.require_app_review_before_publish === false && isAdmin ? 'PUBLISHED' : 'PENDING_REVIEW');

  const { data: appRow, error: appErr } = await supabaseAdmin.from('apps').insert({
    slug: `${String(b.name || 'app').toLowerCase().replace(/[^a-z0-9\u0600-\u06FF]+/g, '-')}-${Date.now().toString().slice(-4)}`,
    package_name: b.packageName || null, name: b.name, app_type: b.appType === 'GAME' ? 'GAME' : 'APP',
    short_description: b.shortDescription, full_description: b.fullDescription,
    icon_url: b.iconUrl, cover_url: b.coverUrl || b.iconUrl, screenshots: b.screenshots || [],
    category_id: b.categoryId, subcategory_id: b.subcategoryId || null,
    developer_id: dev.id, developer_name: b.developerName || dev.studio_name,
    status, is_mod: Boolean(b.isMod), mod_features: b.modFeatures || [], abi_arch: b.abiArch || 'Universal (arm64-v8a)',
    extra_info: b.extraInfo || null, requirements: b.requirements || ['Android 9.0+'], tags: b.tags || [],
    is_featured: Boolean(b.isFeatured), is_editors_choice: Boolean(b.isEditorsChoice), is_trending: Boolean(b.isTrending),
    updated_at: b.updatedAt || new Date().toISOString(),
  }).select().single();
  if (appErr) return res.status(400).json({ message: appErr.message });

  const { data: verRow } = await supabaseAdmin.from('app_versions').insert({
    app_id: appRow.id, version_name: b.versionName || '1.0.0', version_code: Number(b.versionCode || 100),
    format: ['APK', 'AAB', 'XAPK'].includes(b.format) ? b.format : 'APK',
    size_bytes: Number(b.sizeBytes || 0), size_label: b.sizeLabel || '0 MB', changelog: b.changelog || 'الإصدار الأولي',
    object_key: b.objectKey || null, mirror_url: b.mirrorUrl || null, sha256_checksum: b.sha256Checksum || null, is_current: true,
  }).select().single();

  if (status === 'PUBLISHED') await pushGlobalNotification('NEW_APP', `إصدار جديد: ${appRow.name}`, appRow.short_description, `/app/${appRow.slug}`);
  res.status(201).json({ app: appRow, version: verRow });
});

app.post('/api/developer/apps/:id/versions', requireAuth, requireRoles(['DEVELOPER', 'ADMIN', 'OWNER']), async (req, res) => {
  const b = req.body || {};
  await supabaseAdmin.from('app_versions').update({ is_current: false }).eq('app_id', req.params.id);
  const { data, error } = await supabaseAdmin.from('app_versions').insert({
    app_id: req.params.id, version_name: b.versionName, version_code: Number(b.versionCode || 101),
    format: ['APK', 'AAB', 'XAPK'].includes(b.format) ? b.format : 'APK',
    size_bytes: Number(b.sizeBytes || 0), size_label: b.sizeLabel || '0 MB',
    changelog: b.changelog || '', object_key: b.objectKey || null, mirror_url: b.mirrorUrl || null, is_current: true,
  }).select().single();
  if (error) return res.status(400).json({ message: error.message });
  const { data: appRow } = await supabaseAdmin.from('apps').update({ updated_at: new Date().toISOString() }).eq('id', req.params.id).select().single();
  if (appRow?.status === 'PUBLISHED') {
    await pushGlobalNotification('UPDATE', `تحديث جديد: ${appRow.name}`, `الإصدار ${b.versionName} متاح الآن للتحميل.`, `/app/${appRow.slug}`);
  }
  res.status(201).json(data);
});

// Full Admin Control Center Routes
app.get('/api/admin/overview', requireAuth, requireRoles(['OWNER', 'ADMIN', 'MODERATOR']), async (_req, res) => {
  const [apps, versions, users, developers, categories, banners, reports, reviews, logs, settings] = await Promise.all([
    supabaseAdmin.from('apps').select('*').order('created_at', { ascending: false }),
    supabaseAdmin.from('app_versions').select('*').order('release_date', { ascending: false }),
    supabaseAdmin.from('users').select('*').order('created_at', { ascending: false }),
    supabaseAdmin.from('developers').select('*').order('created_at', { ascending: false }),
    supabaseAdmin.from('categories').select('*').order('sort_order'),
    supabaseAdmin.from('home_banners').select('*').order('sort_order'),
    supabaseAdmin.from('app_reports').select('*, apps(name)').order('created_at', { ascending: false }),
    supabaseAdmin.from('app_reviews').select('*, users(name)').order('created_at', { ascending: false }),
    supabaseAdmin.from('audit_logs').select('*').order('created_at', { ascending: false }).limit(150),
    supabaseAdmin.from('store_settings').select('*').eq('id', 1).single(),
  ]);
  res.json({
    apps: apps.data || [], versions: versions.data || [], users: users.data || [],
    developers: developers.data || [], categories: categories.data || [], banners: banners.data || [],
    reports: reports.data || [], reviews: reviews.data || [], auditLogs: logs.data || [], settings: settings.data,
  });
});

app.post('/api/admin/apps', requireAuth, requireRoles(['OWNER', 'ADMIN']), async (req, res) => {
  const b = req.body || {};
  const { data: appRow, error: appErr } = await supabaseAdmin.from('apps').insert({
    slug: `${String(b.name || 'app').toLowerCase().replace(/[^a-z0-9\u0600-\u06FF]+/g, '-')}-${Date.now().toString().slice(-4)}`,
    package_name: b.packageName || null, name: b.name, app_type: b.appType === 'GAME' ? 'GAME' : 'APP',
    short_description: b.shortDescription || b.fullDescription?.slice(0, 120) || b.name,
    full_description: b.fullDescription || b.shortDescription || b.name,
    icon_url: b.iconUrl, cover_url: b.coverUrl || b.iconUrl, screenshots: b.screenshots || [],
    category_id: b.categoryId, subcategory_id: b.subcategoryId || null,
    developer_name: b.developerName || 'مَدَار', status: b.status || 'PUBLISHED',
    is_mod: Boolean(b.isMod), mod_features: b.modFeatures || [], abi_arch: b.abiArch || 'Universal (arm64-v8a)',
    extra_info: b.extraInfo || null, tags: b.tags || [], requirements: b.requirements || ['Android 9.0+'],
    is_featured: Boolean(b.isFeatured), is_editors_choice: Boolean(b.isEditorsChoice), is_trending: Boolean(b.isTrending),
    updated_at: b.updatedAt || new Date().toISOString(),
  }).select().single();
  if (appErr) return res.status(400).json({ message: appErr.message });

  const { data: verRow } = await supabaseAdmin.from('app_versions').insert({
    app_id: appRow.id, version_name: b.versionName || '1.0.0', version_code: Number(b.versionCode || 100),
    format: ['APK', 'AAB', 'XAPK'].includes(b.format) ? b.format : 'APK',
    size_bytes: Number(b.sizeBytes || 0), size_label: b.sizeLabel || '0 MB', changelog: b.changelog || 'إصدار جديد',
    object_key: b.objectKey || null, mirror_url: b.mirrorUrl || null, is_current: true,
  }).select().single();

  await writeAudit(req.user, 'ADMIN_CREATE_APP', 'APP', appRow.id, `إضافة يدوية: ${appRow.name}`);
  if (appRow.status === 'PUBLISHED') await pushGlobalNotification('NEW_APP', `تطبيق جديد: ${appRow.name}`, appRow.short_description, `/app/${appRow.slug}`);
  res.status(201).json({ app: appRow, version: verRow });
});

app.put('/api/admin/apps/:id', requireAuth, requireRoles(['OWNER', 'ADMIN']), async (req, res) => {
  const b = req.body || {};
  const payload = {
    ...(b.name !== undefined ? { name: b.name } : {}),
    ...(b.appType !== undefined ? { app_type: b.appType } : {}),
    ...(b.packageName !== undefined ? { package_name: b.packageName } : {}),
    ...(b.shortDescription !== undefined ? { short_description: b.shortDescription } : {}),
    ...(b.fullDescription !== undefined ? { full_description: b.fullDescription } : {}),
    ...(b.iconUrl !== undefined ? { icon_url: b.iconUrl } : {}),
    ...(b.coverUrl !== undefined ? { cover_url: b.coverUrl } : {}),
    ...(b.screenshots !== undefined ? { screenshots: b.screenshots } : {}),
    ...(b.categoryId !== undefined ? { category_id: b.categoryId } : {}),
    ...(b.subcategoryId !== undefined ? { subcategory_id: b.subcategoryId || null } : {}),
    ...(b.developerName !== undefined ? { developer_name: b.developerName } : {}),
    ...(b.isMod !== undefined ? { is_mod: b.isMod } : {}),
    ...(b.modFeatures !== undefined ? { mod_features: b.modFeatures } : {}),
    ...(b.abiArch !== undefined ? { abi_arch: b.abiArch } : {}),
    ...(b.extraInfo !== undefined ? { extra_info: b.extraInfo } : {}),
    ...(b.tags !== undefined ? { tags: b.tags } : {}),
    ...(b.status !== undefined ? { status: b.status } : {}),
    ...(b.isFeatured !== undefined ? { is_featured: b.isFeatured } : {}),
    ...(b.isEditorsChoice !== undefined ? { is_editors_choice: b.isEditorsChoice } : {}),
    ...(b.isTrending !== undefined ? { is_trending: b.isTrending } : {}),
    ...(b.isDownloadDisabled !== undefined ? { is_download_disabled: b.isDownloadDisabled } : {}),
    updated_at: b.updatedAt || new Date().toISOString(),
  };
  const { data, error } = await supabaseAdmin.from('apps').update(payload).eq('id', req.params.id).select().single();
  if (error) return res.status(400).json({ message: error.message });
  await writeAudit(req.user, 'ADMIN_EDIT_APP', 'APP', req.params.id, `تعديل بيانات ${data.name}`);
  res.json(data);
});

app.patch('/api/admin/apps/:id', requireAuth, requireRoles(['OWNER', 'ADMIN', 'MODERATOR']), async (req, res) => {
  const { data, error } = await supabaseAdmin.from('apps').update({ ...req.body, updated_at: new Date().toISOString() }).eq('id', req.params.id).select().single();
  if (error) return res.status(400).json({ message: error.message });
  await writeAudit(req.user, 'UPDATE_APP', 'APP', req.params.id, `تحديث ${data.name}`);
  if (req.body.status === 'PUBLISHED') await pushGlobalNotification('APP_APPROVED', `تم نشر ${data.name}`, 'متاح الآن للتحميل في المتجر.', `/app/${data.slug}`);
  res.json(data);
});

app.delete('/api/admin/apps/:id', requireAuth, requireRoles(['OWNER', 'ADMIN']), async (req, res) => {
  const { error } = await supabaseAdmin.from('apps').delete().eq('id', req.params.id);
  if (error) return res.status(400).json({ message: error.message });
  await writeAudit(req.user, 'DELETE_APP', 'APP', req.params.id, 'حذف تطبيق');
  res.json({ ok: true });
});

app.delete('/api/admin/versions/:versionId', requireAuth, requireRoles(['OWNER', 'ADMIN']), async (req, res) => {
  await supabaseAdmin.from('app_versions').delete().eq('id', req.params.versionId);
  res.json({ ok: true });
});

// Broken download link detector
app.post('/api/admin/check-links', requireAuth, requireRoles(['OWNER', 'ADMIN']), async (req, res) => {
  const { data: vers } = await supabaseAdmin.from('app_versions').select('*').eq('is_current', true);
  const results = [];
  for (const v of vers || []) {
    let ok = false;
    if (v.mirror_url && v.mirror_url.startsWith('http')) {
      try {
        const r = await fetch(v.mirror_url, { method: 'HEAD', signal: AbortSignal.timeout(5000) });
        ok = r.ok || r.status === 405 || r.status === 403;
      } catch { ok = false; }
    } else if (v.object_key) {
      const { error } = await supabaseAdmin.storage.from('app-packages').createSignedUrl(v.object_key, 30);
      ok = !error;
    }
    const status = ok ? 'OK' : 'BROKEN';
    await supabaseAdmin.from('apps').update({ link_status: status, last_link_check: new Date().toISOString() }).eq('id', v.app_id);
    results.push({ appId: v.app_id, status });
  }
  await writeAudit(req.user, 'CHECK_LINKS', 'APP', 'all', `فحص ${results.length} رابط تحميل`);
  res.json({ checked: results.length, broken: results.filter((x) => x.status === 'BROKEN').length, results });
});

app.patch('/api/admin/developers/:id', requireAuth, requireRoles(['OWNER', 'ADMIN', 'MODERATOR']), async (req, res) => {
  const { status } = req.body || {};
  const { data, error } = await supabaseAdmin.from('developers').update({ status, verified: status === 'APPROVED' }).eq('id', req.params.id).select().single();
  if (error) return res.status(400).json({ message: error.message });
  if (status === 'APPROVED' && data.user_id) await supabaseAdmin.from('users').update({ role: 'DEVELOPER' }).eq('id', data.user_id).eq('role', 'USER');
  await writeAudit(req.user, 'UPDATE_DEVELOPER', 'DEVELOPER', req.params.id, `حالة المطور: ${status}`);
  res.json(data);
});

app.patch('/api/admin/users/:id', requireAuth, requireRoles(['OWNER', 'ADMIN']), async (req, res) => {
  const updates = { ...req.body };
  if (updates.role && req.user.role !== 'OWNER') return res.status(403).json({ message: 'تغيير الأدوار للمالك OWNER فقط.' });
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


app.post('/api/user/avatar-upload', requireAuth, async (req, res) => {
  const ext = String(req.body?.ext || 'png').replace(/[^a-z0-9]/gi, '').toLowerCase() || 'png';
  const filePath = `avatars/${req.user.id}-${Date.now()}.${ext}`;
  const { data, error } = await supabaseAdmin.storage.from('app-assets').createSignedUploadUrl(filePath);
  if (error) return res.status(400).json({ message: error.message });
  res.json(data);
});

app.patch('/api/user/profile', requireAuth, async (req, res) => {
  const b = req.body || {};
  const updates = {};
  if (typeof b.name === 'string' && b.name.trim()) updates.name = b.name.trim().slice(0, 60);
  if (typeof b.username === 'string' && b.username.trim()) updates.username = b.username.trim().slice(0, 40);
  if (typeof b.avatarUrl === 'string' && b.avatarUrl.trim()) updates.avatar_url = b.avatarUrl.trim();
  if (b.privacySettings && typeof b.privacySettings === 'object') updates.privacy_settings = b.privacySettings;
  const { data, error } = await supabaseAdmin.from('users').update(updates).eq('id', req.user.id).select().single();
  if (error) return res.status(400).json({ message: error.message });
  res.json(data);
});


app.post('/api/user/request-app', requireAuth, async (req, res) => {
  const appName = String(req.body?.appName || '').trim().slice(0, 80);
  const details = String(req.body?.details || '').trim().slice(0, 400);
  if (!appName) return res.status(400).json({ message: 'يرجى كتابة اسم التطبيق أو اللعبة.' });

  const { data: admins } = await supabaseAdmin.from('users').select('id').in('role', ['OWNER', 'ADMIN']);
  if (admins?.length) {
    await supabaseAdmin.from('notifications').insert(
      admins.map((a) => ({
        user_id: a.id,
        type: 'ADMIN_NOTICE',
        title: `طلب إضافة: ${appName}`,
        message: `من ${req.user.name} (${req.user.email}): ${details || 'بدون ملاحظات'}`,
        link: '/admin',
      }))
    );
  }
  await writeAudit(req.user, 'USER_APP_REQUEST', 'APP', appName, `${req.user.email}: ${details || appName}`);
  res.json({ ok: true });
});

app.listen(PORT, () => console.log(`🚀 MADAR Backend v2 running on port ${PORT}`));
