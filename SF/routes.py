from flask import render_template, redirect, url_for, flash, request, abort, jsonify, session, g, current_app, send_from_directory, make_response
from SF import app, db, bcrypt, ALLOWED_EXTENSIONS, ALLOWED_PDF_EXTENSIONS, limiter, csrf
from flask_wtf.csrf import validate_csrf, CSRFError
from SF.forms import LoginForm, RegistrationForm, AdminLoginForm, AdminRegisterForm, AdminEditForm, SinifForm, DersForm, UniteForm, IcerikForm, SoruEkleForm, SoruEditForm, DersNotuForm, VideoForm, VideoEditForm, DersNotuEditForm, CompleteProfileForm, ProfileUpdateForm, StudentSearchForm, BulkActionForm, AdminStudentEditForm, PasswordResetRequestForm, PasswordResetForm, HomepageSlideForm, ChangePasswordForm, ContactForm, AnnouncementForm
from SF.services.security_service import SecurityService
from SF.models import User, Sinif, Ders, Unite, Icerik, Soru, DersNotu, VideoIcerik, Province, District, School, SchoolType, UserProgress, ActivityType, Settings, HomepageSlide, create_slug, UserLoginLog, LogActionType, UserConsent, ConsentType
from SF.announcement_models import Announcement, AnnouncementSeen
from SF.services.announcement_service import AnnouncementFeedService
from SF.services.advanced_query_optimizer import AdvancedQueryOptimizer
from SF.services.performance_monitor import performance_monitor
from SF.services.query_optimizer import QueryOptimizer
from SF.services.indexnow_service import IndexNowService
from sqlalchemy import text, select
from flask_login import login_user, current_user, logout_user, login_required
from functools import wraps
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import joinedload
import re, os, traceback, time, humanize, pytz, threading
from urllib.parse import urlparse
from datetime import datetime, timedelta, timezone
from werkzeug.utils import secure_filename
from sqlalchemy import and_, distinct, func
from SF.services.statistics_service import StatisticsService
from SF.services.student_statistics_service import StudentStatisticsService
from SF.services.leaderboard_service import LeaderboardService
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
from SF import mail, secrets, redis_client, cache
from flask_mail import Message as MailMessage
from itsdangerous import URLSafeTimedSerializer, SignatureExpired, BadSignature
from flask_dance.contrib.google import make_google_blueprint, google
import html as html_module


UPLOAD_FOLDER = app.config['UPLOAD_FOLDER']
SORU_UPLOAD_FOLDER = app.config['SORU_UPLOAD_FOLDER']
VIDEO_UPLOAD_FOLDER = app.config['VIDEO_UPLOAD_FOLDER']
COZUM_UPLOAD_FOLDER = app.config['COZUM_UPLOAD_FOLDER']
PDF_UPLOAD_FOLDER = app.config['PDF_UPLOAD_FOLDER']
ALLOWED_EXTENSIONS = app.config['ALLOWED_EXTENSIONS']
ALLOWED_PDF_EXTENSIONS = app.config['ALLOWED_PDF_EXTENSIONS']



os.makedirs(UPLOAD_FOLDER, exist_ok=True)
os.makedirs(SORU_UPLOAD_FOLDER, exist_ok=True)
os.makedirs(PDF_UPLOAD_FOLDER, exist_ok=True)
os.makedirs(VIDEO_UPLOAD_FOLDER, exist_ok=True)
os.makedirs(COZUM_UPLOAD_FOLDER, exist_ok=True)

# Flask uygulaması başlatılırken gerekli dizinlerin oluşturulması

tr_tz = pytz.timezone('Europe/Istanbul')

def send_async_email(msg):
    """E-postayı arka planda ayrı thread ile gönderir — request döngüsünü bloklamaz."""
    with app.app_context():
        try:
            mail.send(msg)
        except Exception as e:
            app.logger.error(f"Async mail gönderim hatası: {str(e)}")


# ========================================
# 🔒 SECURITY DECORATORS
# ========================================

def admin_noindex(f):
    """Admin sayfalarına noindex headers ekle"""
    @wraps(f)
    def decorated_function(*args, **kwargs):
        response = make_response(f(*args, **kwargs))
        response.headers['X-Robots-Tag'] = 'noindex, nofollow'
        response.headers['Cache-Control'] = 'no-cache, no-store, must-revalidate'
        response.headers['Pragma'] = 'no-cache'
        response.headers['Expires'] = '0'
        return response
    return decorated_function


# ========================================
# STATIC FILES & ROBOTS/SITEMAP ROUTES
# ========================================

@app.route('/ads.txt')
def ads_txt():
    return send_from_directory(app.static_folder, 'ads.txt')


# ========================================
# ROBOTS.TXT & SITEMAP ROUTES
# ========================================

@app.route('/favicon.ico')
@limiter.exempt
def favicon():
    """Favicon dosyasını sun"""
    return send_from_directory(app.static_folder, 'favicon.ico', mimetype='image/vnd.microsoft.icon')


@app.route('/robots.txt')
@limiter.exempt
def robots_txt():
    """Robots.txt dosyasını sun - Search engine crawlers için"""
    return send_from_directory(app.static_folder, 'robots.txt')


@app.route('/sitemap.xml')
@limiter.exempt
def sitemap_main():
    """Ana sitemap index - diğer sitemap'leri referans et"""
    return send_from_directory(app.static_folder, 'sitemap.xml')


@app.route('/sitemap-pages.xml')
@limiter.exempt
def sitemap_pages():
    """Statik sayfalar sitemap'i"""
    return send_from_directory(app.static_folder, 'sitemap-pages.xml')


@app.route('/sitemap-legal.xml')
@limiter.exempt
def sitemap_legal():
    """Yasal sayfalar sitemap'i"""
    return send_from_directory(app.static_folder, 'sitemap-legal.xml')


@app.route('/<key>.txt')
@limiter.exempt
def indexnow_key_verification(key):
    """IndexNow API key doğrulama dosyası"""
    if not re.fullmatch(r'[A-Za-z0-9_-]{8,128}', key or ''):
        abort(404)

    api_key = app.config.get('INDEXNOW_API_KEY')
    if api_key and key == api_key:
        response = app.response_class(
            response=api_key,
            status=200,
            mimetype='text/plain'
        )
        response.headers['Cache-Control'] = 'public, max-age=86400'
        return response

    # Sadece bilinen doğrulama dosyası static klasöründe varsa sun
    filename = f"{key}.txt"
    if filename not in ('ads.txt', 'robots.txt'):
        filepath = os.path.join(app.static_folder, filename)
        if os.path.isfile(filepath):
            return send_from_directory(app.static_folder, filename, mimetype='text/plain')

    abort(404)



THIN_CLASS_MIN_ICERIK = 5


def _get_sinif_icerik_counts():
    """Her sınıfın toplam içerik sayısını {sinif_id: count} olarak döndürür."""
    rows = (
        db.session.query(Sinif.id, db.func.count(Icerik.id))
        .join(Ders, Ders.sinif_id == Sinif.id)
        .join(Unite, Unite.ders_id == Ders.id)
        .join(Icerik, Icerik.unite_id == Unite.id)
        .group_by(Sinif.id)
        .all()
    )
    return {sinif_id: count for sinif_id, count in rows}


@app.route('/sitemap-classes.xml')
@limiter.exempt
def sitemap_classes():
    """Dinamik sitemap - Tüm sınıfları listele"""
    try:
        base_url = _get_canonical_base_url()
        
        siniflar = get_ordered_siniflar()
        counts = _get_sinif_icerik_counts()
        
        xml_data = '<?xml version="1.0" encoding="UTF-8"?>\n'
        xml_data += '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">\n'
        
        for sinif in siniflar:
            if counts.get(sinif.id, 0) < THIN_CLASS_MIN_ICERIK:
                continue
            url = f"{base_url}/{sinif.slug}"
            xml_data += f"""    <url>
        <loc>{url}</loc>
        <changefreq>weekly</changefreq>
        <priority>0.8</priority>
    </url>
"""
        
        xml_data += '</urlset>'
        
        response = app.response_class(
            response=xml_data,
            status=200,
            mimetype='application/xml'
        )
        response.headers['Cache-Control'] = 'public, max-age=86400'  # 24 saat cache
        return response
        
    except Exception as e:
        app.logger.error(f"Sitemap classes error: {str(e)}")
        return '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9"></urlset>', 200


@app.route('/sitemap-courses.xml')
@limiter.exempt
def sitemap_courses():
    """Dinamik sitemap - Tüm dersleri listele"""
    try:
        base_url = _get_canonical_base_url()
        
        dersler = db.session.query(Ders, Sinif).join(
            Sinif, Ders.sinif_id == Sinif.id
        ).order_by(Sinif.id, Ders.id).all()
        counts = _get_sinif_icerik_counts()
        
        xml_data = '<?xml version="1.0" encoding="UTF-8"?>\n'
        xml_data += '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">\n'
        
        for ders, sinif in dersler:
            if counts.get(sinif.id, 0) < THIN_CLASS_MIN_ICERIK:
                continue
            url = f"{base_url}/{sinif.slug}/{ders.slug}"
            xml_data += f"""    <url>
        <loc>{url}</loc>
        <changefreq>weekly</changefreq>
        <priority>0.7</priority>
    </url>
"""
        
        xml_data += '</urlset>'
        
        response = app.response_class(
            response=xml_data,
            status=200,
            mimetype='application/xml'
        )
        response.headers['Cache-Control'] = 'public, max-age=86400'  # 24 saat cache
        return response
        
    except Exception as e:
        app.logger.error(f"Sitemap courses error: {str(e)}")
        return '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9"></urlset>', 200


@app.route('/sitemap-content.xml')
@limiter.exempt
def sitemap_content():
    """Dinamik sitemap - Tüm içerikleri listele"""
    try:
        base_url = _get_canonical_base_url()
        
        icerikler = db.session.query(
            Icerik, Unite, Ders, Sinif
        ).join(
            Unite, Icerik.unite_id == Unite.id
        ).join(
            Ders, Unite.ders_id == Ders.id
        ).join(
            Sinif, Ders.sinif_id == Sinif.id
        ).order_by(Sinif.id, Ders.id, Unite.id, Icerik.id).all()
        
        xml_data = '<?xml version="1.0" encoding="UTF-8"?>\n'
        xml_data += '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">\n'
        
        for icerik, unite, ders, sinif in icerikler:
            url = f"{base_url}/{sinif.slug}/{ders.slug}/{unite.slug}/{icerik.slug}"
            last_modified = (icerik.created_at or datetime.utcnow()).strftime('%Y-%m-%d')
            
            xml_data += f"""    <url>
        <loc>{url}</loc>
        <lastmod>{last_modified}</lastmod>
        <changefreq>monthly</changefreq>
        <priority>0.6</priority>
    </url>
"""
        
        xml_data += '</urlset>'
        
        response = app.response_class(
            response=xml_data,
            status=200,
            mimetype='application/xml'
        )
        response.headers['Cache-Control'] = 'public, max-age=86400'  # 24 saat cache
        return response
        
    except Exception as e:
        app.logger.error(f"Sitemap content error: {str(e)}")
        return '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9"></urlset>', 200


# ========================================
# Health Check Endpoint (Production Monitoring)
# ========================================
@app.route('/health')
@limiter.exempt
def health_check():
    """
    Production health check endpoint.
    Returns system status for load balancers and monitoring tools.
    """
    health_status = {
        'status': 'healthy',
        'timestamp': datetime.now(timezone.utc).isoformat(),
        'checks': {}
    }
    
    # Database connection check
    try:
        db.session.execute(text('SELECT 1'))
        health_status['checks']['database'] = 'ok'
    except Exception as e:
        health_status['checks']['database'] = 'error'
        health_status['status'] = 'unhealthy'
        app.logger.error(f"Health check - DB error: {str(e)}")
    
    # Redis connection check
    try:
        if redis_client:
            redis_client.ping()
            health_status['checks']['redis'] = 'ok'
        else:
            health_status['checks']['redis'] = 'not_configured'
    except Exception as e:
        health_status['checks']['redis'] = 'error'
        app.logger.warning(f"Health check - Redis error: {str(e)}")
    
    # Return appropriate status code
    status_code = 200 if health_status['status'] == 'healthy' else 503
    return jsonify(health_status), status_code


@app.route('/health/ready')
@limiter.exempt
def readiness_check():
    """Kubernetes readiness probe - checks if app can serve requests."""
    try:
        db.session.execute(text('SELECT 1'))
        return jsonify({'ready': True}), 200
    except Exception:
        return jsonify({'ready': False}), 503


@app.route('/health/live')
@limiter.exempt
def liveness_check():
    """Kubernetes liveness probe - checks if app is alive."""
    return jsonify({'alive': True}), 200


# ========================================
# 🍯 HONEYPOT: Sahte Admin Paneli
# ========================================
@app.route('/admin')
@app.route('/admin/')
@limiter.limit("3 per minute")
def fake_admin_panel():
    """
    Honeypot: Sahte admin paneli - saldırganları tuzağa düşürür
    Gerçek admin paneli: app.config['ADMIN_URL_PREFIX']
    """
    log_honeypot_access()
    
    # Sahte login sayfası göster (gerçek gibi görünsün)
    # Not: Gerçek admin_login template'ini kullanıyoruz ama hiçbir şey çalışmaz
    flash('Güvenlik nedeniyle bu URL kullanımdan kaldırılmıştır.', 'warning')
    return render_template('404.html'), 404

@app.route('/admin/login', methods=['GET', 'POST'])
@admin_noindex
@limiter.limit("3 per minute")
def fake_admin_login():
    """Honeypot: Sahte admin login"""
    log_honeypot_access()
    
    if request.method == 'POST':
        # Log credential attempt (but don't store actual passwords)
        email = request.form.get('email', 'N/A')
        app.logger.warning(f"🍯 HONEYPOT - Login attempt with email: {email} from IP: {get_client_ip()}")
        
        # Always show "invalid credentials"
        time.sleep(2)  # Slow down brute force
        flash('Geçersiz giriş bilgileri.', 'danger')
        return redirect(url_for('fake_admin_login'))
    
    return render_template('404.html'), 404


## Dosya uzantılarını kontrol et
def allowed_file(filename):
    return '.' in filename and filename.rsplit('.', 1)[1].lower() in ALLOWED_EXTENSIONS

def allowed_pdf_file(filename):
    return '.' in filename and filename.rsplit('.', 1)[1].lower() in ALLOWED_PDF_EXTENSIONS

def allowed_video_file(filename):
    """Video dosya uzantısı kontrolü"""
    return '.' in filename and filename.rsplit('.', 1)[1].lower() in app.config['ALLOWED_VIDEO_EXTENSIONS']


# Caching helpers: return no-op decorators when cache is unavailable
def _cache_cached(timeout=300, key_prefix=None):
    if cache:
        return cache.cached(timeout=timeout, key_prefix=key_prefix)
    def _decorator(f):
        return f
    return _decorator

def _cache_memoize(timeout=300):
    if cache:
        return cache.memoize(timeout=timeout)
    def _decorator(f):
        return f
    return _decorator


# Path traversal koruma yardımcıları
def _abspath_join(base, *paths):
    """Base dizin ile birleştirip mutlak yolu döndürür."""
    return os.path.abspath(os.path.join(base, *paths))


def is_within_directory(base, target_path):
    """target_path'in base dizini içinde olup olmadığını kontrol eder."""
    base = os.path.abspath(base)
    target = os.path.abspath(target_path)
    try:
        return os.path.commonpath([base, target]) == base
    except ValueError:
        return False


def send_protected_file(directory, filename):
    """Güvenli şekilde dosya gönderir: `secure_filename`, yol doğrulama ve varlık kontrolü yapar."""
    secure_name = secure_filename(filename)
    fullpath = _abspath_join(directory, secure_name)
    if not is_within_directory(directory, fullpath):
        app.logger.warning(f"Path traversal denemesi: {filename}")
        abort(404)
    if not os.path.exists(fullpath):
        abort(404)
    return send_from_directory(directory, secure_name)


# 🔐 Admin Security Helpers
def _is_safe_redirect_url(target):
    """Yalnızca uygulama içi göreli yönlendirmelere izin verir (Open Redirect engelleme)."""
    if not target or not isinstance(target, str):
        return False
    target = target.strip()
    if any(ch in target for ch in ('\r', '\n', '\\', '<', '>', '"', "'")):
        return False
    if not target.startswith('/') or target.startswith('//'):
        return False
    parsed = urlparse(target)
    return parsed.scheme == '' and parsed.netloc == ''

def log_honeypot_access():
    """Log suspicious admin panel access attempts"""
    ip = get_client_ip()
    user_agent = request.headers.get('User-Agent', 'Unknown')
    referrer = request.headers.get('Referer', 'Direct')
    
    app.logger.warning(
        f"🍯 HONEYPOT TRIGGERED - Suspicious admin access attempt:\n"
        f"  IP: {ip}\n"
        f"  User-Agent: {user_agent}\n"
        f"  Referrer: {referrer}\n"
        f"  Path: {request.path}\n"
        f"  Method: {request.method}\n"
        f"  Timestamp: {datetime.utcnow()}"
    )


# Rate limit exceeded handler: log details and return JSON or template
def admin_required(f):
    @wraps(f)
    def decorated_function(*args, **kwargs):
        # Kullanıcı giriş yapmış mı?
        if not current_user.is_authenticated:
            flash('Bu sayfaya erişmek için giriş yapmalısınız.', 'warning')
            return redirect(url_for('admin_login'))
        
        # Kullanıcı admin mi?
        if current_user.role != 'admin':
            flash('Bu sayfaya erişim yetkiniz yok!', 'danger')
            abort(403)  # Forbidden error
            
        return f(*args, **kwargs)
    return decorated_function


@app.errorhandler(429)
def ratelimit_handler(e):
    try:
        ip = get_client_ip()
        endpoint = request.endpoint
        method = request.method
        app.logger.warning(f"Rate limit exceeded: IP={ip} endpoint={endpoint} method={method} path={request.path} detail={str(e)}")
    except Exception:
        app.logger.warning(f"Rate limit exceeded: {str(e)}")

    if request.is_json or request.headers.get('X-Requested-With') == 'XMLHttpRequest' or request.headers.get('Accept', '').startswith('application/json'):
        return jsonify({'error': 'Too Many Requests', 'message': str(e)}), 429
    return render_template('429.html'), 429


@app.route(f'{app.config["ADMIN_URL_PREFIX"]}/rate-limit-stats')
@admin_required
def rate_limit_stats():
    """Admin endpoint: Redis üzerindeki rate-limit anahtarlarını tarayıp temel istatistik döner."""
    if not redis_client:
        return jsonify({'error': 'Redis not configured for monitoring'}), 500
    try:
        # pattern param ile filtreleme imkanı
        pattern = request.args.get('pattern', '*limiter*')
        keys = list(redis_client.scan_iter(match=pattern, count=1000))
        stats = {}
        for k in keys:
            try:
                t = redis_client.type(k)
                ttl = redis_client.ttl(k)
                if t == 'string':
                    val = redis_client.get(k)
                elif t == 'hash':
                    val = redis_client.hgetall(k)
                elif t == 'set':
                    val = list(redis_client.smembers(k))
                elif t == 'zset':
                    val = redis_client.zrange(k, 0, -1, withscores=True)
                elif t == 'list':
                    val = redis_client.lrange(k, 0, 100)
                else:
                    val = None
                stats[k] = {'type': t, 'ttl': ttl, 'value': val}
            except Exception as ex:
                stats[k] = {'error': str(ex)}

        return jsonify({'keys_count': len(keys), 'stats': stats})
    except Exception as e:
        app.logger.error(f"Rate limit stats error: {str(e)}")
        return jsonify({'error': 'internal error'}), 500


@app.route(f'{app.config["ADMIN_URL_PREFIX"]}/test-smtp', methods=['GET', 'POST'])
@admin_required
def test_smtp_config():
    """
    Admin endpointi: SMTP konfigürasyonunu test et ve rapor döndür.
    GET: Test sayfasını göster
    POST: SMTP testini çalıştır ve sonucu döndür
    """
    from SF.services.email_service import EmailService
    
    if request.method == 'POST':
        # SMTP testi yapıldı
        try:
            recipient = request.get_json(silent=True)
            recipient_email = recipient.get('recipient_email', '') if recipient else ''
            
            if not recipient_email:
                return jsonify({
                    'status': 'error',
                    'message': 'Alıcı email adresi gerekli'
                }), 400
            
            # Tam SMTP test akışını çalıştır
            result = EmailService.test_email_full_flow(recipient_email)
            
            return jsonify(result), 200
            
        except Exception as e:
            app.logger.error(f"SMTP test error: {str(e)}")
            return jsonify({
                'status': 'error',
                'message': 'SMTP testi sırasında bir hata oluştu.'
            }), 500
    
    else:
        # GET isteği - konfigürasyon durumunu kontrol et
        config = EmailService.get_smtp_config()
        is_valid, errors = EmailService.validate_smtp_config()
        
        return jsonify({
            'config_status': {
                'valid': is_valid,
                'errors': errors,
                'config': {
                    'server': config['server'],
                    'port': config['port'],
                    'username': config['username'][:3] + '***' if config['username'] else None,
                    'use_tls': config['use_tls'],
                    'use_ssl': config['use_ssl'],
                    'sender': config['sender']
                }
            },
            'message': 'SMTP konfigürasyonu test edilmeye hazır. POST isteği göndererek tam test yapın.'
        }), 200

@app.route('/api/test-smtp', methods=['GET', 'POST'])
@admin_required  # Sadece adminler erişebilir
def test_smtp_api():
    """
    SMTP Konfigürasyonunu test et (Admin API).
    GET: Konfigürasyon durumunu kontrol et
    POST: Tam test yap ve test maili gönder
    """
    from SF.services.email_service import EmailService
    
    # Güvenlik: IP bazlı simple rate limiting (production'da daha sıkı olmalı)
    if request.method == 'POST':
        try:
            data = request.get_json(silent=True)
            recipient_email = data.get('recipient_email', '') if data else ''
            
            if not recipient_email or '@' not in recipient_email:
                return jsonify({
                    'status': 'error',
                    'message': 'Geçerli bir email adresi gerekli (örn: user@example.com)'
                }), 400
            
            app.logger.info(f"SMTP test başlatılıyor: {get_client_ip()} -> {recipient_email}")
            
            # Tam SMTP test akışını çalıştır
            result = EmailService.test_email_full_flow(recipient_email)
            
            return jsonify(result), 200
            
        except Exception as e:
            app.logger.error(f"SMTP test error: {str(e)}")
            return jsonify({
                'status': 'error',
                'message': f'Test sırasında hata oluştu'
            }), 500
    
    else:
        # GET isteği - konfigürasyon durumunu kontrol et
        with app.app_context():
            config = EmailService.get_smtp_config()
            is_valid, errors = EmailService.validate_smtp_config()
            
            return jsonify({
                'status': 'ok',
                'config_valid': is_valid,
                'config_errors': errors,
                'config': {
                    'server': config['server'],
                    'port': config['port'],
                    'username': config['username'][:3] + '***' if config['username'] else None,
                    'use_tls': config['use_tls'],
                    'use_ssl': config['use_ssl'],
                    'sender': config['sender']
                },
                'message': 'Test email göndermek için POST isteği yapın: {"recipient_email": "test@example.com"}'
            }), 200

@app.route('/api/query-performance', methods=['GET'])
@admin_required  # Sadece adminler erişebilir
def query_performance_stats():
    """
    Sorgu performans istatistiklerini döndür (Admin Only).
    Query: ?type=stats|slow|frequent|slowest
    """
    from SF.services.query_logger_service import query_logger
    
    try:
        query_type = request.args.get('type', 'stats')
        limit = request.args.get('limit', 10, type=int)
        hours = request.args.get('hours', 1, type=int)
        
        if query_type == 'stats':
            # Genel istatistikler
            stats = query_logger.get_stats()
            return jsonify({
                'type': 'statistics',
                'data': stats
            }), 200
        
        elif query_type == 'slow':
            # Son saatlerdeki yavaş sorgular
            slow_queries = query_logger.get_slow_queries(limit=limit, hours=hours)
            return jsonify({
                'type': 'slow_queries',
                'hours': hours,
                'count': len(slow_queries),
                'data': slow_queries
            }), 200
        
        elif query_type == 'slowest':
            # En yavaş sorgular
            slowest = query_logger.get_slowest_queries(limit=limit)
            return jsonify({
                'type': 'slowest_queries',
                'count': len(slowest),
                'data': slowest
            }), 200
        
        elif query_type == 'frequent':
            # En sık yavaş çalışan sorgular
            frequent = query_logger.get_most_frequent_slow_queries(limit=limit)
            return jsonify({
                'type': 'most_frequent_slow_queries',
                'count': len(frequent),
                'data': frequent
            }), 200
        
        else:
            return jsonify({
                'error': 'Invalid type parameter',
                'valid_types': ['stats', 'slow', 'slowest', 'frequent']
            }), 400
    
    except Exception as e:
        app.logger.error(f"Query performance stats error: {str(e)}")
        return jsonify({'error': 'Internal error'}), 500


@app.route(f'{app.config["ADMIN_URL_PREFIX"]}/query-performance', methods=['GET'])
@admin_required
def admin_query_performance():
    """Admin paneli: Sorgu performans yönetim sayfası"""
    from SF.services.query_logger_service import query_logger
    
    try:
        stats = query_logger.get_stats()
        slow_queries = query_logger.get_slow_queries(limit=20, hours=24)
        slowest = query_logger.get_slowest_queries(limit=10)
        frequent = query_logger.get_most_frequent_slow_queries(limit=10)
        
        return jsonify({
            'status': 'ok',
            'statistics': stats,
            'slow_queries_24h': {
                'count': len(slow_queries),
                'data': slow_queries
            },
            'slowest_queries': {
                'count': len(slowest),
                'data': slowest
            },
            'most_frequent_slow': {
                'count': len(frequent),
                'data': frequent
            }
        }), 200
        
    except Exception as e:
        app.logger.error(f"Admin query performance error: {str(e)}")
        return jsonify({'error': 'Internal error'}), 500

_TR_ALPHABET = "0123456789abcçdefgğhıijklmnoöprsştuüvyz"
_TR_ORDER = {ch: idx for idx, ch in enumerate(_TR_ALPHABET)}


def _tr_lower(text):
    if not text:
        return ''
    return str(text).replace('İ', 'i').replace('I', 'ı').lower()


def _tr_title(text):
    if not text:
        return ''
    words = []
    for word in str(text).strip().split():
        first = word[0]
        if first == 'i':
            up = 'İ'
        elif first == 'ı':
            up = 'I'
        else:
            up = first.upper()
        words.append(up + _tr_lower(word[1:]))
    return ' '.join(words)


def _turkish_sort_key(text):
    normalized = _tr_lower(text).strip()
    return tuple(_TR_ORDER.get(ch, 1000 + ord(ch)) for ch in normalized)


def _get_sorted_provinces():
    provinces = Province.query.all()
    regular = []
    special = []
    for p in provinces:
        if p.code in (82, 83) or (p.name or '').strip() in ('Açıköğretim', 'Yurtdışı'):
            special.append(p)
        else:
            regular.append(p)
    regular.sort(key=lambda p: _turkish_sort_key(p.name))
    special.sort(key=lambda p: (p.code or 999, _turkish_sort_key(p.name)))
    return regular + special


def _resolve_school_type_for_class(class_no):
    c = str(class_no or '').strip()
    if c in ('5', '6', '7', '8'):
        return SchoolType.query.filter_by(name='Ortaokul').first()
    if c in ('9', '10', '11', '12'):
        return SchoolType.query.filter_by(name='Lise').first()
    return None


@app.route('/get_districts/<int:province_id>')
def get_districts(province_id):
    districts = District.query.filter_by(province_id=province_id).all()
    districts.sort(key=lambda d: _turkish_sort_key(d.name))
    district_list = [{'id': d.id, 'name': d.name} for d in districts]
    return jsonify(district_list)

    
    
@app.route('/get_schools_filtered/<int:district_id>/<int:school_type_id>')
def get_schools_filtered(district_id, school_type_id):
    try:
        schools = School.query.filter_by(
            district_id=district_id,
            school_type_id=school_type_id
        ).all()
        schools.sort(key=lambda s: _turkish_sort_key(s.name))
        
        return jsonify([{
            'id': school.id,
            'name': school.name
        } for school in schools])
    except Exception as e:
        app.logger.error(f"Okul verisi alınırken hata: {str(e)}")
        return jsonify({'error': 'Veriler alınamadı'}), 500


def _default_sinif_sort_key(sinif_obj):
    """Özel sıra kaydedilmemiş sınıflar için doğal eğitim sırası (1..12 -> LGS -> TYT -> AYT)"""
    name = (sinif_obj.sinif or '').strip()
    upper = name.upper()
    m = re.match(r'^(\d+)', name)
    if m:
        return (0, int(m.group(1)), sinif_obj.id)
    exam_order = {'LGS': 1, 'TYT': 2, 'AYT': 3, 'YKS': 4, 'MEZUN': 5}
    for key, rank in exam_order.items():
        if key in upper:
            return (1, rank, sinif_obj.id)
    return (2, upper, sinif_obj.id)


def _apply_saved_order(items, settings_key, fallback_key=None):
    """Mevcut Settings tablosundaki özel ID listesine göre öğeleri sıralar"""
    if not items:
        return []
    fb = fallback_key or (lambda x: x.id)
    saved_ids = []
    try:
        raw = Settings.get(settings_key)
        if raw:
            import json
            parsed = json.loads(raw)
            if isinstance(parsed, list):
                saved_ids = [int(x) for x in parsed if str(x).isdigit()]
    except Exception as e:
        app.logger.warning(f"{settings_key} okuma hatası: {str(e)}")

    if not saved_ids:
        return sorted(items, key=fb)

    order_map = {item_id: idx for idx, item_id in enumerate(saved_ids)}
    ordered = [x for x in items if x.id in order_map]
    ordered.sort(key=lambda x: order_map[x.id])
    unordered = [x for x in items if x.id not in order_map]
    unordered.sort(key=fb)
    return ordered + unordered


def _prune_order_setting(settings_key, removed_id):
    """Silinen öğenin ID'sini kayıtlı sıralama listesinden temizler"""
    try:
        import json
        raw_order = Settings.get(settings_key)
        if raw_order:
            parsed = [int(x) for x in json.loads(raw_order) if int(x) != int(removed_id)]
            Settings.set(settings_key, json.dumps(parsed))
            db.session.commit()
    except Exception:
        db.session.rollback()
        pass


def get_ordered_siniflar():
    """Sınıfları Settings('sinif_order') özel sırasına göre döndürür (0 DB şema değişikliği)"""
    all_siniflar = Sinif.query.order_by(Sinif.id).all()
    return _apply_saved_order(all_siniflar, 'sinif_order', fallback_key=_default_sinif_sort_key)


def get_ordered_dersler(sinif_id):
    """Belirli bir sınıftaki dersleri özel sıraya göre döndürür"""
    dersler = Ders.query.filter_by(sinif_id=sinif_id).order_by(Ders.id.asc()).all()
    return _apply_saved_order(dersler, f'ders_order:{sinif_id}')


def get_ordered_uniteler(ders_id):
    """Belirli bir dersteki üniteleri özel sıraya göre döndürür"""
    uniteler = Unite.query.filter_by(ders_id=ders_id).order_by(Unite.id.asc()).all()
    return _apply_saved_order(uniteler, f'unite_order:{ders_id}')


def get_ordered_icerikler(unite_id):
    """Belirli bir ünitedeki içerikleri özel sıraya göre döndürür"""
    icerikler = Icerik.query.filter_by(unite_id=unite_id).order_by(Icerik.id.asc()).all()
    return _apply_saved_order(icerikler, f'icerik_order:{unite_id}')


def _queue_ga_event(event_name, params=None):
    """Redirect sonrası bir kez tetiklenecek GA4 olayını session kuyruğuna ekler."""
    try:
        events = list(session.get('_ga_events') or [])
        events.append({'name': str(event_name), 'params': params or {}})
        session['_ga_events'] = events[-5:]
    except Exception:
        pass


def _pop_ga_events():
    """Sadece GA4 şablonu render edildiğinde bekleyen tek seferlik olayları tüketir."""
    try:
        events = session.pop('_ga_events', None)
        return events if isinstance(events, list) else []
    except Exception:
        return []


def _get_canonical_base_url():
    """SEO canonical ve sitemap URL'leri için tek kanonsal alan adını döndürür."""
    configured = (app.config.get('BASE_URL') or '').strip().rstrip('/')
    if configured:
        return configured
    return request.host_url.rstrip('/')


app.jinja_env.globals['pop_ga_events'] = _pop_ga_events
app.jinja_env.globals['canonical_base_url'] = _get_canonical_base_url


@app.context_processor
def inject_siniflar():
    # siniflar cache'lenir; active_sinif per-request olduğu için cache dışında kalır
    @_cache_cached(timeout=300, key_prefix='inject_siniflar')
    def _get_siniflar():
        return get_ordered_siniflar()

    try:
        siniflar = _get_siniflar()
    except Exception as e:
        app.logger.warning(f"Sınıf cache hatası, DB fallback kullanılıyor: {str(e)}")
        siniflar = get_ordered_siniflar()
    active_sinif = getattr(g, 'active_sinif', None)
    return dict(siniflar=siniflar, active_sinif=active_sinif)


def invalidate_siniflar_cache():
    """Üst navbar sınıf listesi önbelleğini anında temizler"""
    if cache:
        try:
            cache.delete('inject_siniflar')
        except Exception as e:
            app.logger.warning(f"Sınıf cache temizleme hatası: {str(e)}")

@app.before_request
def set_active_sinif():
    active_sinif = None
    if request.view_args:
        # Eğer sinif_slug varsa
        if 'sinif_slug' in request.view_args:
            sinif = Sinif.query.filter_by(slug=request.view_args['sinif_slug']).first()
            if sinif:
                active_sinif = sinif.id
        # Eğer slug varsa (ör: /<slug>)
        elif 'slug' in request.view_args:
            sinif = Sinif.query.filter_by(slug=request.view_args['slug']).first()
            if sinif:
                active_sinif = sinif.id
        # Eğer sinif_id varsa (eski rotalar için)
        elif 'sinif_id' in request.view_args:
            active_sinif = request.view_args['sinif_id']
    g.active_sinif = active_sinif


@app.route('/')
def home():
    # Aktif slaytları sıralı şekilde al
    slides = HomepageSlide.query.filter_by(is_active=True).order_by(HomepageSlide.order.asc()).all()
    lesson_rows = (
        db.session.query(Icerik, Unite, Ders, Sinif)
        .join(Unite, Icerik.unite_id == Unite.id)
        .join(Ders, Unite.ders_id == Ders.id)
        .join(Sinif, Ders.sinif_id == Sinif.id)
        .filter(db.func.length(Icerik.icerik) >= 1500)
        .order_by(Icerik.created_at.desc(), Icerik.id.desc())
        .limit(6)
        .all()
    )
    recent_lessons = []
    for ic, u, d, s in lesson_rows:
        plain = re.sub(r'<[^>]+>', ' ', ic.icerik or '')
        plain = ' '.join(html_module.unescape(plain).split())
        if len(plain) > 135:
            plain = plain[:132].rsplit(' ', 1)[0].rstrip('.,;:') + '…'
        recent_lessons.append({
            'baslik': ic.baslik,
            'sinif_adi': s.sinif,
            'ders_adi': d.ders_adi,
            'unite_adi': u.unite,
            'url': url_for('icerik', sinif_slug=s.slug, ders_slug=d.slug, unite_slug=u.slug, icerik_slug=ic.slug),
            'excerpt': plain,
        })
    return render_template('home.html', title='Ana Sayfa', slides=slides, recent_lessons=recent_lessons)


@app.route('/api/search')
@limiter.limit("60 per minute", key_func=lambda: get_remote_address())
def api_site_search():
    """Ana sayfa canlı arama önerileri API'si."""
    from SF.services.search_service import SiteSearchService
    q = (request.args.get('q') or '').strip()[:100]
    sinif_id = request.args.get('sinif_id', type=int)
    results = SiteSearchService.search(q, sinif_id=sinif_id, lesson_limit=5, pdf_limit=3, video_limit=3)
    return jsonify(results)


@app.route('/ara')
@limiter.limit("60 per minute", key_func=lambda: get_remote_address())
def site_search():
    """Site içi arama sonuç sayfası (noindex)."""
    from SF.services.search_service import SiteSearchService
    q = (request.args.get('q') or '').strip()[:100]
    sinif_id = request.args.get('sinif_id', type=int)
    tip = (request.args.get('tip') or 'all').strip()
    if tip not in ('all', 'konu', 'pdf', 'video'):
        tip = 'all'

    results = (
        SiteSearchService.search(q, sinif_id=sinif_id)
        if len(q) >= 2
        else {
            'query': q,
            'lessons': [],
            'pdfs': [],
            'videos': [],
            'counts': {'lessons': 0, 'pdfs': 0, 'videos': 0, 'total': 0},
        }
    )
    quick_queries = ['TYT Matematik', 'AYT Matematik', '9. Sınıf Olasılık', 'Üslü Sayılar', '1. Dönem Sınav']
    return render_template(
        'search_results.html',
        q=q,
        sinif_id=sinif_id,
        tip=tip,
        results=results,
        siniflar=get_ordered_siniflar(),
        quick_queries=quick_queries,
    )



@app.route('/<slug>')
def sinif(slug):
    sinif = Sinif.query.filter_by(slug=slug).first_or_404()
    dersler = get_ordered_dersler(sinif.id)
    icerik_count = (
        db.session.query(db.func.count(Icerik.id))
        .join(Unite, Icerik.unite_id == Unite.id)
        .join(Ders, Unite.ders_id == Ders.id)
        .filter(Ders.sinif_id == sinif.id)
        .scalar()
        or 0
    )
    is_thin_class = icerik_count < THIN_CLASS_MIN_ICERIK
    return render_template(
        'sinif.html',
        sinif=sinif,
        dersler=dersler,
        is_thin_class=is_thin_class,
        title=sinif.sinif,
    )


def build_okundu_set(user_id, icerik_ids):
    """
    Belirli içerik ID listesi için kullanıcının okuduğu (okundu=True + content_reading) içerikleri set olarak döndür.
    """
    if not icerik_ids:
        return set()
    rows = (
        db.session.query(UserProgress.icerik_id)
        .filter(
            UserProgress.user_id == user_id,
            UserProgress.icerik_id.in_(icerik_ids),
            UserProgress.activity_type == ActivityType.CONTENT_READING,
            UserProgress.okundu.is_(True)
        )
        .distinct()
        .all()
    )
    return {r[0] for r in rows}


def _prepare_uniteler_with_icerikler(ders_id):
    """
    N+1 yerine toplu sorgu: üniteler + içerikler + özel sıralama ayarları çekilir.
    """
    uniteler = Unite.query.filter_by(ders_id=ders_id).order_by(Unite.id.asc()).all()
    if not uniteler:
        return []
    unite_ids = [u.id for u in uniteler]
    all_icerikler = (
        Icerik.query
        .filter(Icerik.unite_id.in_(unite_ids))
        .order_by(Icerik.id.asc())
        .all()
    )

    # Ünite ve içerik özel sıralama ayarlarını tek sorguda çek
    order_keys = [f'unite_order:{ders_id}'] + [f'icerik_order:{uid}' for uid in unite_ids]
    order_settings = {}
    try:
        import json
        for row in Settings.query.filter(Settings.key.in_(order_keys)).all():
            if row.value:
                parsed = json.loads(row.value)
                if isinstance(parsed, list):
                    order_settings[row.key] = [int(x) for x in parsed if str(x).isdigit()]
    except Exception as e:
        app.logger.warning(f"Sıralama ayarları okunamadı (ders={ders_id}): {str(e)}")

    def _sort_by_ids(items, saved_ids):
        if not saved_ids:
            return items
        pos = {item_id: idx for idx, item_id in enumerate(saved_ids)}
        ordered = [x for x in items if x.id in pos]
        ordered.sort(key=lambda x: pos[x.id])
        rest = [x for x in items if x.id not in pos]
        return ordered + rest

    uniteler = _sort_by_ids(uniteler, order_settings.get(f'unite_order:{ders_id}'))

    icerikler_map = {}
    for ic in all_icerikler:
        icerikler_map.setdefault(ic.unite_id, []).append(ic)
    return [
        {
            'id': u.id,
            'unite': u.unite,
            'unite_slug': u.slug,
            'icerikler': _sort_by_ids(icerikler_map.get(u.id, []), order_settings.get(f'icerik_order:{u.id}'))
        }
        for u in uniteler
    ]




def _wrap_uniteler(ders_id):
    uniteler = Unite.query.filter_by(ders_id=ders_id).order_by(Unite.id.asc()).all()
    if not uniteler:
        return []
    unite_ids = [u.id for u in uniteler]
    all_icerikler = (
        Icerik.query
        .filter(Icerik.unite_id.in_(unite_ids))
        .order_by(Icerik.id.asc())
        .all()
    )
    icerikler_map = {}
    for ic in all_icerikler:
        icerikler_map.setdefault(ic.unite_id, []).append(ic)
    return [
        {'id': u.id, 'unite': u.unite, 'icerikler': icerikler_map.get(u.id, [])}
        for u in uniteler
    ]


def turkce_humanize(text):
    return (text
        .replace('seconds ago', 'saniye önce')
        .replace('minutes ago', 'dakika önce')
        .replace('hours ago', 'saat önce')
        .replace('days ago', 'gün önce')
        .replace('a minute ago', '1 dakika önce')
        .replace('an hour ago', '1 saat önce')
        .replace('a day ago', '1 gün önce')
    )
    

@app.route('/kvkk')
def kvkk():
    return render_template('legal/kvkk.html')

@app.route('/gizlilik-politikasi')
def gizlilik_redirect():
    return redirect('/gizlilik', code=301)

@app.route('/gizlilik')
def gizlilik():
    return render_template('legal/gizlilik.html')

@app.route('/terms')
def terms_redirect():
    return redirect('/kullanim-kosullari', code=301)

@app.route('/kullanim-kosullari')
def kullanim():
    return render_template('legal/kullanim.html')


@app.route('/about')
def about_redirect():
    return redirect('/hakkimizda', code=301)

@app.route('/hakkimizda')
def about():
    stats = {
        'icerik': Icerik.query.count(),
        'soru': Soru.query.count(),
        'pdf': DersNotu.query.count(),
        'video': VideoIcerik.query.count(),
    }
    return render_template('about.html', stats=stats)


@app.route('/contact')
def contact_redirect():
    return redirect('/iletisim', code=301)

@app.route('/iletisim', methods=['GET', 'POST'])
@limiter.limit("5 per minute", key_func=lambda: get_remote_address())
def contact():
    form = ContactForm()
    if form.validate_on_submit():
        try:
            # Admin email'ini .env'den al, fallback olarak contact adresini kullan
            admin_email = current_app.config.get('MAIL_CONTACT_SENDER', 'iletisim@sinifdijital.com')
            clean_subject = re.sub(r'[\r\n]+', ' ', form.subject.data or '').strip()[:150]
            
            msg = MailMessage(
                subject=f"Sınıf Dijital İletişim: {clean_subject}",
                recipients=[admin_email],
                sender=admin_email,
                body=f"""Gönderici: {form.name.data} ({form.email.data})

Konu: {form.subject.data}

Mesaj:
{form.message.data}"""
            )
            t = threading.Thread(target=send_async_email, args=(msg,), daemon=True)
            t.start()
            flash('Mesajınız başarıyla gönderildi. En kısa zamanda sizinle iletişime geçeceğiz.', 'success')
            return redirect(url_for('contact'))
        except Exception as e:
            app.logger.error(f"İletişim formu hatası: {str(e)}")
            flash('Mesaj gönderilemedi. Lütfen daha sonra tekrar deneyiniz.', 'danger')
    
    return render_template('contact.html', form=form)


@app.route('/how-it-works')
def how_it_works_redirect():
    return redirect('/nasil-calisir', code=301)

@app.route('/nasil-calisir')
def how_it_works():
    return render_template('how_it_works.html')


@_cache_memoize(timeout=300)
def get_user_progress_tree(user_id):
    """
    Kullanıcının sınıfına göre ilerleme ağacını döner.
    12. Sınıf → 12 + TYT + AYT
    8. Sınıf → 8 + LGS
    Diğer sınıflar → Sadece kendi sınıfı
    """
    user = User.query.get(user_id)
    
    if not user:
        app.logger.warning(f"Kullanıcı bulunamadı: {user_id}")
        return []
    
    if not user.class_no:
        flash('Profilinizde sınıf bilgisi bulunamadığı için ilerleme verisi gösterilemiyor.', 'warning')
        return []
    
    # ✅ YENİ: Kullanıcının yarışma grubundaki tüm sınıfları al
    try:
        competing_classes = user.get_competing_classes()
        app.logger.info(f"Kullanıcı {user_id} için yarışma sınıfları: {competing_classes}")
    except Exception as e:
        app.logger.error(f"get_competing_classes hatası: {str(e)}")
        competing_classes = [str(user.class_no)]
    
    # ✅ YENİ: Bu sınıflara ait tüm Sinif kayıtlarını bul
    siniflar = Sinif.query.filter(
        db.or_(
            Sinif.sinif.in_(competing_classes),
            Sinif.slug.in_([str(c).lower() for c in competing_classes])
        )
    ).all()
    
    if not siniflar:
        app.logger.warning(f"Sınıf bulunamadı: {competing_classes}")
        flash('Sınıfınıza ait içerik bulunamadı.', 'warning')
        return []
    
    app.logger.info(f"Bulunan sınıflar: {[s.sinif for s in siniflar]}")
    
    # ✅ YENİ: Tüm sınıfların derslerini topla
    sinif_ids = [s.id for s in siniflar]
    dersler = Ders.query.options(joinedload(Ders.sinif)).filter(Ders.sinif_id.in_(sinif_ids)).all()
    
    # ...existing code... (Bundan sonraki tüm kod AYNI kalacak)
    
    ders_ids = [d.id for d in dersler]
    if not ders_ids:
        return []
    
    # Toplu sorgular ile verileri çek
    uniteler = Unite.query.filter(Unite.ders_id.in_(ders_ids)).all()
    unite_ids = [u.id for u in uniteler]
    icerikler = Icerik.query.filter(Icerik.unite_id.in_(unite_ids)).all() if unite_ids else []
    icerik_ids = [i.id for i in icerikler]
    
    # Okundu durumlarını toplu çek
    okundu_set = build_okundu_set(user_id, icerik_ids) if icerik_ids else set()
    
    # Harcanan süreleri toplu çek
    spent_times = dict(db.session.query(
        UserProgress.icerik_id,
        func.coalesce(func.sum(UserProgress.harcanan_sure), 0)
    ).filter(
        UserProgress.user_id == user_id,
        UserProgress.activity_type == ActivityType.CONTENT_READING,
        UserProgress.icerik_id.in_(icerik_ids)
    ).group_by(UserProgress.icerik_id).all())
    
    # Soru istatistiklerini toplu çek
    soru_stats = {}
    if icerik_ids:
        rows = db.session.query(
            UserProgress.icerik_id,
            func.coalesce(func.sum(UserProgress.dogru_sayisi), 0),
            func.coalesce(func.sum(UserProgress.yanlis_sayisi), 0),
            func.coalesce(func.sum(UserProgress.bos_sayisi), 0)
        ).filter(
            UserProgress.user_id == user_id,
            UserProgress.activity_type == ActivityType.QUESTION_SOLVING,
            UserProgress.icerik_id.in_(icerik_ids)
        ).group_by(UserProgress.icerik_id).all()
        soru_stats = {r[0]: (int(r[1]), int(r[2]), int(r[3])) for r in rows}
    
    # Son görüntüleme tarihlerini toplu çek
    last_views = dict(db.session.query(
        UserProgress.icerik_id,
        func.max(UserProgress.tarih)
    ).filter(
        UserProgress.user_id == user_id,
        UserProgress.activity_type == ActivityType.CONTENT_READING,
        UserProgress.okundu.is_(True),
        UserProgress.icerik_id.in_(icerik_ids)
    ).group_by(UserProgress.icerik_id).all())
    
    # 🎯 YENİ: Kesin yanlış soru sayılarını hesapla (puan=0.0)
    aktif_yanlis_per_icerik = get_yanlis_sorular_kesin(user_id, icerik_ids) if icerik_ids else {}
    
    # Map yapıları oluştur
    uniteler_by_ders = {}
    for u in uniteler:
        uniteler_by_ders.setdefault(u.ders_id, []).append(u)
    
    icerikler_by_unite = {}
    for ic in icerikler:
        icerikler_by_unite.setdefault(ic.unite_id, []).append(ic)
    
    # ✅ YENİ: Sınıf sıralama önceliği (12 -> TYT -> AYT, 8 -> LGS)
    sinif_sirasi = {
        '5': 1, '6': 2, '7': 3, '8': 4, 'LGS': 5,
        '9': 6, '10': 7, '11': 8, '12': 9, 'TYT': 10, 'AYT': 11, 'Mezun': 12
    }
    
    # Dersleri sınıf sırasına göre sırala
    dersler_sorted = sorted(dersler, key=lambda d: (
        sinif_sirasi.get(d.sinif.sinif if d.sinif else '', 99),
        d.ders_adi
    ))
    
    # Ağacı oluştur
    result = []
    for ders in dersler_sorted:
        ders_data = {
            'id': ders.id, 
            'name': ders.ders_adi, 
            'slug': ders.slug, 
            'color_class': 'primary',
            'sinif_adi': ders.sinif.sinif if ders.sinif else '',  # ✅ YENİ: Sınıf adı eklendi
            'units': [], 
            'completion_percent': 0, 
            'completed_contents': 0, 
            'total_contents': 0,
            'correct_answers': 0, 
            'wrong_answers': 0, 
            'empty_answers': 0, 
            'total_questions': 0, 
            'success_rate': 0
        }
        
        for unite in uniteler_by_ders.get(ders.id, []):
            unite_data = {
                'id': unite.id, 'name': unite.unite, 'slug': unite.slug, 'color_class': 'info',
                'contents': [], 'completion_percent': 0, 'completed_contents': 0, 'total_contents': 0,
                'correct_answers': 0, 'wrong_answers': 0, 'empty_answers': 0, 'total_questions': 0, 'success_rate': 0
            }
            
            for ic in icerikler_by_unite.get(unite.id, []):
                okundu = ic.id in okundu_set
                dogru, yanlis, bos = soru_stats.get(ic.id, (0, 0, 0))
                toplam = dogru + yanlis + bos
                success_rate = int((dogru / toplam * 100) if toplam > 0 else 0)
                
                spent = int(spent_times.get(ic.id, 0))
                spent_str = None
                if spent > 0:
                    if spent < 60:
                        spent_str = f"{spent} sn"
                    elif spent < 3600:
                        spent_str = f"{spent // 60} dk"
                    else:
                        spent_str = f"{spent // 3600} sa {((spent % 3600) // 60)} dk"
                
                last_viewed = last_views.get(ic.id)
                last_viewed_humanized = None
                if last_viewed:
                    last_viewed_tr = last_viewed.replace(tzinfo=timezone.utc).astimezone(tr_tz)
                    last_viewed_humanized = turkce_humanize(humanize.naturaltime(last_viewed_tr))
                
                aktif_yanlis = aktif_yanlis_per_icerik.get(ic.id, 0)
                
                unite_data['contents'].append({
                    'id': ic.id, 'name': ic.baslik, 'status': 'completed' if okundu else 'in_progress',
                    'spent_time': spent_str, 'correct_answers': dogru, 'wrong_answers': aktif_yanlis,
                    'empty_answers': bos, 'total_questions': toplam, 'success_rate': success_rate,
                    'last_viewed': last_viewed, 'last_viewed_humanized': last_viewed_humanized,
                    'sinif_slug': ders.sinif.slug if ders.sinif else '', 'ders_slug': ders.slug,
                    'unite_slug': unite.slug, 'icerik_slug': ic.slug
                })
                
                unite_data['total_contents'] += 1
                if okundu:
                    unite_data['completed_contents'] += 1
                unite_data['correct_answers'] += dogru
                unite_data['wrong_answers'] += aktif_yanlis
                unite_data['empty_answers'] += bos
                unite_data['total_questions'] += toplam
            
            unite_data['completion_percent'] = int((unite_data['completed_contents'] / unite_data['total_contents'] * 100) if unite_data['total_contents'] > 0 else 0)
            unite_data['success_rate'] = int((unite_data['correct_answers'] / unite_data['total_questions'] * 100) if unite_data['total_questions'] > 0 else 0)
            
            ders_data['units'].append(unite_data)
            ders_data['completed_contents'] += unite_data['completed_contents']
            ders_data['total_contents'] += unite_data['total_contents']
            ders_data['correct_answers'] += unite_data['correct_answers']
            ders_data['wrong_answers'] += unite_data['wrong_answers']
            ders_data['empty_answers'] += unite_data['empty_answers']
            ders_data['total_questions'] += unite_data['total_questions']
        
        ders_data['completion_percent'] = int((ders_data['completed_contents'] / ders_data['total_contents'] * 100) if ders_data['total_contents'] > 0 else 0)
        ders_data['success_rate'] = int((ders_data['correct_answers'] / ders_data['total_questions'] * 100) if ders_data['total_questions'] > 0 else 0)
        result.append(ders_data)
    
    return result


def invalidate_user_progress_cache(user_id):
    """Kullanıcının ilerleme patikası önbelleğini temizler (test çözüldüğünde veya konu tamamlandığında)"""
    if cache and user_id:
        try:
            cache.delete_memoized(get_user_progress_tree, user_id)
            app.logger.debug(f"İlerleme patikası önbelleği temizlendi: user_id={user_id}")
        except Exception as e:
            app.logger.warning(f"İlerleme cache temizleme hatası (user={user_id}): {str(e)}")


@app.route('/<sinif_slug>/<ders_slug>')
def ders(sinif_slug, ders_slug):
    try:
        sinif = Sinif.query.filter_by(slug=sinif_slug).first_or_404()
        ders_obj = Ders.query.filter_by(slug=ders_slug, sinif_id=sinif.id).first_or_404()
        
        # Kullanıcının bu derse daha önce erişip erişmediğini kontrol et
        if current_user.is_authenticated:
            # ✅ Düzeltme: ders_id yerine icerik_id üzerinden sorgula, timestamp yerine tarih kullan
            # Önce dersin tüm içerik ID'lerini al
            icerik_ids = db.session.query(Icerik.id).join(Unite).filter(Unite.ders_id == ders_obj.id).all()
            icerik_ids = [id[0] for id in icerik_ids]
            
            if icerik_ids:
                last_view = UserProgress.query.filter(
                    UserProgress.user_id == current_user.id,
                    UserProgress.icerik_id.in_(icerik_ids),
                    UserProgress.activity_type == ActivityType.CONTENT_VIEWED
                ).order_by(UserProgress.tarih.desc()).first()  # ✅ tarih kullanıldı
            else:
                last_view = None
            
            if last_view:
                ic = last_view.icerik
                # İlgili unite nesnesini al
                unite = Unite.query.get_or_404(ic.unite_id)
                
                # Slug tabanlı yönlendirme
                return redirect(url_for(
                    'icerik',
                    sinif_slug=sinif.slug,
                    ders_slug=ders_obj.slug,
                    unite_slug=unite.slug,
                    icerik_slug=ic.slug
                ))
                
        # Uniteler ve içerikleri al
        uniteler_wrapped = _wrap_uniteler(ders_obj.id)
        
        # Hedef unite ve içerik ID'leri alınıyor
        target_unite_id = request.args.get('unite_id', type=int)
        target_icerik_id = request.args.get('icerik_id', type=int)
        
        # Hedeflenen içerik varsa git
        if target_unite_id and target_icerik_id:
            target_ic = Icerik.query.filter_by(id=target_icerik_id, unite_id=target_unite_id).first()
            if target_ic:
                # İlgili unite nesnesini al
                unite = Unite.query.get_or_404(target_ic.unite_id)
                
                # Slug tabanlı yönlendirme
                return redirect(url_for(
                    'icerik',
                    sinif_slug=sinif.slug,
                    ders_slug=ders_obj.slug,
                    unite_slug=unite.slug,
                    icerik_slug=target_ic.slug
                ))
        
        # İlk içeriğe yönlendirme
        if uniteler_wrapped and uniteler_wrapped[0]['icerikler']:
            ilk_icerik = uniteler_wrapped[0]['icerikler'][0]
            # İlgili unite nesnesini al
            unite = Unite.query.get_or_404(ilk_icerik.unite_id)
            
            # Slug tabanlı yönlendirme
            return redirect(url_for(
                'icerik',
                sinif_slug=sinif.slug,
                ders_slug=ders_obj.slug,
                unite_slug=unite.slug,
                icerik_slug=ilk_icerik.slug
            ))
        
        # İçerik yoksa
        flash('Bu ders için henüz içerik bulunmamaktadır.', 'info')
        return render_template(
            'ders.html', 
            sinif=sinif, 
            ders=ders_obj, 
            uniteler=uniteler_wrapped,
            title=f"{ders_obj.ders_adi} — {sinif.sinif}. Sınıf"
        )
    
    except Exception as e:
        app.logger.error(f"Ders sayfası hatası: {str(e)}")
        flash('Ders yüklenirken bir hata oluştu. Lütfen daha sonra tekrar deneyiniz.', 'danger')
        return redirect(url_for('home'))
    
       
@app.route('/<sinif_slug>/<ders_slug>/<unite_slug>/<icerik_slug>')
def icerik(sinif_slug, ders_slug, unite_slug, icerik_slug):
    try:
        # İlişkili nesneleri slug'lara göre bul
        sinif = Sinif.query.filter_by(slug=sinif_slug).first_or_404()
        ders = Ders.query.filter_by(slug=ders_slug, sinif_id=sinif.id).first_or_404()
        unite = Unite.query.filter_by(slug=unite_slug, ders_id=ders.id).first_or_404()
        icerik = Icerik.query.filter_by(slug=icerik_slug, unite_id=unite.id).first_or_404()
        
        # İlişki tutarlılığı kontrolü
        if unite.ders_id != ders.id or ders.sinif_id != sinif.id or icerik.unite_id != unite.id:
            abort(404)

        icerik_id = icerik.id

        # İçerikleri ünitelerine göre grupla
        uniteler_wrapped = _prepare_uniteler_with_icerikler(ders.id)
        
        # Tüm içerik ID'lerini topla ve okundu durumlarını kontrol et
        all_icerik_ids = [ic.id for blk in uniteler_wrapped for ic in blk['icerikler']]
        okundu_set = set()
        if current_user.is_authenticated and all_icerik_ids:
            okundu_set = build_okundu_set(current_user.id, all_icerik_ids)

        # İçerikle ilgili diğer verileri çek (Shorts ve normal videolar ayrı gösterilir)
        tum_videolar = VideoIcerik.query.filter_by(
            icerik_id=icerik_id, aktif=True
        ).order_by(VideoIcerik.sira.asc()).all()
        shorts_videolar = [v for v in tum_videolar if v.is_short]
        videolar = [v for v in tum_videolar if not v.is_short]
        
        ders_notlari = DersNotu.query.filter_by(
            icerik_id=icerik_id
        ).order_by(DersNotu.eklenme_tarihi.desc()).all()

        soru_sayisi = Soru.query.filter_by(icerik_id=icerik_id).count()
        unite_soru_sayisi = 0
        if soru_sayisi == 0:
            unite_soru_sayisi = Soru.query.join(Icerik).filter(Icerik.unite_id == unite.id).count()
        is_read_current = icerik_id in okundu_set
        
        # Önceki/sonraki navigasyon — uniteler_wrapped'deki mevcut veriyi kullan, ek sorgu atmadan
        all_contents = []
        for block in uniteler_wrapped:
            for content in block['icerikler']:
                all_contents.append({
                    'id': content.id,
                    'baslik': content.baslik,
                    'unite_id': content.unite_id,
                    'slug': content.slug,
                    'unite_slug': block['unite_slug'],
                    '_obj': content
                })
        current_index = -1
        for i, content in enumerate(all_contents):
            if content['id'] == icerik_id:
                current_index = i
                break
        prev_content = None
        next_content = None
        prev_content_data = None
        next_content_data = None
        if current_index > 0:
            prev_item = all_contents[current_index - 1]
            prev_content = prev_item['_obj']
            prev_content_data = {
                'icerik': prev_content,
                'unite_slug': prev_item['unite_slug']
            }
        if current_index < len(all_contents) - 1:
            next_item = all_contents[current_index + 1]
            next_content = next_item['_obj']
            next_content_data = {
                'icerik': next_content,
                'unite_slug': next_item['unite_slug']
            }
        total_contents = len(all_contents)
        current_position = current_index + 1  # 0-tabanlı indeksi 1-tabanlı hale getir

        # İçerik görüntülendiğinde aktivite kaydı oluştur (TEK KAYIT MANTIĞI)
        if current_user.is_authenticated:
            try:
                progress = UserProgress.query.filter_by(
                    user_id=current_user.id,
                    icerik_id=icerik_id,
                    activity_type=ActivityType.CONTENT_VIEWED
                ).first()
                if not progress:
                    progress = UserProgress(
                        user_id=current_user.id,
                        icerik_id=icerik_id,
                        activity_type=ActivityType.CONTENT_VIEWED,
                        tarih=datetime.utcnow()
                    )
                    db.session.add(progress)
                else:
                    progress.tarih = datetime.utcnow()
                db.session.commit()
            except Exception as e:
                db.session.rollback()
                app.logger.error(f"İçerik görüntüleme kaydı hatası: {str(e)}")

        # SEO Meta Bilgilerini hesapla ve görselleri zenginleştir
        seo_meta = get_content_seo(icerik, unite_obj=unite, ders_obj=ders, sinif_obj=sinif)
        enriched_icerik_html = enrich_content_html(icerik.icerik, seo_meta.get('clean_title') or icerik.baslik)

        return render_template(
            'icerik.html',
            sinif=sinif,
            ders=ders,
            unite=unite,
            icerik=icerik,
            icerik_html=enriched_icerik_html,
            uniteler=uniteler_wrapped,
            shorts_videolar=shorts_videolar,
            videolar=videolar,
            ders_notlari=ders_notlari,
            soru_sayisi=soru_sayisi,
            unite_soru_sayisi=unite_soru_sayisi,
            is_read_current=is_read_current,
            active_icerik_id=icerik_id,
            okundu_set=okundu_set,
            prev_content=prev_content,
            next_content=next_content,
            prev_content_data=prev_content_data,
            next_content_data=next_content_data,
            current_position=current_position,
            total_contents=total_contents,
            title=seo_meta['title'],
            seo_meta=seo_meta,
            description_snippet=seo_meta['description']
        )
    
    except Exception as e:
        db.session.rollback()
        app.logger.error(f"İçerik görüntüleme hatası: {str(e)}")
        app.logger.error(traceback.format_exc())
        flash('İçerik yüklenirken bir hata oluştu. Lütfen daha sonra tekrar deneyiniz.', 'danger')
        return redirect(url_for('home'))

    
def _limiter_key_user_or_ip():
    try:
        return str(current_user.id) if getattr(current_user, 'is_authenticated', False) else get_remote_address()
    except Exception:
        return get_remote_address()

# NOTE: Client should batch small updates into the `buffer` list
# (debounce on client-side, e.g. send every 5-30s) to reduce request frequency.
_VALID_ACTIVITY_TYPES = {
    ActivityType.CONTENT_READING, ActivityType.QUESTION_SOLVING,
    ActivityType.VIDEO_WATCHING, ActivityType.NOTE_TAKING,
    ActivityType.PRACTICE_TEST, ActivityType.CONTENT_VIEWED,
    ActivityType.TEST_SUMMARY,
}
_MAX_HARCANAN_SURE = 7200  # 2 saat — makul üst sınır

_TAG_RE = re.compile(r'<[^>]+>')

def format_sinif_label(sinif_val):
    """
    Sınıf adını SEO için akıllı biçimlendirir.
    Örn: '10' -> '10. Sınıf', 'TYT' -> 'TYT', 'AYT' -> 'AYT', 'LGS' -> 'LGS'
    """
    if not sinif_val:
        return ''
    s = str(sinif_val).strip()
    if s.isdigit():
        return f"{s}. Sınıf"
    # Eğer zaten 'sınıf' kelimesi geçiyorsa olduğu gibi bırak
    if 'sınıf' in s.lower() or 'sinif' in s.lower():
        return s
    return s


def clean_topic_title(title):
    """
    Konu başlığındaki '11. ', '1. ', '2) ', 'A) ', '12 - ' gibi müfredat sıra numaralarını temizler.
    Örn: '11. Ebob-Ekok' -> 'Ebob-Ekok'
         '1. Doğal Sayılar' -> 'Doğal Sayılar'
         'A) Hücre Bölünmesi' -> 'Hücre Bölünmesi'
    """
    if not title:
        return ''
    cleaned = re.sub(r'^\s*(?:\d+[\.\)\-]\s*|[A-Za-zÇĞİÖŞÜçğıöşü][\.\)]\s*)', '', str(title)).strip()
    return cleaned if cleaned else str(title).strip()


def enrich_content_html(html_content, topic_title=None):
    """
    İçerikteki <img> etiketlerini SEO ve performans açısından zenginleştirir:
    - alt etiketi yoksa veya boşsa: alt="{topic_title} Konu Anlatımı Görseli - X"
    - loading="lazy" ve decoding="async" ekler (Core Web Vitals hız optimizasyonu)
    """
    if not html_content or '<img' not in html_content:
        return html_content
    
    try:
        from bs4 import BeautifulSoup
        soup = BeautifulSoup(html_content, 'html.parser')
        images = soup.find_all('img')
        
        if not images:
            return html_content
            
        base_alt = f"{topic_title} Konu Anlatımı Görseli" if topic_title else "Konu Anlatımı Görseli"
        
        for idx, img in enumerate(images, 1):
            current_alt = img.get('alt', '').strip()
            if not current_alt:
                suffix = f" - {idx}" if len(images) > 1 else ""
                img['alt'] = f"{base_alt}{suffix}"
                
            if not img.get('loading'):
                img['loading'] = 'lazy'
            if not img.get('decoding'):
                img['decoding'] = 'async'
                
        return str(soup)
    except Exception as e:
        app.logger.warning(f"Görsel SEO zenginleştirme hatası: {str(e)}")
        return html_content


def get_content_seo(icerik_obj, unite_obj=None, ders_obj=None, sinif_obj=None):
    """
    İçerik için optimize edilmiş SEO meta verilerini (Title, Description, Keywords) döner.
    Admin özel olarak bir alan girdiyse onu kullanır, boşsa akıllı otomatik şablon üretir.
    """
    unite = unite_obj or (icerik_obj.unite if hasattr(icerik_obj, 'unite') else None)
    ders = ders_obj or (unite.ders if unite and hasattr(unite, 'ders') else None)
    sinif = sinif_obj or (ders.sinif if ders and hasattr(ders, 'sinif') else None)

    raw_baslik = getattr(icerik_obj, 'baslik', '') or ''
    clean_baslik = clean_topic_title(raw_baslik)
    unite_adi = getattr(unite, 'unite', '') or ''
    ders_adi = getattr(ders, 'ders_adi', '') or ''
    sinif_raw = getattr(sinif, 'sinif', '') if sinif else ''
    sinif_label = format_sinif_label(sinif_raw)
    sinif_ders = " ".join([p for p in [sinif_label, ders_adi] if p]).strip()

    # 1. Title Üretimi
    custom_title = getattr(icerik_obj, 'meta_title', None)
    if custom_title and str(custom_title).strip():
        meta_title = str(custom_title).strip()
    else:
        parts = []
        if clean_baslik:
            parts.append(f"{clean_baslik} Konu Anlatımı")
        if sinif_ders:
            parts.append(sinif_ders)
        meta_title = " | ".join(parts) if parts else "Konu Anlatımı"
        meta_title = f"{meta_title} | Sınıf Dijital"

    # 2. Description Üretimi (Doğal, akıcı, CTR odaklı 140-150 karakter)
    custom_desc = getattr(icerik_obj, 'meta_description', None)
    if custom_desc and str(custom_desc).strip():
        meta_description = str(custom_desc).strip()
    else:
        if sinif_ders and clean_baslik:
            meta_description = f"{sinif_ders} {clean_baslik} konu anlatımı, ders notları, çözümlü örnek sorular ve video çözümleri. {clean_baslik} konusunu Sınıf Dijital ile öğrenin."
        elif clean_baslik:
            meta_description = f"{clean_baslik} konu anlatımı, ders notları, çözümlü test soruları ve video çözümleri. {clean_baslik} konusunu Sınıf Dijital ile öğrenin."
        else:
            meta_description = "Detaylı konu anlatımları, ders notları, örnek sorular ve video çözümleri Sınıf Dijital'de."

    # 3. Keywords Üretimi (Geriye dönük uyumluluk)
    custom_kw = getattr(icerik_obj, 'meta_keywords', None)
    if custom_kw and str(custom_kw).strip():
        meta_keywords = str(custom_kw).strip()
    else:
        kw_list = []
        for val in [clean_baslik, ders_adi, sinif_label, unite_adi, 'konu anlatımı', 'ders notları', 'çözümlü sorular']:
            if val and val.strip() and val.strip() not in kw_list:
                kw_list.append(val.strip())
        meta_keywords = ", ".join(kw_list)

    return {
        'title': meta_title,
        'description': meta_description,
        'keywords': meta_keywords,
        'sinif_label': sinif_label,
        'ders_adi': ders_adi,
        'unite_adi': unite_adi,
        'baslik': raw_baslik,
        'clean_title': clean_baslik
    }


def _make_description_snippet(html_content, max_len=155):
    """CKEditor HTML'inden düz metin özeti üretir (meta description için fallback)."""
    if not html_content:
        return ''
    text = _TAG_RE.sub(' ', html_content)
    text = ' '.join(text.split())  # boşlukları normalize et
    text = html_module.unescape(text)  # HTML entity'leri decode et (&nbsp; → boşluk, &amp; → &)
    return text[:max_len].rsplit(' ', 1)[0] if len(text) > max_len else text


def _upsert_sure(user_id, icerik_id, harcanan_sure, activity_type):
    """
    (user_id, icerik_id, activity_type, bugün) için günlük upsert.
    Yeni satır yoksa INSERT, varsa harcanan_sure += delta.
    """
    harcanan_sure = min(int(harcanan_sure), _MAX_HARCANAN_SURE)
    today = datetime.utcnow().date()
    progress = UserProgress.query.filter_by(
        user_id=user_id,
        icerik_id=icerik_id,
        activity_type=activity_type
    ).filter(func.date(UserProgress.tarih) == today).first()
    if not progress:
        progress = UserProgress(
            user_id=user_id,
            icerik_id=icerik_id,
            harcanan_sure=harcanan_sure,
            activity_type=activity_type,
            tarih=datetime.utcnow()
        )
        db.session.add(progress)
    else:
        progress.harcanan_sure = (progress.harcanan_sure or 0) + harcanan_sure
        progress.tarih = datetime.utcnow()


@app.route('/icerik-sure-kaydet', methods=['POST'])
@login_required
@limiter.limit("120 per minute", key_func=_limiter_key_user_or_ip)
@csrf.exempt  # sendBeacon custom header gönderemez; @login_required yeterli koruma sağlar
def icerik_sure_kaydet():
    try:
        data = request.get_json(silent=True)
        if not data:
            return jsonify({'status': 'error', 'message': 'Boş veri'}), 400

        user_id = current_user.id
        buffer = data.get('buffer')

        if buffer and isinstance(buffer, list):
            # Tüm icerik_id'lerin geçerli olup olmadığını tek sorguda doğrula
            raw_ids = [item.get('icerik_id') for item in buffer if item.get('icerik_id')]
            if raw_ids:
                valid_ids = {
                    r[0] for r in db.session.query(Icerik.id)
                    .filter(Icerik.id.in_(raw_ids)).all()
                }
            else:
                valid_ids = set()

            for item in buffer:
                icerik_id = item.get('icerik_id')
                harcanan_sure = item.get('harcanan_sure')
                activity_type = item.get('activity_type', ActivityType.CONTENT_READING)
                if activity_type not in _VALID_ACTIVITY_TYPES:
                    activity_type = ActivityType.CONTENT_READING
                if not icerik_id or icerik_id not in valid_ids:
                    continue
                if not harcanan_sure or int(harcanan_sure) <= 0:
                    continue
                _upsert_sure(user_id, icerik_id, harcanan_sure, activity_type)

            db.session.commit()
            return jsonify({'status': 'success', 'message': 'Süre günlük olarak kaydedildi'})
        else:
            icerik_id = data.get('icerik_id')
            harcanan_sure = data.get('harcanan_sure')
            activity_type = data.get('activity_type', ActivityType.CONTENT_READING)
            if activity_type not in _VALID_ACTIVITY_TYPES:
                activity_type = ActivityType.CONTENT_READING
            if not icerik_id or not harcanan_sure or int(harcanan_sure) <= 0:
                return jsonify({'status': 'error', 'message': 'Eksik veya hatalı veri'}), 400
            if not db.session.get(Icerik, icerik_id):
                return jsonify({'status': 'error', 'message': 'Geçersiz içerik'}), 400
            _upsert_sure(user_id, icerik_id, harcanan_sure, activity_type)
            db.session.commit()
            return jsonify({'status': 'success'})
    except Exception as e:
        db.session.rollback()
        app.logger.error(f"Süre kaydı hatası: {str(e)}")
        return jsonify({'status': 'error', 'message': 'Sistem hatası'}), 500




@app.route('/mark_content_read/<int:icerik_id>', methods=['POST'])
@login_required
def mark_content_read(icerik_id):
    try:
        user_id = current_user.id
        if not db.session.get(Icerik, icerik_id):
            return jsonify({'success': False, 'message': 'Geçersiz içerik'}), 400
        today = datetime.utcnow().date()
        # icerik_sure_kaydet ile aynı mantık: yalnızca bugünkü satırı bul.
        # Böylece her iki endpoint da daima aynı satır üzerinde çalışır;
        # okundu ve harcanan_sure hiçbir zaman farklı günlerin satırlarına dağılmaz.
        progress = UserProgress.query.filter_by(
            user_id=user_id,
            icerik_id=icerik_id,
            activity_type=ActivityType.CONTENT_READING
        ).filter(func.date(UserProgress.tarih) == today).first()
        if not progress:
            progress = UserProgress(
                user_id=user_id,
                icerik_id=icerik_id,
                okundu=True,
                activity_type=ActivityType.CONTENT_READING,
                tarih=datetime.utcnow()
            )
            db.session.add(progress)
        else:
            progress.okundu = True
        db.session.commit()
        invalidate_user_progress_cache(user_id)
        return jsonify({'success': True})
    except Exception as e:
        db.session.rollback()
        app.logger.error(f"Okundu kaydı hatası: {str(e)}")
        return jsonify({'success': False, 'message': 'Okundu bilgisi kaydedilirken bir hata oluştu.'}), 500
    
    
    
    
    



@app.route('/<sinif_slug>/<ders_slug>/<unite_slug>/<icerik_slug>/soru/<int:soru_id>')
def soru(sinif_slug, ders_slug, unite_slug, icerik_slug, soru_id):
    sinif = Sinif.query.filter_by(slug=sinif_slug).first_or_404()
    ders = Ders.query.filter_by(slug=ders_slug, sinif_id=sinif.id).first_or_404()
    unite = Unite.query.filter_by(slug=unite_slug, ders_id=ders.id).first_or_404()
    icerik = Icerik.query.filter_by(slug=icerik_slug, unite_id=unite.id).first_or_404()
    
    soru = Soru.query.get_or_404(soru_id)
    if soru.icerik_id != icerik.id:
        app.logger.warning(f"Soru {soru_id} içerik {icerik.id} ile uyumsuz")
        flash('Soru ile içerik uyumsuzluğu tespit edildi.', 'warning')
        return redirect(url_for('icerik', sinif_slug=sinif_slug, ders_slug=ders_slug, unite_slug=unite_slug, icerik_slug=icerik_slug))
    
    uniteler = get_ordered_uniteler(ders.id)
    return render_template('soru.html', soru=soru, ders=ders, uniteler=uniteler, sinif=sinif)




    


@app.route('/soru/<sinif_slug>/<ders_slug>', methods=['GET', 'POST'])
def soru_filtre(sinif_slug, ders_slug):
    sinif = Sinif.query.filter_by(slug=sinif_slug).first_or_404()
    ders = Ders.query.filter_by(slug=ders_slug, sinif_id=sinif.id).first_or_404()
    uniteler = get_ordered_uniteler(ders.id)
    unite_id = request.args.get('unite_id', type=int)
    icerik_id = request.args.get('icerik_id', type=int)
    adet = request.args.get('adet', type=int)

    icerikler = []
    if unite_id:
        icerikler = get_ordered_icerikler(unite_id)

    # Soru filtreleme
    query = Soru.query.join(Unite, Soru.unite_id == Unite.id).filter(Unite.ders_id == ders.id)
    if unite_id:
        query = query.filter(Soru.unite_id == unite_id)
    if icerik_id:
        query = query.filter(Soru.icerik_id == icerik_id)
    sorular = query.all()
    if adet:
        sorular = query.limit(adet).all()
    else:
        sorular = query.all()

    return render_template(
        'soru.html',
        sinif=sinif,
        ders=ders,
        uniteler=uniteler,
        icerikler=icerikler,
        unite_id=unite_id,
        icerik_id=icerik_id,
        sorular=sorular,
        adet=adet
    )
    
    
    
def _get_secenekler_for_sinif(sinif, extra_answer=None):
    """Sınıf seviyesine göre şık listesini döndürür; varsa E cevabını ekler."""
    sinif_adi = str(sinif.sinif).upper() if sinif and sinif.sinif is not None else ''
    if sinif_adi in ['9', '10', '11', '12', 'AYT', 'TYT']:
        secenekler = ['A', 'B', 'C', 'D', 'E']
    else:
        secenekler = ['A', 'B', 'C', 'D']
    if extra_answer and str(extra_answer).upper() == 'E' and 'E' not in secenekler:
        secenekler.append('E')
    return secenekler


def _load_last_test_result():
    """Session'daki anahtardan son test sonucunu önbellekten (veya fallback session'dan) okur."""
    result_key = session.get('last_test_result_key')
    if result_key and cache:
        try:
            data = cache.get(result_key)
            if isinstance(data, dict):
                return data
        except Exception as e:
            app.logger.warning(f"Son test sonucu cache okuma hatası: {e}")
    fallback = session.get('last_test_result_fallback')
    return fallback if isinstance(fallback, dict) else None


@app.route('/coz/<sinif_slug>/<ders_slug>', methods=['GET', 'POST'])
def soru_coz(sinif_slug, ders_slug):
    try:
        sinif = Sinif.query.filter_by(slug=sinif_slug).first_or_404()
        ders = Ders.query.filter_by(slug=ders_slug, sinif_id=sinif.id).first_or_404()
        
        unite_id = request.args.get('unite_id', type=int)
        icerik_id = request.args.get('icerik_id', type=int)
        adet = request.args.get('adet', type=int)
        yanlis_tekrar = request.args.get('yanlis_tekrar', type=int)
        if not adet or adet < 1:
            adet = 20
        elif adet > 50:
            adet = 50

        query = Soru.query.join(Icerik).join(Unite).filter(Unite.ders_id == ders.id)
        if unite_id:
            query = query.filter(Unite.id == unite_id)
        if icerik_id:
            query = query.filter(Icerik.id == icerik_id)
        if yanlis_tekrar:
            if not current_user.is_authenticated:
                flash("Yanlış tekrar için giriş yapmanız gerekiyor.", "info")
                return redirect(url_for('login'))
            # 🎯 DÜZELTİLDİ: İçerik bazlı son çözümü yanlış olan sorular (puan=0.0)
            sub = db.session.query(
                UserProgress.soru_id,
                UserProgress.icerik_id,
                func.max(UserProgress.tarih).label('max_tarih')
            ).filter(
                UserProgress.user_id == current_user.id,
                UserProgress.activity_type == ActivityType.QUESTION_SOLVING,
                UserProgress.soru_id.isnot(None),
                UserProgress.icerik_id.isnot(None)  # 🔥 YENİ: icerik_id null olmamalı
            )
            
            # İçerik filtresi subquery'ye ekle
            if icerik_id:
                sub = sub.filter(UserProgress.icerik_id == icerik_id)
            
            sub = sub.group_by(
                UserProgress.soru_id,
                UserProgress.icerik_id
            ).subquery()
            
            yanlis_progress = db.session.query(
                UserProgress.soru_id,
                UserProgress.icerik_id
            ).join(
                sub,
                and_(
                    UserProgress.soru_id == sub.c.soru_id,
                    UserProgress.icerik_id == sub.c.icerik_id,
                    UserProgress.tarih == sub.c.max_tarih
                )
            ).filter(
                UserProgress.puan == 0.0,  # 🔥 Son çözüm yanlış
                UserProgress.user_id == current_user.id  # 🔥 YENİ: Güvenlik filtresi
            )
            
            # 🔥 YENİ: Ana sorguda da icerik filtresi
            if icerik_id:
                yanlis_progress = yanlis_progress.filter(UserProgress.icerik_id == icerik_id)
            
            yanlis_soru_ids = [row[0] for row in yanlis_progress.all() if row[0]]
            
            # 🔥 DEBUG LOG
            app.logger.info(f"Yanlis tekrar - User: {current_user.id}, Icerik: {icerik_id}, Yanlis soru sayisi: {len(yanlis_soru_ids)}")
            
            if yanlis_soru_ids:
                query = query.filter(Soru.id.in_(yanlis_soru_ids))
            elif request.method == 'GET':
                flash("Tebrikler! Yanlış sorunuz kalmadı.", "success")
                return redirect(url_for('ilerleme_patikasi'))
        sorular = query.order_by(func.random()).limit(adet).all()

        secenekler = _get_secenekler_for_sinif(sinif)

        if not sorular:
            flash('Seçilen kriterlere uygun soru bulunamadı.', 'warning')
            return redirect(url_for('soru_filtre', sinif_slug=sinif_slug, ders_slug=ders_slug))

        # ✅ POST isteğinde session'daki soruları kullan
        if request.method == 'POST':
            # 🔥 KRİTİK: Session'dan soru ID'lerini al
            soru_ids = session.get('aktif_sorular', [])
            if not soru_ids:
                flash('Test oturumu sona erdi. Lütfen yeni bir test başlatın.', 'warning')
                return redirect(url_for('soru_filtre', sinif_slug=sinif_slug, ders_slug=ders_slug))
            
            # 🎯 Soruları ID'lere göre batch query ile çek (N+1 önlendi)
            sorular_map = {s.id: s for s in Soru.query.filter(Soru.id.in_(soru_ids)).all()}
            sorular = [sorular_map[sid] for sid in soru_ids if sid in sorular_map]
            
            if not sorular:
                flash('Sorular bulunamadı. Lütfen tekrar deneyin.', 'danger')
                return redirect(url_for('soru_filtre', sinif_slug=sinif_slug, ders_slug=ders_slug))
            cevaplar = {}
            for i in range(1, len(sorular) + 1):
                cevap = request.form.get(f'cevaplar[{i}]', 'bos')
                cevaplar[i] = cevap

            harcanan_sure = min(request.form.get('harcanan_sure', 0, type=int), _MAX_HARCANAN_SURE)
            soru_sureleri = {}
            soru_ziyaretleri = {}
            for i in range(1, len(sorular) + 1):
                soru_sureleri[i] = min(request.form.get(f'soru_sureleri[{i}]', 0, type=int), _MAX_HARCANAN_SURE)
                soru_ziyaretleri[i] = min(request.form.get(f'soru_ziyaretleri[{i}]', 1, type=int), 1000)

            sonuclar = []
            dogru_sayisi = 0
            yanlis_sayisi = 0
            bos_sayisi = 0
            toplam_puan = 0

            for idx, soru in enumerate(sorular):
                soru_no = idx + 1
                verilen_cevap = cevaplar.get(soru_no, 'bos')
                if not verilen_cevap or str(verilen_cevap).strip().lower() == 'bos':
                    bos_sayisi += 1
                    puan = 0
                    sonuc = 'Boş'
                elif verilen_cevap.upper() == soru.cevap.upper():
                    dogru_sayisi += 1
                    puan = 10
                    sonuc = 'Doğru'
                else:
                    yanlis_sayisi += 1
                    puan = 0
                    sonuc = 'Yanlış'
                toplam_puan += puan
                sonuc_obj = {
                    'soru_no': soru_no,
                    'soru_id': soru.id,
                    'verilen_cevap': verilen_cevap,
                    'dogru_cevap': soru.cevap,
                    'sonuc': sonuc,
                    'puan': puan,
                    'sure': soru_sureleri.get(soru_no, 0),
                    'ziyaret_sayisi': soru_ziyaretleri.get(soru_no, 1),
                    'video_path': soru.video_path,
                    'cozum_resim': soru.cozum_resim
                }
                sonuclar.append(sonuc_obj)

            # ✅ DÜZELTİLDİ: Her soru çözümü için YENİ kayıt oluştur
            if current_user.is_authenticated:
                for idx, soru in enumerate(sorular):
                    soru_no = idx + 1
                    sonuc = sonuclar[idx]
                    
                    # 🎯 Puan kodlaması
                    if sonuc['sonuc'] == 'Doğru':
                        dogru_s = 1
                        yanlis_s = 0
                        bos_s = 0
                        son_puan = 1.0
                    elif sonuc['sonuc'] == 'Yanlış':
                        dogru_s = 0
                        yanlis_s = 1
                        bos_s = 0
                        son_puan = 0.0
                    else:
                        dogru_s = 0
                        yanlis_s = 0
                        bos_s = 1
                        son_puan = -1.0
                    
                    # 🔥 HER ÇÖZÜM İÇİN YENİ KAYIT (Güncelleme yok)
                    progress = UserProgress(
                        user_id=current_user.id,
                        soru_id=soru.id,
                        icerik_id=soru.icerik_id,
                        activity_type=ActivityType.QUESTION_SOLVING,
                        harcanan_sure=soru_sureleri.get(soru_no, 0),
                        dogru_sayisi=dogru_s,
                        yanlis_sayisi=yanlis_s,
                        bos_sayisi=bos_s,
                        puan=son_puan,
                        tarih=datetime.utcnow()
                    )
                    db.session.add(progress)
                    app.logger.debug(f"Yeni progress - Soru: {soru.id}, Icerik: {soru.icerik_id}, Sonuç: {sonuc['sonuc']}")

                # ✅ Commit et
                db.session.commit()
                app.logger.info(f"Test tamamlandı - User: {current_user.id}, Soru sayısı: {len(sorular)}, Doğru: {dogru_sayisi}, Süre: {harcanan_sure}s")

                # ⚡ İlerleme patikası önbelleğini temizle (yeni veriler anında yansısın)
                invalidate_user_progress_cache(current_user.id)

            # 🧹 Session temizle
            session.pop('aktif_sorular', None)

            # Son test sonucunu önbellekte sakla ("Tekrar Çöz" sonrası geri dönüş için)
            result_payload = {
                'toplam_soru': len(sorular),
                'dogru_sayisi': dogru_sayisi,
                'yanlis_sayisi': yanlis_sayisi,
                'bos_sayisi': bos_sayisi,
                'toplam_puan': toplam_puan,
                'toplam_sure': harcanan_sure,
                'sonuclar': sonuclar,
                'sinif_slug': sinif.slug,
                'ders_slug': ders.slug,
            }
            result_key = f"last_test_result:{secrets.token_urlsafe(16)}"
            cached_ok = False
            if cache:
                try:
                    cached_ok = bool(cache.set(result_key, result_payload, timeout=3600))
                except Exception as e:
                    app.logger.warning(f"Son test sonucu cache yazma hatası: {e}")
            if cached_ok:
                session['last_test_result_key'] = result_key
                session.pop('last_test_result_fallback', None)
            else:
                session.pop('last_test_result_key', None)
                session['last_test_result_fallback'] = result_payload
            
            return render_template(
                'soru_sonuc.html',
                toplam_soru=len(sorular),
                dogru_sayisi=dogru_sayisi,
                yanlis_sayisi=yanlis_sayisi,
                bos_sayisi=bos_sayisi,
                toplam_puan=toplam_puan,
                toplam_sure=harcanan_sure,
                sonuclar=sonuclar,
                sinif=sinif,
                ders=ders
            )

        # ✅ GET isteği - Yeni test başlat
        soru_ids = [s.id for s in sorular]
        session['aktif_sorular'] = soru_ids
        session['soru_index'] = 0
        session['dogru_sayisi'] = 0
        session['yanlis_sayisi'] = 0
        session['cevaplar'] = {}

        # GET isteği - Soru çözüm sayfası
        return render_template(
            'soru_cozum.html',
            sorular=sorular,
            sinif=sinif,
            ders=ders,
            secenekler=secenekler,
            adet=adet,
            unite_id=unite_id,
            icerik_id=icerik_id
        )

    except Exception as e:
        db.session.rollback()
        app.logger.error(f"Soru çözüm hatası: {str(e)}")
        app.logger.error(traceback.format_exc())
        flash('Soru işlenirken bir hata oluştu. Lütfen daha sonra tekrar deneyiniz.', 'danger')
        return redirect(url_for('soru_filtre', sinif_slug=sinif_slug, ders_slug=ders_slug))
    
    
@app.route('/tekil-soru/<sinif_slug>/<ders_slug>/<int:soru_id>', methods=['GET'])
def tekil_soru(sinif_slug, ders_slug, soru_id):
    sinif = Sinif.query.filter_by(slug=sinif_slug).first_or_404()
    ders = Ders.query.filter_by(slug=ders_slug, sinif_id=sinif.id).first_or_404()
    try:
        soru = Soru.query.get_or_404(soru_id)
        
        # Soru ile ders/sınıf uyumluluğunu kontrol et
        if soru.icerik.unite.ders_id != ders.id or soru.icerik.unite.ders.sinif_id != sinif.id:
            flash('Soru ile seçilen ders/sınıf uyumsuz.', 'danger')
            return redirect(url_for('home'))

        secenekler = _get_secenekler_for_sinif(sinif, extra_answer=soru.cevap)
        has_last_test_result = _load_last_test_result() is not None
        
        # GET isteği - Soruyu göster
        return render_template('tekil_soru.html',
                            sinif=sinif,
                            ders=ders,
                            soru=soru,
                            secenekler=secenekler,
                            has_last_test_result=has_last_test_result)
                            
    except Exception as e:
        app.logger.error(f"Tekil soru hatası: {str(e)}")
        flash('Soru yüklenirken bir hata oluştu. Lütfen daha sonra tekrar deneyiniz.', 'danger')
        return redirect(url_for('home'))


@app.route('/test-sonucu', methods=['GET'])
def son_test_sonucu():
    """Tekrar Çöz ekranından son test sonuçları sayfasına geri dönüş sağlar."""
    result_payload = _load_last_test_result()
    if not result_payload:
        flash('Son test sonucu bulunamadı veya süresi doldu.', 'info')
        return redirect(url_for('home'))

    sinif = Sinif.query.filter_by(slug=result_payload.get('sinif_slug')).first()
    ders = Ders.query.filter_by(
        slug=result_payload.get('ders_slug'),
        sinif_id=sinif.id
    ).first() if sinif else None

    return render_template(
        'soru_sonuc.html',
        toplam_soru=result_payload.get('toplam_soru', 0),
        dogru_sayisi=result_payload.get('dogru_sayisi', 0),
        yanlis_sayisi=result_payload.get('yanlis_sayisi', 0),
        bos_sayisi=result_payload.get('bos_sayisi', 0),
        toplam_puan=result_payload.get('toplam_puan', 0),
        toplam_sure=result_payload.get('toplam_sure', 0),
        sonuclar=result_payload.get('sonuclar', []),
        sinif=sinif,
        ders=ders,
        is_revisit=True
    )
    
    
    
google_bp = make_google_blueprint(
    client_id=app.config['GOOGLE_CLIENT_ID'],
    client_secret=app.config['GOOGLE_CLIENT_SECRET'],
    scope=[
        "openid",
        "https://www.googleapis.com/auth/userinfo.email",
        "https://www.googleapis.com/auth/userinfo.profile"
    ],
    redirect_to="google_login_callback",
    redirect_url=None  # Flask-Dance otomatik belirleyecek
)
app.register_blueprint(google_bp, url_prefix="/login")


# ✅ Google OAuth Test Endpoint
@app.route("/test-google-config")
@admin_required
def test_google_config():
    """Google OAuth yapılandırmasını test et"""
    import json
    config_info = {
        'GOOGLE_CLIENT_ID': app.config.get('GOOGLE_CLIENT_ID', 'NOT SET')[:20] + '...',
        'GOOGLE_CLIENT_SECRET': 'SET' if app.config.get('GOOGLE_CLIENT_SECRET') else 'NOT SET',
        'SERVER_NAME': app.config.get('SERVER_NAME', 'NOT SET'),
        'PREFERRED_URL_SCHEME': app.config.get('PREFERRED_URL_SCHEME', 'NOT SET'),
        'FLASK_ENV': os.environ.get('FLASK_ENV', 'NOT SET'),
        'BASE_URL': app.config.get('BASE_URL', 'NOT SET'),
        'Google Authorized': google.authorized,
        'Expected Redirect URL': url_for('google.authorized', _external=True),
    }
    return f"<pre>{json.dumps(config_info, indent=2)}</pre>"


@app.route("/google_login_callback")
def google_login_callback():
    """Google OAuth Callback - Detaylı hata ayıklama ile"""
    app.logger.info(f"Google callback triggered - authorized: {google.authorized}")
    
    if not google.authorized:
        app.logger.error("Google authorization failed")
        flash("Google ile giriş yapılamadı. Lütfen tekrar deneyin.", "danger")
        return redirect(url_for("register"))
    
    try:
        # Google'dan kullanıcı bilgilerini al
        app.logger.info("Fetching user info from Google...")
        resp = google.get("/oauth2/v2/userinfo")
        
        if not resp.ok:
            app.logger.error(f"Google API error: {resp.status_code} - {resp.text}")
            flash("Google'dan bilgi alınırken hata oluştu.", "danger")
            return redirect(url_for("register"))
        
        user_info = resp.json()
        app.logger.info(f"Google user info received: {user_info.get('email', 'NO EMAIL')}")
        
        email = user_info.get("email")
        
        if not email:
            app.logger.error("No email in Google response")
            flash("Google'dan e-posta bilgisi alınamadı.", "danger")
            return redirect(url_for("register"))
    except Exception as e:
        app.logger.error(f"Google OAuth error: {str(e)}")
        app.logger.error(traceback.format_exc())
        flash("Google ile giriş sırasında bir hata oluştu.", "danger")
        return redirect(url_for("register"))
    
    # Kullanıcı daha önce kayıt olmuş mu?
    user = User.query.filter_by(email=email).first()
    
    if user:
        if user.role != 'user':
            flash("Bu giriş yöntemi yalnızca öğrenci hesapları içindir.", "warning")
            return redirect(url_for("login"))

        if hasattr(user, 'is_active') and not user.is_active:
            flash("Hesabınız devre dışı bırakılmış. Lütfen yönetici ile iletişime geçin.", "warning")
            return redirect(url_for("login"))

        if user.is_account_locked():
            remaining = user.get_lock_remaining_time()
            flash(f"Hesabınız geçici olarak kilitli. {remaining} dakika sonra tekrar deneyin.", "danger")
            return redirect(url_for("login"))

        user.reset_failed_login()
        user.last_login = datetime.utcnow()
        user.last_login_ip = get_client_ip()
        login_user(user)
        _queue_ga_event('login', {'method': 'google'})
        
        # ✅ Giriş logla
        log_user_action(
            user_id=user.id,
            action_type=LogActionType.LOGIN,
            success=True,
            details=f"Google OAuth ile giriş - IP: {get_client_ip()}"
        )
        db.session.commit()
        
        flash(f"Hoş geldiniz {user.first_name or user.username}! Google hesabınızla giriş yaptınız.", "success")
    else:
        # ✅ YENİ KULLANICI - Yasal onaylar alındı varsayımı
        # (Frontend'de checkbox kontrolü yapıldı)
        first_name = user_info.get("given_name", "")
        last_name = user_info.get("family_name", "")
        
        # Benzersiz kullanıcı adı oluştur
        base_username = email.split("@")[0]
        username = base_username
        counter = 1
        
        # Username benzersiz olmalı
        while User.query.filter_by(username=username).first():
            username = f"{base_username}{counter}"
            counter += 1
        
        # Rastgele güvenli bir şifre oluştur
        random_password = secrets.token_urlsafe(16)
        hashed_password = bcrypt.generate_password_hash(random_password).decode('utf-8')
        
        # Kullanıcıyı oluştur
        user = User(
            username=username,
            email=email,
            password=hashed_password,
            first_name=first_name,
            last_name=last_name,
            role="user",
            is_active=True,
            profile_completed=False,
            email_verified=True,  # Google email'i zaten doğrulanmış
            date_created=datetime.utcnow()
        )
        
        try:
            db.session.add(user)
            db.session.commit()
            
            # ✅ Kayıt logla
            log_user_action(
                user_id=user.id,
                action_type=LogActionType.REGISTER,
                success=True,
                details=f"Google OAuth ile kayıt - IP: {get_client_ip()}"
            )
            
            # ✅ KVKK: Google OAuth kullanıcısı için sözleşme onaylarını kaydet
            _consent_ip = get_client_ip()
            _consent_ua = request.headers.get('User-Agent', '')
            _consent_version = "1.0"
            for _ctype in [ConsentType.TERMS_OF_USE, ConsentType.PRIVACY_POLICY, ConsentType.KVKK]:
                UserConsent.log_consent(
                    user_id=user.id,
                    consent_type=_ctype,
                    consent_version=_consent_version,
                    ip_address=_consent_ip,
                    user_agent=_consent_ua,
                    accepted=True
                )
            
            db.session.commit()
            
            login_user(user)
            _queue_ga_event('sign_up', {'method': 'google'})
            flash("Google hesabınızla başarıyla kayıt oldunuz! Kullanım koşullarını ve gizlilik politikasını kabul etmiş sayılırsınız. Lütfen profilinizi tamamlayın.", "success")
        except Exception as e:
            db.session.rollback()
            app.logger.error(f"Google ile kayıt hatası: {str(e)}")
            flash("Kayıt sırasında bir hata oluştu. Lütfen daha sonra tekrar deneyiniz.", "danger")
            return redirect(url_for("register"))
    
    # Profil tamamlanmamışsa profil tamamlama sayfasına yönlendir
    if not user.profile_completed:
        return redirect(url_for("complete_profile"))
    
    return redirect(url_for("home"))
    
    
    
@app.route('/register', methods=['GET', 'POST'])
@limiter.limit("3 per minute", key_func=lambda: get_remote_address())
def register():
    """Kullanıcı Kaydı - Email Doğrulama ile Güvenli + IP Loglama"""
    try:
        if current_user.is_authenticated:
            return redirect(url_for('dashboard'))
        
        form = RegistrationForm()
        
        if request.method == 'POST':
            if form.validate_on_submit():
                try:
                    # ✅ Input sanitization
                    username = SecurityService.sanitize_input(form.username.data, 50)
                    email = SecurityService.sanitize_input(form.email.data, 100)
                    password = form.password.data.strip()
                    
                    # ✅ Güvenlik kontrolleri
                    if not username or not email or not password:
                        flash('Tüm alanlar doldurulmalıdır.', 'danger')
                        return redirect(url_for('register'))
                    
                    # ✅ Username uzunluk ve karakter kontrolü
                    if len(username) < 3 or len(username) > 50:
                        flash('Kullanıcı adı 3-50 karakter arasında olmalıdır.', 'danger')
                        return redirect(url_for('register'))
                    
                    # ✅ Email format kontrolü
                    email_pattern = r'^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$'
                    if not re.match(email_pattern, email):
                        flash('Geçersiz email formatı.', 'danger')
                        return redirect(url_for('register'))
                    
                    # ✅ Benzersizlik kontrolleri
                    existing_username = User.query.filter_by(username=username).first()
                    if existing_username:
                        flash('Bu kullanıcı adı zaten kullanılıyor.', 'danger')
                        return redirect(url_for('register'))
                    
                    existing_email = User.query.filter_by(email=email).first()
                    if existing_email:
                        flash('Bu email adresi zaten kullanılıyor.', 'danger')
                        return redirect(url_for('register'))
                    
                    # ✅ YENİ: IP ve User Agent bilgilerini al
                    registration_ip = get_client_ip()
                    user_agent = get_user_agent()
                    
                    # ✅ YENİ: Veli onayı kontrolü (form'da varsa)
                    parental_consent = getattr(form, 'parental_consent', None)
                    parental_consent_value = parental_consent.data if parental_consent else False
                    
                    # ✅ Sözleşme onaylarını kontrol et
                    terms_accepted = getattr(form, 'terms_accepted', None)
                    privacy_accepted = getattr(form, 'privacy_accepted', None)
                    
                    terms_accepted_value = terms_accepted.data if terms_accepted else False
                    privacy_accepted_value = privacy_accepted.data if privacy_accepted else False
                    
                    # ✅ Güvenli şifre hash'leme
                    hashed_password = bcrypt.generate_password_hash(password).decode('utf-8')
                    
                    # ✅ Güvenli kullanıcı oluşturma - IP bilgileri ile
                    user = User(
                        username=username, 
                        email=email, 
                        password=hashed_password,
                        role='user',
                        date_created=datetime.utcnow(),
                        profile_completed=False,
                        is_active=True,
                        email_verified=False,
                        # ✅ YENİ: IP ve veli onayı alanları
                        registration_ip=registration_ip,
                        parental_consent=parental_consent_value,
                        parental_consent_date=datetime.utcnow() if parental_consent_value else None,
                        parental_consent_ip=registration_ip if parental_consent_value else None
                    )
                    
                    # ✅ Güvenli veritabanı işlemi
                    db.session.add(user)
                    db.session.flush()  # ID almak için flush
                    
                    # ✅ YENİ: Kayıt log'u oluştur (5651 Uyumu)
                    log_user_action(
                        user_id=user.id,
                        action_type=LogActionType.REGISTER,
                        success=True,
                        details=f"Email: {email[:20]}..."
                    )
                    
                    # ✅ YENİ: Sözleşme onaylarını kaydet (KVKK Uyumu)
                    consent_version = "1.0"  # Şu anki sözleşme versiyonu
                    
                    # Kullanım Şartları onayı
                    if terms_accepted_value:
                        UserConsent.log_consent(
                            user_id=user.id,
                            consent_type=ConsentType.TERMS_OF_USE,
                            consent_version=consent_version,
                            ip_address=registration_ip,
                            user_agent=user_agent,
                            accepted=True
                        )
                    
                    # Gizlilik Politikası/KVKK onayı
                    if privacy_accepted_value:
                        UserConsent.log_consent(
                            user_id=user.id,
                            consent_type=ConsentType.PRIVACY_POLICY,
                            consent_version=consent_version,
                            ip_address=registration_ip,
                            user_agent=user_agent,
                            accepted=True
                        )
                        
                        # KVKK Aydınlatma Metni onayı da kaydet
                        UserConsent.log_consent(
                            user_id=user.id,
                            consent_type=ConsentType.KVKK,
                            consent_version=consent_version,
                            ip_address=registration_ip,
                            user_agent=user_agent,
                            accepted=True
                        )
                    
                    # Veli onayı ayrı kaydet
                    if parental_consent_value:
                        UserConsent.log_consent(
                            user_id=user.id,
                            consent_type=ConsentType.PARENTAL_CONSENT,
                            consent_version=consent_version,
                            ip_address=registration_ip,
                            user_agent=user_agent,
                            accepted=True
                        )
                    
                    db.session.commit()
                    
                    # ✅ Doğrulama emaili gönder
                    email_sent = send_verification_email(user)
                    _queue_ga_event('sign_up', {'method': 'email'})
                    
                    # ✅ Güvenli log yazma
                    app.logger.info(f"New user registered - ID: {user.id}, IP: {registration_ip}, Email sent: {email_sent}")
                    
                    if email_sent:
                        flash('🎉 Hesabınız oluşturuldu! Lütfen email adresinize gönderilen doğrulama linkine tıklayın.', 'success')
                    else:
                        flash('🎉 Hesabınız oluşturuldu! Doğrulama emaili gönderilemedi, giriş yaptıktan sonra tekrar isteyebilirsiniz.', 'warning')
                    
                    return redirect(url_for('login'))
                    
                except Exception as e:
                    db.session.rollback()
                    app.logger.error(f"Registration error: {str(e)}")
                    app.logger.error(traceback.format_exc())
                    flash('Kayıt sırasında bir hata oluştu. Lütfen daha sonra tekrar deneyiniz.', 'danger')
                    return redirect(url_for('register'))
            else:
                for field, errors in form.errors.items():
                    for error in errors:
                        flash(f'{field}: {error}', 'danger')
        
        return render_template('register.html', form=form, title='Kayıt Ol')
        
    except Exception as e:
        db.session.rollback()
        app.logger.error(f"Register page error: {str(e)}")
        app.logger.error(traceback.format_exc())
        flash('Sayfa yüklenirken hata oluştu.', 'danger')
        return redirect(url_for('home'))
    


@app.route('/login', methods=['GET', 'POST'])
@limiter.limit("5 per minute", key_func=lambda: get_remote_address())
def login():
    """Kullanıcı Girişi - Güvenli + Hesap Kilitleme + IP Loglama"""
    try:
        if current_user.is_authenticated:
            return redirect(url_for('home'))

        form = LoginForm()
        
        if form.validate_on_submit():
            email = SecurityService.sanitize_input(form.email.data.lower().strip(), 100)
            password = form.password.data.strip()
            remember_me = bool(form.remember_me.data)
            
            if not email or not password:
                flash('E-mail ve şifre boş olamaz.', 'danger')
                return redirect(url_for('login'))
            
            email_pattern = r'^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$'
            if not re.match(email_pattern, email):
                flash('Geçersiz e-mail formatı.', 'danger')
                return redirect(url_for('login'))
            
            try:
                user = User.query.filter_by(email=email, role='user').first()
                
                # ✅ YENİ: IP bilgisini al
                client_ip = get_client_ip()
                
                if user:
                    # Hesap kilitleme kontrolü
                    if user.is_account_locked():
                        remaining = user.get_lock_remaining_time()
                        
                        # ✅ YENİ: Kilitli hesaba giriş denemesi logla
                        log_user_action(
                            user_id=user.id,
                            action_type=LogActionType.FAILED_LOGIN,
                            success=False,
                            details="Hesap kilitli - giriş denemesi"
                        )
                        db.session.commit()
                        
                        flash(f'Hesabınız çok fazla başarısız giriş denemesi nedeniyle kilitlendi. {remaining} dakika sonra tekrar deneyin.', 'danger')
                        app.logger.warning(f"Locked account login attempt - Email: {email}, IP: {client_ip}")
                        return render_template('login.html', form=form)
                    
                    # Hesap aktif kontrolü
                    if hasattr(user, 'is_active') and not user.is_active:
                        # ✅ YENİ: Pasif hesaba giriş denemesi logla
                        log_user_action(
                            user_id=user.id,
                            action_type=LogActionType.FAILED_LOGIN,
                            success=False,
                            details="Hesap pasif"
                        )
                        db.session.commit()
                        
                        flash('Hesabınız devre dışı bırakılmış. Lütfen yönetici ile iletişime geçin.', 'warning')
                        app.logger.warning(f"Inactive user login attempt - Email: {email}, IP: {client_ip}")
                        return redirect(url_for('login'))
                    
                    # Şifre kontrolü
                    if bcrypt.check_password_hash(user.password, password):
                        # ✅ Başarılı giriş
                        user.reset_failed_login()
                        user.last_login = datetime.utcnow()
                        user.last_login_ip = client_ip  # ✅ YENİ: Son giriş IP'sini kaydet
                        
                        # ✅ YENİ: Başarılı giriş logla
                        log_user_action(
                            user_id=user.id,
                            action_type=LogActionType.LOGIN,
                            success=True,
                            details=None
                        )
                        
                        db.session.commit()
                        
                        login_user(user, remember=remember_me)
                        _queue_ga_event('login', {'method': 'email'})
                        
                        app.logger.info(f"User login successful - ID: {user.id}, IP: {client_ip}")
                        
                        if not user.profile_completed:
                            flash('Profilinizi tamamlayarak sistemi kullanmaya başlayın!', 'info')
                            return redirect(url_for('complete_profile'))
                        
                        flash(f'Hoş geldiniz {user.first_name}! Giriş başarılı.', 'success')
                        
                        next_page = request.args.get('next')
                        if _is_safe_redirect_url(next_page):
                            return redirect(next_page)
                        
                        return redirect(url_for('home'))
                    else:
                        # ✅ Başarısız giriş - şifre yanlış
                        user.increment_failed_login()
                        
                        # ✅ YENİ: Başarısız giriş logla
                        log_user_action(
                            user_id=user.id,
                            action_type=LogActionType.FAILED_LOGIN,
                            success=False,
                            details=f"Yanlış şifre - Deneme: {user.failed_login_attempts}"
                        )
                        
                        db.session.commit()
                        
                        remaining_attempts = 5 - user.failed_login_attempts
                        if remaining_attempts > 0:
                            flash(f'Giriş başarısız. {remaining_attempts} deneme hakkınız kaldı.', 'danger')
                        else:
                            flash('Hesabınız 15 dakika süreyle kilitlendi.', 'danger')
                        
                        app.logger.warning(f"Failed login attempt - Email: {email}, Attempts: {user.failed_login_attempts}, IP: {client_ip}")
                else:
                    # Kullanıcı bulunamadı
                    app.logger.warning(f"Login attempt with non-existent email - Email: {email}, IP: {client_ip}")
                    flash('Giriş başarısız. Lütfen e-mail ve şifrenizi kontrol edin.', 'danger')
                    
            except Exception as e:
                db.session.rollback()
                app.logger.error(f"Login database error: {str(e)}")
                flash('Giriş sırasında bir hata oluştu. Lütfen daha sonra tekrar deneyiniz.', 'danger')
                return redirect(url_for('login'))
        else:
            for field, errors in form.errors.items():
                for error in errors:
                    flash(f'{field}: {error}', 'danger')

        return render_template('login.html', title='Giriş Yap', form=form)
        
    except Exception as e:
        db.session.rollback()
        app.logger.error(f"Login page error: {str(e)}")
        flash('Sayfa yüklenirken hata oluştu.', 'danger')
        return redirect(url_for('home'))




    
@app.route('/dashboard/change-password', methods=['GET', 'POST'])
@login_required
@limiter.limit("3 per minute", key_func=lambda: get_remote_address())
def change_password():
    """Kullanıcı - Şifre Değiştirme + IP Loglama"""
    try:
        form = ChangePasswordForm()
        
        if form.validate_on_submit():
            if not bcrypt.check_password_hash(current_user.password, form.current_password.data):
                flash('Mevcut şifreniz yanlış.', 'danger')
                app.logger.warning(f"Wrong current password - User: {current_user.id}, IP: {get_client_ip()}")
                return render_template('change_password.html', form=form)
            
            if bcrypt.check_password_hash(current_user.password, form.new_password.data):
                flash('Yeni şifreniz mevcut şifrenizle aynı olamaz.', 'warning')
                return render_template('change_password.html', form=form)
            
            try:
                current_user.password = bcrypt.generate_password_hash(form.new_password.data).decode('utf-8')
                current_user.password_changed_at = datetime.utcnow()
                
                # ✅ YENİ: Şifre değişikliği logla
                log_user_action(
                    user_id=current_user.id,
                    action_type=LogActionType.PASSWORD_CHANGE,
                    success=True,
                    details=None
                )
                
                db.session.commit()
                
                send_password_changed_notification(current_user)
                
                app.logger.info(f"Password changed - User: {current_user.id}, IP: {get_client_ip()}")
                
                flash('Şifreniz başarıyla değiştirildi!', 'success')
                return redirect(url_for('profile'))
                
            except Exception as e:
                db.session.rollback()
                app.logger.error(f"Password change error: {str(e)}")
                flash('Şifre değiştirilirken bir hata oluştu.', 'danger')
                return render_template('change_password.html', form=form)
        
        return render_template('change_password.html', form=form, title='Şifre Değiştir')
        
    except Exception as e:
        db.session.rollback()
        app.logger.error(f"Change password page error: {str(e)}")
        flash('Sayfa yüklenirken hata oluştu.', 'danger')
        return redirect(url_for('profile'))
    
    
def generate_password_reset_token(email):
    """E-posta için güvenli token oluştur"""
    s = URLSafeTimedSerializer(app.config['SECRET_KEY'])
    return s.dumps(email, salt='password-reset-salt')

def verify_password_reset_token(token, expiration=3600):
    """Token'ı doğrula ve e-postayı çıkar"""
    s = URLSafeTimedSerializer(app.config['SECRET_KEY'])
    try:
        email = s.loads(token, salt='password-reset-salt', max_age=expiration)
    except Exception:
        return None
    return email

# Email doğrulama token oluştur
def generate_email_verification_token(email):
    s = URLSafeTimedSerializer(app.config['SECRET_KEY'])
    return s.dumps(email, salt='email-verification-salt')

# Email doğrulama token kontrol
def verify_email_verification_token(token, expiration=86400):  # 24 saat
    s = URLSafeTimedSerializer(app.config['SECRET_KEY'])
    try:
        email = s.loads(token, salt='email-verification-salt', max_age=expiration)
        return email
    except (SignatureExpired, BadSignature):
        return None

# Email doğrulama maili gönder
def send_verification_email(user):
    token = generate_email_verification_token(user.email)
    user.email_verification_token = token
    user.email_verification_sent_at = datetime.utcnow()
    db.session.commit()
    
    verification_url = url_for('verify_email', token=token, _external=True)
    
    subject = "Email Adresinizi Doğrulayın - SF Eğitim"
    
    # Şablonu renderla
    html_body = render_template('emails/verification_email.html',
        user=user,
        verification_url=verification_url,
        contact_url=url_for('contact', _external=True),
        privacy_url=url_for('gizlilik', _external=True),
        kvkk_url=url_for('kvkk', _external=True)
    )
    
    try:
        msg = MailMessage(
            subject=subject,
            recipients=[user.email],
            html=html_body
        )
        t = threading.Thread(target=send_async_email, args=(msg,), daemon=True)
        t.start()
        app.logger.info(f"Doğrulama emaili kuyruğa alındı: {user.email}")
        return True
    except Exception as e:
        app.logger.error(f"Email gönderme hatası: {str(e)}")
        app.logger.warning(f"Doğrulama emaili gönderilemedi: {str(e)}")
        return False
    
    
def send_password_changed_notification(user):
    """Şifre değişiklik bildirimi gönder"""
    subject = "Şifreniz Değiştirildi - SF Eğitim"
    
    # Tarih ve IP bilgileri
    change_date = datetime.utcnow().strftime('%d.%m.%Y %H:%M')
    ip_address = get_client_ip() if request else 'Bilinmiyor'
    
    # Şablonu renderla
    html_body = render_template('emails/password_changed_notification.html',
        user=user,
        change_date=change_date,
        ip_address=ip_address,
        profile_url=url_for('profile', _external=True),
        contact_url=url_for('contact', _external=True),
        privacy_url=url_for('gizlilik', _external=True),
        terms_url=url_for('kullanim', _external=True)
    )
    
    try:
        msg = MailMessage(
            subject=subject,
            recipients=[user.email],
            html=html_body
        )
        t = threading.Thread(target=send_async_email, args=(msg,), daemon=True)
        t.start()
        app.logger.info(f"Şifre değişiklik bildirimi kuyruğa alındı: {user.email}")
    except Exception as e:
        app.logger.error(f"Şifre değişiklik bildirimi gönderilemedi: {str(e)}")
        app.logger.warning(f"Şifre değişiklik bildirimi başarısız: {user.email}")

# Email doğrulama route
@app.route('/verify-email/<token>')
def verify_email(token):
    email = verify_email_verification_token(token)
    
    if email is None:
        flash('Doğrulama linki geçersiz veya süresi dolmuş.', 'danger')
        return redirect(url_for('login'))
    
    user = User.query.filter_by(email=email).first()
    
    if user is None:
        flash('Kullanıcı bulunamadı.', 'danger')
        return redirect(url_for('login'))
    
    if user.email_verified:
        flash('Email adresiniz zaten doğrulanmış.', 'info')
        return redirect(url_for('login'))
    
    user.email_verified = True
    user.email_verification_token = None
    
    # ✅ YENİ: Email doğrulama logla
    log_user_action(
        user_id=user.id,
        action_type=LogActionType.EMAIL_VERIFY,
        success=True,
        details=f"IP: {get_client_ip()}"
    )
    
    db.session.commit()
    
    flash('Email adresiniz başarıyla doğrulandı! Şimdi giriş yapabilirsiniz.', 'success')
    app.logger.info(f"Email doğrulandı: {user.email}, IP: {get_client_ip()}")
    return redirect(url_for('login'))

# Doğrulama emaili yeniden gönder
@app.route('/resend-verification')
@login_required
def resend_verification():
    if current_user.email_verified:
        flash('Email adresiniz zaten doğrulanmış.', 'info')
        return redirect(url_for('dashboard'))
    
    # Son gönderimden 2 dakika geçmeli
    if current_user.email_verification_sent_at:
        time_diff = datetime.utcnow() - current_user.email_verification_sent_at
        if time_diff.total_seconds() < 120:
            remaining = 120 - int(time_diff.total_seconds())
            flash(f'Lütfen {remaining} saniye bekleyin.', 'warning')
            return redirect(url_for('dashboard'))
    
    if send_verification_email(current_user):
        flash('Doğrulama emaili tekrar gönderildi.', 'success')
    else:
        flash('Email gönderilemedi, lütfen daha sonra tekrar deneyin.', 'danger')
    
    return redirect(url_for('dashboard'))

@app.route('/reset_password', methods=['GET', 'POST'])
@limiter.limit("5 per minute", key_func=lambda: get_remote_address())
def reset_password_request():
    form = PasswordResetRequestForm()
    
    if request.method == 'POST':
        app.logger.debug(f"POST request to reset_password - data: {request.form}")
        
        if form.validate_on_submit():
            email = form.email.data
            user = User.query.filter_by(email=email).first()
            
            # ✅ GÜVENLİK: Email enumeration'ı önlemek için her durumda aynı mesaj
            if user:
                try:
                    token = generate_password_reset_token(user.email)
                    
                    user.password_reset_token = token
                    user.password_reset_token_created_at = datetime.utcnow()
                    
                    # ✅ YENİ: Şifre sıfırlama talebi logla
                    log_user_action(
                        user_id=user.id,
                        action_type=LogActionType.PASSWORD_RESET_REQUEST,
                        success=True,
                        details=f"IP: {get_client_ip()}"
                    )
                    
                    db.session.commit()
                    
                    reset_url = url_for('reset_password_token', token=token, _external=True)
                    
                    # Şifre sıfırlama emailini HTML template ile gönder
                    html_body = render_template('emails/reset_password_email.html',
                        user=user,
                        reset_url=reset_url,
                        contact_url=url_for('contact', _external=True),
                        privacy_url=url_for('gizlilik', _external=True),
                        terms_url=url_for('kullanim', _external=True)
                    )
                    
                    msg = MailMessage(
                        subject="Şifre Sıfırlama Talebi",
                        recipients=[user.email],
                        html=html_body
                    )
                    
                    t = threading.Thread(target=send_async_email, args=(msg,), daemon=True)
                    t.start()
                    app.logger.info(f"Şifre sıfırlama maili kuyruğa alındı: {user.email}")
                except Exception as e:
                    db.session.rollback()
                    app.logger.error(f"Mail gönderme hatası: {str(e)}")
            
            # ✅ Her durumda aynı mesaj (güvenlik için)
            flash('E-posta adresiniz kayıtlıysa, şifre sıfırlama linki gönderilecektir.', 'info')
            return redirect(url_for('login'))
        else:
            app.logger.error(f"Form doğrulama hatası: {form.errors}")
            for field, errors in form.errors.items():
                for error in errors:
                    flash(f"{field}: {error}", 'danger')
    
    return render_template('reset_password_request.html', form=form)


@app.route('/reset_password/<token>', methods=['GET', 'POST'])
@limiter.limit("10 per minute", key_func=lambda: get_remote_address())
def reset_password_token(token):
    """Şifre Sıfırlama - Token ile Yeni Şifre Belirleme + IP Loglama"""
    try:
        if current_user.is_authenticated:
            return redirect(url_for('dashboard'))
        
        try:
            email = verify_password_reset_token(token)
            app.logger.info(f"Token verified for email: {email}")
        except Exception as e:
            app.logger.error(f"Token verification error: {str(e)}")
            email = None
        
        if email is None:
            flash('Geçersiz veya süresi dolmuş şifre sıfırlama linki.', 'danger')
            return redirect(url_for('reset_password_request'))
        
        user = User.query.filter_by(email=email).first()
        
        if user is None:
            flash('Kullanıcı bulunamadı.', 'danger')
            return redirect(url_for('reset_password_request'))
        
        if user.password_reset_token is None or user.password_reset_token != token:
            flash('Bu şifre sıfırlama linki zaten kullanılmış veya geçersiz.', 'danger')
            return redirect(url_for('reset_password_request'))
        
        form = PasswordResetForm()
        
        if form.validate_on_submit():
            try:
                hashed_password = bcrypt.generate_password_hash(form.password.data).decode('utf-8')
                user.password = hashed_password
                
                user.password_reset_token = None
                user.password_reset_token_created_at = None
                user.password_changed_at = datetime.utcnow()
                
                # ✅ YENİ: Şifre sıfırlama tamamlandı logla
                log_user_action(
                    user_id=user.id,
                    action_type=LogActionType.PASSWORD_RESET_COMPLETE,
                    success=True,
                    details=f"IP: {get_client_ip()}"
                )
                
                db.session.commit()
                
                app.logger.info(f"Password reset successful for user: {user.id}, IP: {get_client_ip()}")
                
                try:
                    send_password_changed_notification(user)
                except Exception as e:
                    app.logger.warning(f"Password change notification failed: {str(e)}")
                
                flash('Şifreniz başarıyla güncellendi! Şimdi giriş yapabilirsiniz.', 'success')
                return redirect(url_for('login'))
                
            except Exception as e:
                db.session.rollback()
                app.logger.error(f"Password reset error: {str(e)}")
                flash('Şifre güncellenirken bir hata oluştu. Lütfen daha sonra tekrar deneyiniz.', 'danger')
        
        if form.errors:
            for field, errors in form.errors.items():
                for error in errors:
                    flash(f'{error}', 'danger')
                    app.logger.warning(f"Form validation error - {field}: {error}")
        
        return render_template('reset_password_form.html', form=form)
        
    except Exception as e:
        db.session.rollback()
        app.logger.error(f"Reset password token page error: {str(e)}")
        import traceback
        app.logger.error(traceback.format_exc())
        flash('Şifre sıfırlama işlemi başarısız. Lütfen daha sonra tekrar deneyiniz.', 'danger')
        return redirect(url_for('reset_password_request'))




@app.route('/complete_profile', methods=['GET', 'POST'])
@login_required
@limiter.limit("5 per minute", key_func=lambda: get_remote_address())
def complete_profile():
    """Kullanıcı - Profil Tamamlama - Güvenli"""
    try:
        # ✅ Profil zaten tamamlanmış mı kontrolü
        if current_user.profile_completed:
            flash('Profiliniz zaten tamamlanmış.', 'info')
            return redirect(url_for('dashboard'))
        
        form = CompleteProfileForm()
        special_provinces = {}
        school_type_map = {}

        # ✅ Form seçeneklerini Türkçe sıralı ve güvenli şekilde yükle
        try:
            provinces = _get_sorted_provinces()
            form.province.choices = [(0, 'İl Seçiniz')] + [(p.id, p.name) for p in provinces]
            for p in provinces:
                pname = (p.name or '').strip()
                if p.code == 82 or pname == 'Açıköğretim':
                    special_provinces['acikogretim'] = p.id
                elif p.code == 83 or pname == 'Yurtdışı':
                    special_provinces['yurtdisi'] = p.id
        except Exception as e:
            app.logger.error(f"Province options loading error: {str(e)}")
            form.province.choices = [(0, 'İl Seçiniz')]
        
        try:
            school_types = SchoolType.query.filter(SchoolType.name != 'İlkokul').order_by(SchoolType.name).all()
            form.school_type.choices = [(0, 'Okul Türü Seçiniz')] + [(s.id, s.name) for s in school_types]
            for st in school_types:
                st_lower = _tr_lower(st.name)
                if st_lower == 'ortaokul':
                    school_type_map['ortaokul'] = st.id
                elif st_lower == 'lise':
                    school_type_map['lise'] = st.id
        except Exception as e:
            app.logger.error(f"School type options loading error: {str(e)}")
            form.school_type.choices = [(0, 'Okul Türü Seçiniz')]
        
        form.district.choices = [(0, 'İlçe Seçiniz')]
        form.school.choices = [(0, 'Okul Seçiniz')]

        no_school = request.form.get('no_school') == '1' if request.method == 'POST' else False
        resolved_school_type = None

        if request.method == 'POST':
            # ✅ POST isteğinde seçili değerlere göre choices'ları Türkçe sıralı güncelle
            province_id = SecurityService.sanitize_input(str(form.province.data), 10) if form.province.data else None
            district_id = SecurityService.sanitize_input(str(form.district.data), 10) if form.district.data else None
            school_type_id = SecurityService.sanitize_input(str(form.school_type.data), 10) if form.school_type.data else None
            resolved_school_type = _resolve_school_type_for_class(form.class_no.data)

            # ✅ İl seçimi güvenli kontrolü
            if province_id and province_id.isdigit() and int(province_id) > 0:
                try:
                    districts = District.query.filter_by(province_id=int(province_id)).all()
                    districts.sort(key=lambda d: _turkish_sort_key(d.name))
                    form.district.choices = [(0, 'İlçe Seçiniz')] + [(d.id, d.name) for d in districts]
                except Exception as e:
                    app.logger.error(f"District options loading error: {str(e)}")
                    form.district.choices = [(0, 'İlçe Seçiniz')]

            target_school_type_id = (
                resolved_school_type.id if resolved_school_type
                else (int(school_type_id) if school_type_id and school_type_id.isdigit() and int(school_type_id) > 0 else None)
            )

            # ✅ İlçe ve okul türü seçimi güvenli kontrolü
            if district_id and district_id.isdigit() and int(district_id) > 0 and target_school_type_id:
                try:
                    schools = School.query.filter_by(
                        district_id=int(district_id),
                        school_type_id=target_school_type_id
                    ).all()
                    schools.sort(key=lambda s: _turkish_sort_key(s.name))
                    form.school.choices = [(0, 'Okul Seçiniz')] + [(s.id, s.name) for s in schools]
                except Exception as e:
                    app.logger.error(f"School options loading error: {str(e)}")
                    form.school.choices = [(0, 'Okul Seçiniz')]
            elif district_id and district_id.isdigit() and int(district_id) > 0:
                try:
                    schools = School.query.filter_by(district_id=int(district_id)).all()
                    schools.sort(key=lambda s: _turkish_sort_key(s.name))
                    form.school.choices = [(0, 'Okul Seçiniz')] + [(s.id, s.name) for s in schools]
                except Exception as e:
                    app.logger.error(f"School options loading error: {str(e)}")
                    form.school.choices = [(0, 'Okul Seçiniz')]

        if form.validate_on_submit():
            try:
                # ✅ Input sanitization
                first_name = SecurityService.sanitize_input(form.first_name.data, 50)
                last_name = SecurityService.sanitize_input(form.last_name.data, 50)
                class_no = SecurityService.sanitize_input(form.class_no.data, 10) if form.class_no.data else None
                class_name = SecurityService.sanitize_input(form.class_name.data, 10) if form.class_name.data else None
                school_id = form.school.data or 0
                province_val = form.province.data or 0
                district_val = form.district.data or 0
                is_mezun = (class_no == 'Mezun')
                validation_error = None

                import re
                name_pattern = r'^[a-zA-ZçğıöşüÇĞIİÖŞÜ\s]+$'
                allowed_classes = ['5', '6', '7', '8', '9', '10', '11', '12', 'Mezun']

                if not first_name or not last_name:
                    validation_error = 'Ad ve soyad alanları zorunludur.'
                elif len(first_name) < 2 or len(first_name) > 50:
                    validation_error = 'Ad 2-50 karakter arasında olmalıdır.'
                elif len(last_name) < 2 or len(last_name) > 50:
                    validation_error = 'Soyad 2-50 karakter arasında olmalıdır.'
                elif not re.match(name_pattern, first_name):
                    validation_error = 'Ad sadece harf ve boşluk içerebilir.'
                elif not re.match(name_pattern, last_name):
                    validation_error = 'Soyad sadece harf ve boşluk içerebilir.'
                elif not class_no or class_no not in allowed_classes:
                    validation_error = 'Lütfen geçerli bir sınıf seçiniz.'
                elif class_name and not is_mezun and (len(class_name) < 1 or len(class_name) > 10):
                    validation_error = 'Sınıf şubesi 1-10 karakter arasında olmalıdır.'

                if not validation_error:
                    if is_mezun:
                        school_id = None
                        class_name = None
                    elif no_school:
                        school_id = None
                    else:
                        if not school_id or school_id <= 0:
                            validation_error = 'Lütfen bir okul seçiniz veya "Okulum listede yok" seçeneğini işaretleyiniz.'
                        else:
                            school_check = School.query.get(school_id)
                            if not school_check:
                                validation_error = 'Seçilen okul bulunamadı.'
                            elif resolved_school_type and school_check.school_type_id != resolved_school_type.id:
                                validation_error = 'Seçilen okul, seçtiğiniz sınıf düzeyiyle (Ortaokul/Lise) uyuşmuyor.'
                            elif district_val <= 0 or school_check.district_id != district_val:
                                validation_error = 'Seçilen okul, seçtiğiniz ilçeye ait değil.'
                            elif province_val <= 0 or school_check.district.province_id != province_val:
                                validation_error = 'Seçilen okul, seçtiğiniz ile ait değil.'

                if validation_error:
                    flash(validation_error, 'warning')
                    return render_template('complete_profile.html',
                                         form=form,
                                         title='Profil Tamamla',
                                         school_type_map=school_type_map,
                                         special_provinces=special_provinces,
                                         no_school=no_school)

                # ✅ Güvenli profil güncelleme
                old_data = {
                    'first_name': current_user.first_name,
                    'last_name': current_user.last_name,
                    'school_id': current_user.school_id,
                    'profile_completed': current_user.profile_completed
                }
                
                current_user.first_name = _tr_title(first_name)
                current_user.last_name = _tr_title(last_name)
                current_user.class_no = class_no
                current_user.class_name = class_name.upper() if class_name else None
                current_user.school_id = school_id
                current_user.profile_completed = True
                current_user.profile_completed_date = datetime.utcnow()

                db.session.commit()
                
                # Sınıf eşleşme ve ilerleme önbelleğini temizle
                try:
                    cache.delete(f"sinif_match_{current_user.id}")
                    invalidate_user_progress_cache(current_user.id)
                except Exception:
                    pass
                
                # ✅ Güvenli log yazma
                changes = []
                for key, old_value in old_data.items():
                    new_value = getattr(current_user, key)
                    if old_value != new_value:
                        changes.append(key)
                
                app.logger.info(f"User {current_user.id} completed profile - Changed fields: {changes}, School: {school_id}")
                
                flash('🎉 Profiliniz başarıyla tamamlandı! Artık yarışmaya katılabilirsiniz.', 'success')
                return redirect(url_for('dashboard'))

            except Exception as e:
                db.session.rollback()
                app.logger.error(f"Profile completion error: {str(e)}")
                app.logger.error(traceback.format_exc())
                flash('Profil tamamlanırken bir hata oluştu. Lütfen daha sonra tekrar deneyiniz.', 'danger')
        elif request.method == 'POST':
            # ✅ Form validation hataları — redirect etmeden kullanıcı seçimlerini koru
            for field, errors in form.errors.items():
                field_obj = getattr(form, field, None)
                label = field_obj.label.text if field_obj else field
                for error in errors:
                    flash(f'{label}: {error}', 'danger')

        return render_template('complete_profile.html', 
                             form=form, 
                             title='Profil Tamamla',
                             school_type_map=school_type_map,
                             special_provinces=special_provinces,
                             no_school=no_school)
                             
    except Exception as e:
        db.session.rollback()
        app.logger.error(f"Complete profile page error: {str(e)}")
        app.logger.error(traceback.format_exc())
        flash('Sayfa yüklenirken hata oluştu.', 'danger')
        return redirect(url_for('dashboard'))
    




    
    
@app.route("/dashboard/profile", methods=['GET', 'POST'])
@login_required
def profile():
    form = ProfileUpdateForm()

    current_school = School.query.get(current_user.school_id) if current_user.school_id else None
    special_provinces = {}
    school_type_map = {}

    provinces = _get_sorted_provinces()
    form.province.choices = [(0, 'İl Seçiniz')] + [(p.id, p.name) for p in provinces]
    for p in provinces:
        pname = (p.name or '').strip()
        if p.code == 82 or pname == 'Açıköğretim':
            special_provinces['acikogretim'] = p.id
        elif p.code == 83 or pname == 'Yurtdışı':
            special_provinces['yurtdisi'] = p.id

    st_list = SchoolType.query.filter(SchoolType.name != 'İlkokul').order_by(SchoolType.name).all()
    form.school_type.choices = [(0, 'Okul Türü Seçiniz')] + [(st.id, st.name) for st in st_list]
    for st in st_list:
        st_lower = _tr_lower(st.name)
        if st_lower == 'ortaokul':
            school_type_map['ortaokul'] = st.id
        elif st_lower == 'lise':
            school_type_map['lise'] = st.id

    no_school = (
        request.form.get('no_school') == '1'
        if request.method == 'POST'
        else (current_user.school_id is None and current_user.class_no != 'Mezun')
    )
    resolved_school_type = None

    if request.method == 'POST':
        province_id = SecurityService.sanitize_input(str(form.province.data), 10) if form.province.data else None
        district_id = SecurityService.sanitize_input(str(form.district.data), 10) if form.district.data else None
        school_type_id = SecurityService.sanitize_input(str(form.school_type.data), 10) if form.school_type.data else None
        resolved_school_type = _resolve_school_type_for_class(form.class_no.data)

        if province_id and province_id.isdigit() and int(province_id) > 0:
            districts = District.query.filter_by(province_id=int(province_id)).all()
            districts.sort(key=lambda d: _turkish_sort_key(d.name))
            form.district.choices = [(0, 'İlçe Seçiniz')] + [(d.id, d.name) for d in districts]
        else:
            form.district.choices = [(0, 'İlçe Seçiniz')]

        target_school_type_id = (
            resolved_school_type.id if resolved_school_type
            else (int(school_type_id) if school_type_id and school_type_id.isdigit() and int(school_type_id) > 0 else None)
        )

        if district_id and district_id.isdigit() and int(district_id) > 0 and target_school_type_id:
            schools = School.query.filter_by(
                district_id=int(district_id),
                school_type_id=target_school_type_id
            ).all()
            schools.sort(key=lambda s: _turkish_sort_key(s.name))
            form.school.choices = [(0, 'Okul Seçiniz')] + [(s.id, s.name) for s in schools]
        elif district_id and district_id.isdigit() and int(district_id) > 0:
            schools = School.query.filter_by(district_id=int(district_id)).all()
            schools.sort(key=lambda s: _turkish_sort_key(s.name))
            form.school.choices = [(0, 'Okul Seçiniz')] + [(s.id, s.name) for s in schools]
        else:
            form.school.choices = [(0, 'Okul Seçiniz')]

    elif current_school:
        districts = District.query.filter_by(province_id=current_school.district.province_id).all()
        districts.sort(key=lambda d: _turkish_sort_key(d.name))
        form.district.choices = [(0, 'İlçe Seçiniz')] + [(d.id, d.name) for d in districts]
        target_st_id = (
            _resolve_school_type_for_class(current_user.class_no).id
            if _resolve_school_type_for_class(current_user.class_no)
            else current_school.school_type_id
        )
        schools = School.query.filter_by(
            district_id=current_school.district_id,
            school_type_id=target_st_id
        ).all()
        schools.sort(key=lambda s: _turkish_sort_key(s.name))
        form.school.choices = [(0, 'Okul Seçiniz')] + [(s.id, s.name) for s in schools]
    else:
        form.district.choices = [(0, 'İlçe Seçiniz')]
        form.school.choices = [(0, 'Okul Seçiniz')]

    if form.validate_on_submit():
        try:
            first_name = SecurityService.sanitize_input(form.first_name.data, 50)
            last_name = SecurityService.sanitize_input(form.last_name.data, 50)
            new_email = SecurityService.sanitize_input((form.email.data or '').lower().strip(), 100)
            phone = SecurityService.sanitize_input(form.phone.data, 15) if form.phone.data else None
            class_no = SecurityService.sanitize_input(form.class_no.data, 10) if form.class_no.data else None
            class_name = SecurityService.sanitize_input(form.class_name.data, 10) if form.class_name.data else None
            school_id = form.school.data or 0
            province_val = form.province.data or 0
            district_val = form.district.data or 0
            is_mezun = (class_no == 'Mezun')
            validation_error = None

            name_pattern = r'^[a-zA-ZçğıöşüÇĞIİÖŞÜ\s]+$'
            allowed_classes = ['5', '6', '7', '8', '9', '10', '11', '12', 'Mezun']

            if not first_name or not last_name:
                validation_error = 'Ad ve soyad alanları zorunludur.'
            elif len(first_name) < 2 or len(first_name) > 50:
                validation_error = 'Ad 2-50 karakter arasında olmalıdır.'
            elif len(last_name) < 2 or len(last_name) > 50:
                validation_error = 'Soyad 2-50 karakter arasında olmalıdır.'
            elif not re.match(name_pattern, first_name):
                validation_error = 'Ad sadece harf ve boşluk içerebilir.'
            elif not re.match(name_pattern, last_name):
                validation_error = 'Soyad sadece harf ve boşluk içerebilir.'
            elif not new_email:
                validation_error = 'E-posta adresi zorunludur.'
            elif new_email != current_user.email and User.query.filter(
                User.email == new_email, User.id != current_user.id
            ).first():
                validation_error = 'Bu e-posta adresi başka bir hesap tarafından kullanılıyor.'
            elif not class_no or class_no not in allowed_classes:
                validation_error = 'Lütfen geçerli bir sınıf seçiniz.'
            elif class_name and not is_mezun and (len(class_name) < 1 or len(class_name) > 10):
                validation_error = 'Sınıf şubesi 1-10 karakter arasında olmalıdır.'

            if not validation_error:
                if is_mezun:
                    school_id = None
                    class_name = None
                elif no_school:
                    school_id = None
                else:
                    if not school_id or school_id <= 0:
                        validation_error = 'Lütfen bir okul seçiniz veya "Okulum listede yok" seçeneğini işaretleyiniz.'
                    else:
                        school_check = School.query.get(school_id)
                        if not school_check:
                            validation_error = 'Seçilen okul bulunamadı.'
                        elif resolved_school_type and school_check.school_type_id != resolved_school_type.id:
                            validation_error = 'Seçilen okul, seçtiğin sınıf düzeyiyle (Ortaokul/Lise) uyuşmuyor.'
                        elif district_val <= 0 or school_check.district_id != district_val:
                            validation_error = 'Seçilen okul, seçtiğin ilçeye ait değil.'
                        elif province_val <= 0 or school_check.district.province_id != province_val:
                            validation_error = 'Seçilen okul, seçtiğin ile ait değil.'

            if validation_error:
                flash(validation_error, 'warning')
            else:
                email_changed = (new_email != current_user.email)
                current_user.first_name = _tr_title(first_name)
                current_user.last_name = _tr_title(last_name)
                if email_changed:
                    current_user.email = new_email
                    current_user.email_verified = False
                current_user.phone = phone
                current_user.school_id = school_id
                current_user.class_no = class_no
                current_user.class_name = class_name.upper() if class_name else None

                if not current_user.profile_completed:
                    current_user.profile_completed = True
                    current_user.profile_completed_date = datetime.utcnow()

                db.session.commit()

                try:
                    cache.delete(f"sinif_match_{current_user.id}")
                    invalidate_user_progress_cache(current_user.id)
                except Exception:
                    pass

                if email_changed:
                    try:
                        send_verification_email(current_user)
                        flash('Profilin güncellendi! Yeni e-posta adresine doğrulama bağlantısı gönderildi.', 'info')
                    except Exception:
                        flash('Profilin güncellendi! E-posta değiştiği için yeni adresini doğrulamayı unutma.', 'warning')
                else:
                    flash('Profilin başarıyla güncellendi!', 'success')
                return redirect(url_for('dashboard'))

        except Exception as e:
            db.session.rollback()
            app.logger.error(f"Profil güncelleme hatası: {str(e)}")
            flash('Profil güncellenirken bir hata oluştu!', 'danger')

    elif request.method == 'POST':
        for field, errors in form.errors.items():
            field_obj = getattr(form, field, None)
            label = field_obj.label.text if field_obj else field
            for error in errors:
                flash(f'{label}: {error}', 'danger')

    elif request.method == 'GET':
        form.first_name.data = current_user.first_name
        form.last_name.data = current_user.last_name
        form.email.data = current_user.email
        form.phone.data = current_user.phone

        if current_school:
            form.province.data = current_school.district.province_id
            form.district.data = current_school.district_id
            form.school_type.data = current_school.school_type_id
            form.school.data = current_user.school_id
        else:
            form.province.data = 0
            form.district.data = 0
            form.school_type.data = 0
            form.school.data = 0

        form.class_no.data = current_user.class_no
        form.class_name.data = current_user.class_name

    # Leaderboard verilerini hesapla
    leaderboard_service = LeaderboardService()
    leaderboard = leaderboard_service.get_student_leaderboard_data(current_user.id)
    if not leaderboard or not isinstance(leaderboard, dict):
        leaderboard = {}
    if not leaderboard.get('general'):
        leaderboard['general'] = {'my_rank': None, 'my_points': 0, 'top_students': []}
    if not isinstance(leaderboard.get('weekly'), dict):
        leaderboard['weekly'] = {}
    if not isinstance(leaderboard['weekly'].get('general'), dict):
        leaderboard['weekly']['general'] = {'my_rank': '?'}

    return render_template('profile.html',
                         title='Profil',
                         form=form,
                         leaderboard=leaderboard,
                         school_type_map=school_type_map,
                         special_provinces=special_provinces,
                         no_school=no_school)
    
    
    
_DASHBOARD_ENDPOINTS = {
    'dashboard', 'istatistikler', 'profile', 'change_password',
    'guclendirme_merkezi', 'ilerleme_patikasi'
}


@app.context_processor
def inject_common_values():
    if not current_user.is_authenticated or request.endpoint not in _DASHBOARD_ENDPOINTS:
        return {}
    try:
        from sqlalchemy import case
        first_name = current_user.first_name or ""
        last_name = current_user.last_name or ""
        kullanici_adi = f"{first_name} {last_name}".strip() or current_user.username or "Kullanıcı"

        now = datetime.utcnow()
        today_start = datetime.combine(now.date(), datetime.min.time())
        week_start = now - timedelta(days=7)
        month_start = now - timedelta(days=30)

        pts_row = db.session.query(
            func.coalesce(func.sum(case((UserProgress.tarih >= today_start, UserProgress.puan), else_=0)), 0).label('daily'),
            func.coalesce(func.sum(case((UserProgress.tarih >= week_start, UserProgress.puan), else_=0)), 0).label('weekly'),
            func.coalesce(func.sum(case((UserProgress.tarih >= month_start, UserProgress.puan), else_=0)), 0).label('monthly'),
            func.coalesce(func.sum(UserProgress.puan), 0).label('total'),
        ).filter(
            UserProgress.user_id == current_user.id,
            UserProgress.puan.isnot(None)
        ).first()

        genel_istatistikler = None
        stats_cache_key = f"user_common_stats_v1:{current_user.id}"
        if cache:
            try:
                genel_istatistikler = cache.get(stats_cache_key)
            except Exception:
                genel_istatistikler = None
        if genel_istatistikler is None:
            stats_service = StatisticsService(current_user.id)
            genel_istatistikler = stats_service.get_time_based_stats() or {}
            if cache:
                try:
                    cache.set(stats_cache_key, genel_istatistikler, timeout=60)
                except Exception:
                    pass

        return {
            'kullanici_adi': kullanici_adi,
            'daily_points': int(pts_row.daily or 0) if pts_row else 0,
            'weekly_points': int(pts_row.weekly or 0) if pts_row else 0,
            'monthly_points': int(pts_row.monthly or 0) if pts_row else 0,
            'total_points': int(pts_row.total or 0) if pts_row else 0,
            'genel_istatistikler': genel_istatistikler,
        }
    except Exception as e:
        app.logger.error(f"Context processor hatası: {str(e)}")
        return {
            'kullanici_adi': getattr(current_user, 'username', 'Kullanıcı'),
            'daily_points': 0,
            'weekly_points': 0,
            'monthly_points': 0,
            'total_points': 0,
            'genel_istatistikler': {},
        }





@app.route('/<int:sinif_id>')
def redirect_sinif(sinif_id):
    sinif = Sinif.query.get_or_404(sinif_id)
    return redirect(url_for('sinif', slug=sinif.slug), code=301)

@app.route('/<int:sinif_id>/<int:ders_id>')
def legacy_ders_redirect(sinif_id, ders_id):
    sinif = Sinif.query.get_or_404(sinif_id)
    ders = Ders.query.filter_by(id=ders_id, sinif_id=sinif_id).first_or_404()
    return redirect(url_for('ders', sinif_slug=sinif.slug, ders_slug=ders.slug), code=301)  

@app.route('/ders_notu_filtre/<int:sinif_id>/<int:ders_id>')
def redirect_ders_notu_filtre(sinif_id, ders_id):
    sinif = Sinif.query.get_or_404(sinif_id)
    ders = Ders.query.filter_by(id=ders_id, sinif_id=sinif_id).first_or_404()
    return redirect(url_for('ders_notu_filtre', sinif_slug=sinif.slug, ders_slug=ders.slug), code=301)

@app.route('/<int:sinif_id>/<int:ders_id>/<int:unite_id>')
def legacy_unite_redirect(sinif_id, ders_id, unite_id):
    sinif = Sinif.query.get_or_404(sinif_id)
    ders = Ders.query.filter_by(id=ders_id, sinif_id=sinif_id).first_or_404()
    return redirect(url_for('ders', sinif_slug=sinif.slug, ders_slug=ders.slug), code=301)

@app.route('/<int:sinif_id>/<int:ders_id>/<int:unite_id>/<int:icerik_id>')
def legacy_icerik_redirect(sinif_id, ders_id, unite_id, icerik_id):
    sinif = Sinif.query.get_or_404(sinif_id)
    ders = Ders.query.filter_by(id=ders_id, sinif_id=sinif_id).first_or_404()
    unite = Unite.query.filter_by(id=unite_id, ders_id=ders_id).first_or_404()
    icerik = Icerik.query.filter_by(id=icerik_id, unite_id=unite_id).first_or_404()
    return redirect(url_for('icerik', sinif_slug=sinif.slug, ders_slug=ders.slug, unite_slug=unite.slug, icerik_slug=icerik.slug), code=301)





def get_recent_courses_optimized(user_id, limit=3):
    """
    Tekilleştirilmiş UserProgress yapısına uygun şekilde:
    - Son görüntülenen dersleri
    - Her ders için okunan içerik sayısını (her içerik için sadece bir kez okundu sayılır)
    - Toplam içerik sayısını
    - Son görüntülenme tarihini
    döndürür.
    """
    try:
        # 1. Kullanıcının okuduğu içeriklerin ID'lerini tekilleştir
        okunan_icerik_ids = set(
            row[0] for row in db.session.query(UserProgress.icerik_id)
            .filter(
                UserProgress.user_id == user_id,
                UserProgress.activity_type == ActivityType.CONTENT_READING,
                UserProgress.okundu.is_(True)
            ).distinct()
        )

        # 2. Son görüntülenen içeriklerin derslerini bul (en son görüntüleme tarihine göre)
        recent_progress = (
            db.session.query(
                UserProgress.icerik_id,
                func.max(UserProgress.tarih).label('son_gorulme')
            )
            .filter(
                UserProgress.user_id == user_id,
                UserProgress.activity_type == ActivityType.CONTENT_VIEWED
            )
            .group_by(UserProgress.icerik_id)
            .order_by(func.max(UserProgress.tarih).desc())
            .limit(30)  # Son 30 içerik üzerinden dersleri bul
            .all()
        )

        if not recent_progress:
            return []

        # 3. icerik → ders eşlemesini TEK JOIN sorgusunda çek (N+1 yerine 1 sorgu)
        recent_icerik_ids = [row[0] for row in recent_progress]
        icerik_date_map = {row[0]: row[1] for row in recent_progress}
        icerik_to_ders_id = dict(
            db.session.query(Icerik.id, Ders.id)
            .join(Unite, Icerik.unite_id == Unite.id)
            .join(Ders, Unite.ders_id == Ders.id)
            .filter(Icerik.id.in_(recent_icerik_ids))
            .all()
        )

        # İzleme sırasını koru, dersleri tekilleştir
        ders_ids_ordered = []
        ders_ids_seen = set()
        for icerik_id in recent_icerik_ids:
            ders_id = icerik_to_ders_id.get(icerik_id)
            if ders_id and ders_id not in ders_ids_seen:
                ders_ids_ordered.append((ders_id, icerik_date_map[icerik_id]))
                ders_ids_seen.add(ders_id)
            if len(ders_ids_seen) >= limit:
                break

        if not ders_ids_ordered:
            return []

        top_ders_ids = [d[0] for d in ders_ids_ordered]
        ders_objects = {
            d.id: d for d in
            Ders.query.filter(Ders.id.in_(top_ders_ids))
            .options(joinedload(Ders.sinif))
            .all()
        }

        # 4. Toplam içerik sayısını TEK sorguda hesapla
        total_counts = dict(
            db.session.query(Ders.id, func.count(Icerik.id))
            .join(Unite, Unite.ders_id == Ders.id)
            .join(Icerik, Icerik.unite_id == Unite.id)
            .filter(Ders.id.in_(top_ders_ids))
            .group_by(Ders.id)
            .all()
        )

        # 5. Okunan içerik sayısını TEK sorguda hesapla
        if okunan_icerik_ids:
            read_counts_per_ders = dict(
                db.session.query(Ders.id, func.count(func.distinct(Icerik.id)))
                .join(Unite, Unite.ders_id == Ders.id)
                .join(Icerik, Icerik.unite_id == Unite.id)
                .filter(
                    Ders.id.in_(top_ders_ids),
                    Icerik.id.in_(okunan_icerik_ids)
                )
                .group_by(Ders.id)
                .all()
            )
        else:
            read_counts_per_ders = {}

        # 6. Sonucu derle
        course_progress = []
        for ders_id, son_gorulme in ders_ids_ordered:
            ders = ders_objects.get(ders_id)
            if not ders:
                continue
            total = total_counts.get(ders_id, 1) or 1
            read = read_counts_per_ders.get(ders_id, 0)
            course_progress.append({
                'ders_id': ders.id,
                'ders_adi': ders.ders_adi,
                'sinif': ders.sinif.sinif if ders.sinif else '',
                'sinif_slug': ders.sinif.slug if ders.sinif else '',
                'ders_slug': ders.slug,
                'son_gorulme': son_gorulme,
                'progress': int(read / total * 100),
                'total_contents': int(total),
                'read_contents': int(read)
            })

        return course_progress

    except Exception as e:
        app.logger.error(f"get_recent_courses_optimized error: {str(e)}")
        app.logger.error(traceback.format_exc())
        return []



    
    
@app.route("/dashboard")
@login_required
def dashboard():
    try:
        # Admin ise boş veri döndür
        if current_user.role == 'admin':
            return render_template(
                'dashboard.html',
                siniflar=[],
                sinif=None,
                dersler=[],
                uniteler=[],
                active_icerik_id=None,
                streak_days=0,
                daily_solved=0,
                last_progress=None,
                recent_contents=[],
                today_wrong_questions=[],
                daily_stats={},
                course_progress=[],
                momentum={},
                weak_topics=[],
                pinned_announcements=[],
                recent_announcements=[],
                is_admin=True
            )

        today = datetime.utcnow().date()
        stats_service = StatisticsService(current_user.id)
        student_stats = StudentStatisticsService(current_user.id)
        siniflar = Sinif.query.all()

        # Kullanıcının sınıfı (StudentStatisticsService eşleştirmesi + fallback)
        sinif = student_stats._find_matching_sinif_cached()
        if not sinif and current_user.class_no:
            sinif = Sinif.query.filter_by(sinif=current_user.class_no).first()

        dersler = Ders.query.filter_by(sinif_id=sinif.id).all() if sinif else []
        ders = dersler[0] if dersler else None

        # Sidebar için ünite ve içerik verileri (N+1 yerine 3 sorgu)
        uniteler_with_icerikler = []
        if ders:
            uniteler = Unite.query.filter_by(ders_id=ders.id).order_by(Unite.id.asc()).all()
            if uniteler:
                unite_ids = [u.id for u in uniteler]
                all_icerikler = (
                    Icerik.query
                    .filter(Icerik.unite_id.in_(unite_ids))
                    .order_by(Icerik.id.asc())
                    .all()
                )
                all_icerik_ids = [ic.id for ic in all_icerikler]
                okundu_ids = set(
                    row[0] for row in db.session.query(UserProgress.icerik_id)
                    .filter(
                        UserProgress.user_id == current_user.id,
                        UserProgress.icerik_id.in_(all_icerik_ids),
                        UserProgress.okundu.is_(True)
                    ).distinct()
                ) if all_icerik_ids else set()
                icerikler_by_unite = {}
                for ic in all_icerikler:
                    icerikler_by_unite.setdefault(ic.unite_id, []).append(ic)
                for unite in uniteler:
                    uniteler_with_icerikler.append({
                        'unite': unite.unite,
                        'id': unite.id,
                        'unite_slug': unite.slug,
                        'icerikler': [
                            {
                                'id': ic.id,
                                'baslik': ic.baslik,
                                'okundu': ic.id in okundu_ids,
                                'unite_slug': unite.slug
                            }
                            for ic in icerikler_by_unite.get(unite.id, [])
                        ]
                    })

        # ✅ YENİ: Bugünkü istatistikler (genişletilmiş)
        today_stats = db.session.query(
            func.sum(UserProgress.dogru_sayisi).label('total_dogru'),
            func.sum(UserProgress.yanlis_sayisi).label('total_yanlis'),
            func.sum(UserProgress.bos_sayisi).label('total_bos'),
            func.sum(UserProgress.puan).label('total_puan')
        ).filter(
            UserProgress.user_id == current_user.id,
            func.date(UserProgress.tarih) == today,
            UserProgress.activity_type == ActivityType.QUESTION_SOLVING
        ).first()

        # ✅ DÜZELTİLDİ: Tutarlı hesaplama (Doğru + Yanlış + Boş = Toplam)
        total_dogru = today_stats.total_dogru or 0
        total_yanlis = today_stats.total_yanlis or 0
        total_bos = today_stats.total_bos or 0
        total_questions = total_dogru + total_yanlis + total_bos

        # ✅ YENİ: Benzersiz soru sayısı (aynı soruyu birden fazla çözdüyse tek sayar)
        unique_questions_solved = db.session.query(
            func.count(func.distinct(UserProgress.soru_id))
        ).filter(
            UserProgress.user_id == current_user.id,
            func.date(UserProgress.tarih) == today,
            UserProgress.activity_type == ActivityType.QUESTION_SOLVING,
            UserProgress.soru_id.isnot(None)
        ).scalar() or 0

        # Bugünkü Net hesabı (Ortaokul/LGS: 3Y=1D, Lise/YKS: 4Y=1D)
        class_str = str(current_user.class_no or '').strip().upper()
        if class_str in ('5', '6', '7', '8', 'LGS') or 'LGS' in class_str or class_str.startswith(('5.', '6.', '7.', '8.')):
            net_penalty = 3.0
            net_rule = 'LGS (3Y = 1D)'
        else:
            net_penalty = 4.0
            net_rule = 'YKS (4Y = 1D)'
        today_net = round(total_dogru - (total_yanlis / net_penalty), 2) if (total_dogru or total_yanlis) else 0

        daily_stats = {
            'total_questions': total_questions,      # Toplam çözüm denemesi (tekrar dahil)
            'unique_questions': unique_questions_solved,  # Benzersiz soru sayısı
            'total_correct': total_dogru,
            'total_wrong': total_yanlis,
            'total_empty': total_bos,
            'success_rate': int((total_dogru / total_questions * 100) if total_questions else 0),
            'net': today_net,
            'net_rule': net_rule
        }

        # İvme & Süreklilik (Momentum) özeti
        daily_goal = 20
        try:
            ach = student_stats.get_achievement_summary() or {}
        except Exception as e:
            app.logger.error(f"Dashboard momentum summary error: {str(e)}")
            ach = {}
        momentum = {
            'streak': ach.get('streak', 0),
            'weekly_increase': ach.get('weekly_increase', 0),
            'overall_success_rate': ach.get('overall_success_rate', 0),
            'total_questions': ach.get('total_questions', 0),
            'total_points': ach.get('total_points', 0),
            'daily_goal': daily_goal,
            'daily_goal_percent': min(100, int((unique_questions_solved / daily_goal) * 100)) if daily_goal else 0,
        }

        # Öncelikli Tekrar — Zayıf Konular (en az 3 soru çözülmüş ve başarı < %70 olan ilk 3 ünite)
        weak_topics = []
        try:
            topic_rows = (
                db.session.query(
                    Unite.id.label('unite_id'),
                    Unite.unite.label('unite_adi'),
                    Ders.ders_adi.label('ders_adi'),
                    Ders.slug.label('ders_slug'),
                    Sinif.slug.label('sinif_slug'),
                    func.sum(UserProgress.dogru_sayisi).label('dogru'),
                    func.sum(UserProgress.yanlis_sayisi).label('yanlis'),
                    func.sum(UserProgress.bos_sayisi).label('bos')
                )
                .join(Soru, UserProgress.soru_id == Soru.id)
                .join(Icerik, Soru.icerik_id == Icerik.id)
                .join(Unite, Icerik.unite_id == Unite.id)
                .join(Ders, Unite.ders_id == Ders.id)
                .join(Sinif, Ders.sinif_id == Sinif.id)
                .filter(
                    UserProgress.user_id == current_user.id,
                    UserProgress.activity_type == ActivityType.QUESTION_SOLVING,
                    UserProgress.soru_id.isnot(None)
                )
                .group_by(Unite.id, Unite.unite, Ders.ders_adi, Ders.slug, Sinif.slug)
                .all()
            )
            candidates = []
            for r in topic_rows:
                d = int(r.dogru or 0)
                y = int(r.yanlis or 0)
                b = int(r.bos or 0)
                total_q = d + y + b
                if total_q >= 3:
                    rate = int(round((d / total_q) * 100))
                    if rate < 70:
                        candidates.append({
                            'unite_id': r.unite_id,
                            'unite_adi': r.unite_adi,
                            'ders_adi': r.ders_adi,
                            'ders_slug': r.ders_slug,
                            'sinif_slug': r.sinif_slug,
                            'total_questions': total_q,
                            'success_rate': rate,
                        })
            candidates.sort(key=lambda x: (x['success_rate'], -x['total_questions']))
            weak_topics = candidates[:3]
        except Exception as e:
            app.logger.error(f"Dashboard weak_topics query error: {str(e)}")
            weak_topics = []

        # ✅ Son 5 içerik aktivitesi
        recent_contents = db.session.query(UserProgress).options(
            joinedload(UserProgress.icerik).joinedload(Icerik.unite).joinedload(Unite.ders).joinedload(Ders.sinif)
        ).filter(
            UserProgress.user_id == current_user.id,
            UserProgress.icerik_id.isnot(None),
            UserProgress.activity_type == ActivityType.CONTENT_VIEWED
        ).order_by(UserProgress.tarih.desc()).limit(5).all()

        # ✅ Son ilerleme kaydı
        last_progress = db.session.query(UserProgress).options(
            joinedload(UserProgress.icerik).joinedload(Icerik.unite).joinedload(Unite.ders).joinedload(Ders.sinif)
        ).filter(
            UserProgress.user_id == current_user.id,
            UserProgress.icerik_id.isnot(None),
            UserProgress.activity_type == ActivityType.CONTENT_VIEWED
        ).order_by(UserProgress.tarih.desc()).first()

        # ✅ Bugünkü yanlış sorular
        today_wrong_questions = (
            db.session.query(UserProgress, Soru, Icerik, Unite, Ders, Sinif)
            .join(Soru, UserProgress.soru_id == Soru.id)
            .join(Icerik, Soru.icerik_id == Icerik.id)
            .join(Unite, Icerik.unite_id == Unite.id)
            .join(Ders, Unite.ders_id == Ders.id)
            .join(Sinif, Ders.sinif_id == Sinif.id)
            .filter(
                UserProgress.user_id == current_user.id,
                UserProgress.soru_id.isnot(None),
                UserProgress.yanlis_sayisi > 0,
                func.date(UserProgress.tarih) == today,
                UserProgress.activity_type == ActivityType.QUESTION_SOLVING
            )
            .order_by(UserProgress.tarih.desc())
            .all()
        )

        # ✅ İYİLEŞTİRİLMİŞ: Son görüntülenen dersler (optimize edilmiş)
        try:
            course_progress = get_recent_courses_optimized(current_user.id, limit=3)
        except Exception as e:
            app.logger.error(f"Course progress query error: {str(e)}")
            course_progress = []

        # ✅ Zaman bazlı istatistikler
        time_stats = stats_service.get_time_based_stats()

        # ✅ Sınıfın için yeni eklenenler & duyurular (sabitlenenler maks 3 + son 5 normal)
        try:
            user_sinif_ids = AnnouncementFeedService.resolve_sinif_ids_for_user(current_user)
            all_feed = AnnouncementFeedService.get_feed(
                sinif_ids=user_sinif_ids or None,
                limit=8,
                days=45,
                user=current_user
            )
            pinned_announcements = [i for i in all_feed if i.get('is_pinned')][:AnnouncementFeedService.MAX_PINNED]
            recent_announcements = [i for i in all_feed if not i.get('is_pinned')][:5]
        except Exception as e:
            app.logger.error(f"Dashboard recent_announcements error: {str(e)}")
            pinned_announcements = []
            recent_announcements = []

        # ✅ Template context
        context = {
            'siniflar': siniflar,
            'sinif': sinif,
            'dersler': dersler,
            'uniteler': uniteler_with_icerikler,
            'active_icerik_id': last_progress.icerik_id if last_progress else None,
            'streak_days': time_stats.get('streak_days', 0) if time_stats else 0,
            'daily_solved': time_stats.get('daily_solved', 0) if time_stats else 0,
            'last_progress': last_progress,
            'recent_contents': recent_contents,
            'today_wrong_questions': today_wrong_questions,
            'daily_stats': daily_stats,  # ✅ Genişletilmiş istatistikler
            'course_progress': course_progress,  # ✅ Optimize edilmiş ders verileri
            'momentum': momentum,
            'weak_topics': weak_topics,
            'pinned_announcements': pinned_announcements,
            'recent_announcements': recent_announcements,
            'is_admin': False
        }

        return render_template('dashboard.html', **context)

    except Exception as e:
        app.logger.error(f"Dashboard hatası: {str(e)}")
        app.logger.error(traceback.format_exc())
        flash('Dashboard yüklenirken bir hata oluştu. Lütfen daha sonra tekrar deneyiniz.', 'danger')
        return redirect(url_for('home'))



@app.route('/istatistikler')
@login_required
def istatistikler():
    try:
        stats_service = StatisticsService(current_user.id)
        time_stats = stats_service.get_time_based_stats() or {}
        performance_stats = stats_service.get_performance_stats() or {}
        course_stats = stats_service.get_course_stats() or {}

        # Leaderboard verilerini güvenli şekilde al
        leaderboard_service = LeaderboardService()
        leaderboard = leaderboard_service.get_student_leaderboard_data(current_user.id)
        
        # ✅ Güvenli fallback: None veya dict değilse boş dict ata
        if not leaderboard or not isinstance(leaderboard, dict):
            leaderboard = {}
        
        # Günlük, haftalık, toplam puanlar
        today = datetime.utcnow().date()
        week_start = today - timedelta(days=today.weekday())
        daily_points = db.session.query(func.sum(UserProgress.puan)).filter(
            UserProgress.user_id == current_user.id,
            UserProgress.activity_type == ActivityType.QUESTION_SOLVING,
            func.date(UserProgress.tarih) == today
        ).scalar() or 0
        weekly_points = db.session.query(func.sum(UserProgress.puan)).filter(
            UserProgress.user_id == current_user.id,
            UserProgress.activity_type == ActivityType.QUESTION_SOLVING,
            func.date(UserProgress.tarih) >= week_start
        ).scalar() or 0
        total_points = db.session.query(func.sum(UserProgress.puan)).filter(
            UserProgress.user_id == current_user.id,
            UserProgress.activity_type == ActivityType.QUESTION_SOLVING
        ).scalar() or 0

        return render_template(
            'statistics.html',
            overview=time_stats,
            performance=performance_stats,
            courses=course_stats,
            leaderboard=leaderboard,
            daily_points=int(daily_points),
            weekly_points=int(weekly_points),
            total_points=int(total_points),
            genel_istatistikler=time_stats  # ✅ EKLENDİ - Template için gerekli
        )
    except Exception as e:
        app.logger.error(f"İstatistikler sayfası hatası: {str(e)}")
        flash('İstatistikler yüklenirken bir hata oluştu. Lütfen daha sonra tekrar deneyiniz.', 'danger')
        return render_template(
            'statistics.html',
            overview=None,
            performance=None,
            courses=None,
            leaderboard={},
            daily_points=0,
            weekly_points=0,
            total_points=0,
            genel_istatistikler={}  # ✅ EKLENDİ - Fallback
        )
        
        
        
        
@app.route('/guclendirme-merkezi')
@login_required
def guclendirme_merkezi():
    try:
        stats_service = StudentStatisticsService(current_user.id)
        stats = stats_service.get_comprehensive_stats() or {}
        leaderboard_service = LeaderboardService()
        leaderboard = leaderboard_service.get_student_leaderboard_data(current_user.id) or {}
        
        # ✅ GÜVENLI FALLBACK - Önce None kontrolü
        if not leaderboard or not isinstance(leaderboard, dict):
            leaderboard = {}
        
        if not leaderboard.get('weekly') or not isinstance(leaderboard.get('weekly'), dict):
            leaderboard['weekly'] = {}
            
        if not leaderboard['weekly'].get('general') or not isinstance(leaderboard['weekly'].get('general'), dict):
            leaderboard['weekly']['general'] = {'my_rank': '?'}
        
        return render_template(
            'guclendirme_merkezi.html',
            stats=stats,
            leaderboard=leaderboard,
            title="Güçlendirme Merkezi"
        )
        
    except Exception as e:
        app.logger.error(f"Güçlendirme merkezi hatası: {str(e)}")
        app.logger.error(traceback.format_exc())
        flash('Güçlendirme merkezi yüklenirken bir hata oluştu. Lütfen daha sonra tekrar deneyiniz.', 'danger')
        return redirect(url_for('dashboard'))
    
    
    
    
@app.route('/ilerleme-patikasi')
@login_required
def ilerleme_patikasi():
    """
    İlerleme patikası rotası — get_user_progress_tree ile kullanıcının sınıfına göre filtrelenmiş
    ilerleme verisini alır ve şablona gönderir. Hatalarda log atar ve kullanıcıyı güvenli şekilde yönlendirir.
    """
    try:
        app.logger.debug(f"ilerleme_patikasi çağrıldı - user_id={current_user.id}")
        progress_tree = get_user_progress_tree(current_user.id)
        
        if progress_tree is None:
            progress_tree = []
        
        return render_template(
            'ilerleme_patikasi.html',
            completion={'subjects': progress_tree}
        )
    except Exception as e:
        app.logger.error(f"İlerleme patikası yüklenirken hata: {str(e)}")
        app.logger.error(traceback.format_exc())
        flash('İlerleme verileri yüklenirken bir hata oluştu. Lütfen daha sonra tekrar deneyin.', 'danger')
        return redirect(url_for('dashboard'))
    
    
@app.route('/api/check-password-strength', methods=['POST'])
@limiter.limit("30 per minute", key_func=lambda: get_remote_address())
@csrf.exempt  # Public API endpoint for password strength checking
def check_password_strength():
    """
    Password gücünü kontrol et ve detaylı feedback sağla.
    Request: {"password": "MyP@ssw0rd123"}
    Response: {
        "valid": true/false,
        "score": 0-100,
        "strength": "weak/fair/good/strong",
        "errors": ["hata1", "hata2"],
        "feedback": "Güçlü bir şifre seçtiniz!"
    }
    """
    try:
        data = request.get_json(silent=True)
        if not data or 'password' not in data:
            return jsonify({'error': 'password parametresi gerekli'}), 400
        
        password = data.get('password', '')
        
        # Validate strength
        is_valid, errors = SecurityService.validate_password_strength(password)
        
        # Get score
        score = SecurityService.get_password_strength_score(password)
        
        # Determine strength level
        if score < 26:
            strength = 'çok-zayıf'
            feedback = 'Çok zayıf bir şifre. Daha karmaşık bir şifre seçin.'
        elif score < 51:
            strength = 'zayıf'
            feedback = 'Zayıf bir şifre. Daha uzun ve çeşitli karakterler kullanın.'
        elif score < 76:
            strength = 'orta'
            feedback = 'Orta düzey bir şifre. Biraz daha güçlendirebilir.'
        else:
            strength = 'güçlü'
            feedback = 'Güçlü bir şifre! Güvenli ve kompleks.'
        
        return jsonify({
            'valid': is_valid,
            'score': score,
            'strength': strength,
            'errors': errors,
            'feedback': feedback,
            'breached': SecurityService.check_password_breach(password)
        }), 200
        
    except Exception as e:
        app.logger.error(f"Password strength check error: {str(e)}")
        return jsonify({'error': 'Internal error'}), 500

    
    
@app.route('/api/user/weekly-progress')
@login_required
def api_user_weekly_progress():
    """Login olan kullanıcının son 7 gün doğru/yanlış istatistiklerini JSON olarak döndürür."""
    try:
        today = datetime.utcnow().date()
        start_day = today - timedelta(days=6)
        start_dt = datetime.combine(start_day, datetime.min.time())

        rows = (
            db.session.query(
                func.date(UserProgress.tarih).label('day'),
                func.coalesce(func.sum(UserProgress.dogru_sayisi), 0).label('dogru'),
                func.coalesce(func.sum(UserProgress.yanlis_sayisi), 0).label('yanlis'),
            )
            .filter(
                UserProgress.user_id == current_user.id,
                UserProgress.tarih >= start_dt,
                UserProgress.activity_type == ActivityType.QUESTION_SOLVING,
            )
            .group_by(func.date(UserProgress.tarih))
            .all()
        )
        day_map = {str(r.day): (int(r.dogru or 0), int(r.yanlis or 0)) for r in rows}

        result = []
        for i in range(6, -1, -1):
            day = today - timedelta(days=i)
            dogru, yanlis = day_map.get(day.strftime('%Y-%m-%d'), (0, 0))
            result.append({
                'day': day.strftime('%a'),
                'dogru': dogru,
                'yanlis': yanlis,
            })
        return jsonify(result)
    except Exception as e:
        app.logger.error(f"Weekly progress API error: {str(e)}")
        return jsonify([]), 500
    

    
    
    

@app.route('/logout', methods=['GET', 'POST'])
@login_required
def logout():
    """Kullanıcı Çıkışı - IP Loglama ile"""
    try:
        user_id = current_user.id
        
        # ✅ YENİ: Çıkış logla
        log_user_action(
            user_id=user_id,
            action_type=LogActionType.LOGOUT,
            success=True,
            details=None
        )
        db.session.commit()
        
        app.logger.info(f"User logout - ID: {user_id}, IP: {get_client_ip()}")
        
    except Exception as e:
        db.session.rollback()
        app.logger.error(f"Logout logging error: {str(e)}")
    
    logout_user()
    flash('Başarıyla çıkış yaptınız!', 'success')
    return redirect(url_for('home'))


@app.route(f'{app.config["ADMIN_URL_PREFIX"]}/register', methods=['GET', 'POST'])
@admin_required  # Sadece adminler yeni admin ekleyebilir
def admin_register():
    if current_user.is_authenticated and current_user.role != 'admin':
        return redirect(url_for('admin'))
    
    form = AdminRegisterForm() 
    if form.validate_on_submit():
        hashed_pw = bcrypt.generate_password_hash(form.password.data).decode('utf-8')
        new_admin = User(username=form.username.data, email=form.email.data, password=hashed_pw, role='admin',)
            
        db.session.add(new_admin)
        db.session.commit()
            
        flash(f'Yeni admin {form.username.data} başarıyla eklendi!', 'success')
        return redirect(url_for('admin'))
           
    admin_users = User.query.filter_by(role='admin').order_by(User.id).all()      
    return render_template('admin_register.html', form=form, admin_users=admin_users)


@app.route(f'{app.config["ADMIN_URL_PREFIX"]}')
@admin_required
@admin_noindex
def admin():
    return render_template('admin.html', title='Admin Paneli')

@app.route(f'{app.config["ADMIN_URL_PREFIX"]}/login', methods=['GET', 'POST'])
@admin_noindex
@limiter.limit("5 per minute", key_func=lambda: get_remote_address())
def admin_login():
    if current_user.is_authenticated:
        if current_user.role == 'admin':
            return redirect(url_for('admin'))
        return redirect(url_for('home'))
        
    form = AdminLoginForm()
    
    if form.validate_on_submit():
        email = (form.email.data or '').strip().lower()
        user = User.query.filter_by(email=email, role='admin').first()
        
        if user:
            if user.is_account_locked():
                remaining = user.get_lock_remaining_time()
                flash(f'Hesabınız geçici olarak kilitlendi. {remaining} dakika sonra tekrar deneyin.', 'danger')
                app.logger.warning(f"Locked admin login attempt - Email: {email}, IP: {get_client_ip()}")
                return render_template('admin_login.html', title='Admin Girişi', form=form)

            if hasattr(user, 'is_active') and not user.is_active:
                flash('Geçersiz e-posta veya şifre.', 'danger')
                return render_template('admin_login.html', title='Admin Girişi', form=form)

            if bcrypt.check_password_hash(user.password, form.password.data):
                user.reset_failed_login()
                user.last_login = datetime.utcnow()
                user.last_login_ip = get_client_ip()
                db.session.commit()

                login_user(user, remember=form.remember_me.data)
                flash('Admin olarak giriş yaptınız!', 'success')
                app.logger.info(f"Admin login successful - User ID: {user.id}, IP: {get_client_ip()}")
                
                next_page = request.args.get('next')
                if _is_safe_redirect_url(next_page):
                    return redirect(next_page)
                return redirect(url_for('admin'))
            else:
                user.increment_failed_login()
                db.session.commit()
                app.logger.warning(f"Admin login failed - wrong password, Email: {email}, IP: {get_client_ip()}")
        else:
            app.logger.warning(f"Admin login failed - not found, Email: {email}, IP: {get_client_ip()}")

        flash('Geçersiz e-posta veya şifre.', 'danger')
    elif request.method == 'POST' and form.errors:
        app.logger.error(f"Admin login form validation error: {form.errors}")
        for field, errors in form.errors.items():
            for error in errors:
                flash(f'{field}: {error}', 'danger')
    
    return render_template('admin_login.html', title='Admin Girişi', form=form)



@app.route('/admin-logout')
@admin_required
def admin_logout():
    logout_user()
    flash('Başarıyla çıkış yaptınız.', 'success')
    return redirect(url_for('admin_login'))



@app.route(f'{app.config["ADMIN_URL_PREFIX"]}/delete/<int:id>', methods=['POST'])
@admin_required  # Sadece adminler yeni admin ekleyebilir
def admin_delete(id):
    admin = User.query.filter_by(id=id, role='admin').first_or_404()
    if admin.id == current_user.id:
        flash('Kendi aktif admin hesabınızı silemezsiniz!', 'warning')
        return redirect(url_for('admin_register'))
    deleted_name = admin.username
    db.session.delete(admin)
    db.session.commit()
    flash(f'{deleted_name} adlı admin başarıyla silindi!', 'success')
    return redirect(url_for('admin_register'))



@app.route(f'{app.config["ADMIN_URL_PREFIX"]}/edit_admin/<int:id>', methods=['GET', 'POST'])
@admin_required  # Sadece adminler yeni admin ekleyebilir
def admin_edit(id):
    admin = User.query.filter_by(id=id, role='admin').first_or_404()
    form = AdminEditForm()
    if request.method == 'GET':
        form.username.data = admin.username
        form.email.data = admin.email
    elif form.validate_on_submit():
        try:
            admin.username = form.username.data
            admin.email = form.email.data
            if form.password.data:
                admin.password = bcrypt.generate_password_hash(form.password.data).decode('utf-8')
            db.session.commit() # Değişiklikleri kaydet
            flash('Admin başarıyla güncellendi!', 'success')
            return redirect(url_for('admin_register'))
        except Exception as e:
            db.session.rollback()
            flash('Admin güncellenirken bir hata oluştu!', 'danger')
            app.logger.error(f'Admin güncelleme hatası: {str(e)}')
    return render_template('admin_edit.html', form=form, admin=admin)


## Sınıf Ekleme Bölümü

@app.route('/konu_ekleme', methods=['GET', 'POST'])
@admin_required  # Sadece adminler yeni admin ekleyebilir
def add_konu():
    form = SinifForm()
    try:
        if form.validate_on_submit():
            # Veri kontrolü
            mevcut_sinif = Sinif.query.filter_by(sinif=form.sinif.data).first()
            if mevcut_sinif:
                flash('Bu sınıf zaten mevcut!', 'warning')
                return redirect(url_for('add_konu'))
            
            # Yeni kayıt
            yeni_sinif = Sinif(sinif=form.sinif.data)
            db.session.add(yeni_sinif)
            db.session.commit()
            invalidate_siniflar_cache()
            
            # 🔍 IndexNow: Yeni sınıfı arama motorlarına bildir
            try:
                if yeni_sinif.slug:
                    IndexNowService.notify_content_change(sinif_slug=yeni_sinif.slug, background=True)
            except Exception as ex:
                app.logger.warning(f"IndexNow add_konu bildirim hatası: {ex}")
            
            flash('Sınıf başarıyla eklendi!', 'success')
            return redirect(url_for('add_konu'))
            
    except Exception as e:
        db.session.rollback()
        flash('Sınıf eklenirken bir hata oluştu. Lütfen daha sonra tekrar deneyiniz.', 'danger')
        app.logger.error(f'DB Hatası: {str(e)}')
    
    siniflar = get_ordered_siniflar()
    return render_template('add_konu.html', form=form, siniflar=siniflar, title='Konu Girişi / Sınıf Sıralama')


@app.route('/konu_ekleme/reorder', methods=['POST'])
@admin_required
def reorder_siniflar():
    """Admin - Sınıfların üst navbar ve liste sırasını kaydet (Settings tablosu)"""
    import json
    try:
        data = request.get_json(silent=True) or {}
        if data.get('reset'):
            Settings.set('sinif_order', '')
            db.session.commit()
            invalidate_siniflar_cache()
            ordered = get_ordered_siniflar()
            return jsonify({
                'success': True,
                'order': [s.id for s in ordered],
                'message': 'Otomatik eğitim sırasına döndürüldü.'
            }), 200

        raw_order = data.get('order')
        if not isinstance(raw_order, list) or not raw_order:
            return jsonify({'success': False, 'message': 'Geçersiz sıralama verisi.'}), 400

        existing_ids = {s.id for s in Sinif.query.with_entities(Sinif.id).all()}
        clean_ids = []
        seen = set()
        for item in raw_order:
            try:
                sid = int(item)
            except (TypeError, ValueError):
                continue
            if sid in existing_ids and sid not in seen:
                clean_ids.append(sid)
                seen.add(sid)

        if not clean_ids:
            return jsonify({'success': False, 'message': 'Geçerli sınıf bulunamadı.'}), 400

        Settings.set('sinif_order', json.dumps(clean_ids))
        db.session.commit()
        invalidate_siniflar_cache()
        return jsonify({'success': True, 'order': clean_ids, 'message': 'Sıralama kaydedildi.'}), 200
    except Exception as e:
        db.session.rollback()
        app.logger.error(f'Sınıf sıralama hatası: {str(e)}')
        return jsonify({'success': False, 'message': 'Sıralama kaydedilirken hata oluştu.'}), 500



@app.route('/konu_ekleme/<int:id>', methods=['GET', 'POST'])
@admin_required  # Sadece adminler yeni admin ekleyebilir
def update_konu(id):
    konu = Sinif.query.get_or_404(id)
    form = SinifForm()
    
    try:
        if form.validate_on_submit():
            # Aynı isimde başka sınıf var mı kontrolü
            mevcut_sinif = Sinif.query.filter(
                Sinif.sinif == form.sinif.data,
                Sinif.id != id
            ).first()
            
            if mevcut_sinif:
                flash('Bu sınıf adı zaten kullanılıyor!', 'warning')
                return redirect(url_for('update_konu', id=id))

            new_slug = create_slug(form.sinif.data)
            if Sinif.query.filter(Sinif.slug == new_slug, Sinif.id != id).first():
                flash('Bu isme çok benzer bir sınıf zaten mevcut (slug çakışması). Lütfen farklı bir isim kullanın.', 'warning')
                return redirect(url_for('update_konu', id=id))

            konu.sinif = form.sinif.data
            konu.slug = new_slug
            db.session.commit()
            invalidate_siniflar_cache()

            # 🔍 IndexNow: Güncellenen sınıfı bildir
            try:
                if konu.slug:
                    IndexNowService.notify_content_change(sinif_slug=konu.slug, background=True)
            except Exception as ex:
                app.logger.warning(f"IndexNow update_konu bildirim hatası: {ex}")

            flash('Sınıf başarıyla güncellendi.', 'success')
            return redirect(url_for('add_konu'))
            
        elif request.method == 'GET':
            form.sinif.data = konu.sinif
            
    except Exception as e:
        db.session.rollback()
        flash('Güncelleme sırasında bir hata oluştu!', 'danger')
        app.logger.error(f'Güncelleme hatası: {str(e)}')
        
    return render_template('update_konu.html', form=form, id=id)



@app.route('/konu_ekleme/<int:id>/delete', methods=['POST'])
@admin_required  # Sadece adminler yeni admin ekleyebilir
def delete_konu(id):
    sinif = Sinif.query.get_or_404(id)
    try:
        db.session.delete(sinif)  # Cascade silme otomatik çalışır
        db.session.commit()
        # Kayıtlı sıralamadan silinen sınıf ID'sini temizle
        try:
            import json
            raw_order = Settings.get('sinif_order')
            if raw_order:
                parsed = [int(x) for x in json.loads(raw_order) if int(x) != id]
                Settings.set('sinif_order', json.dumps(parsed))
                db.session.commit()
        except Exception:
            db.session.rollback()
            pass
        invalidate_siniflar_cache()
        flash('Sınıf başarıyla silindi.', 'success')
    except SQLAlchemyError as e:
        db.session.rollback()
        flash('Silme işlemi sırasında bir hata oluştu!', 'danger')
        app.logger.error(f'DB Hatası: {str(e)}')
    return redirect(url_for('add_konu'))


##Ders Ekleme Bölümü

@app.route('/konu_ekleme/<int:id>/ders_ekleme', methods=['GET', 'POST'])
@admin_required  # Sadece adminler yeni admin ekleyebilir
def add_ders(id):
    form = DersForm()
    try:
        if form.validate_on_submit():
            # Aynı isimde ders kontrolü
            mevcut_ders = Ders.query.filter_by(ders_adi=form.ders.data, sinif_id=id).first()
            
            if mevcut_ders:
                flash('Bu ders zaten mevcut!', 'warning')
                return redirect(url_for('add_ders', id=id))
            
            # Yeni ders ekle
            ders = Ders(sinif_id=id, ders_adi=form.ders.data)
            db.session.add(ders)
            db.session.commit()
            
            # 🔍 IndexNow: Yeni dersi bildir
            try:
                if ders.sinif and ders.sinif.slug and ders.slug:
                    IndexNowService.notify_content_change(
                        sinif_slug=ders.sinif.slug,
                        ders_slug=ders.slug,
                        background=True
                    )
            except Exception as ex:
                app.logger.warning(f"IndexNow add_ders bildirim hatası: {ex}")

            flash('Ders başarıyla eklendi.', 'success')
            return redirect(url_for('add_ders', id=id))
            
    except Exception as e:
        db.session.rollback()
        flash('Ders eklenirken bir hata oluştu!', 'danger')
        app.logger.error(f'Hata: {str(e)}')
    
    # Mevcut dersleri özel sırayla getir
    dersler = get_ordered_dersler(id)
    sinif = Sinif.query.get_or_404(id)
    
    return render_template('add_ders.html', dersler=dersler, form=form, sinif=sinif, title=f'{sinif.sinif} — Ders Yönetimi')


@app.route('/konu_ekleme/<int:id>/ders_reorder', methods=['POST'])
@admin_required
def reorder_dersler(id):
    """Admin - Bir sınıftaki derslerin sırasını kaydet"""
    import json
    try:
        data = request.get_json(silent=True) or {}
        key = f'ders_order:{id}'
        if data.get('reset'):
            Settings.set(key, '')
            db.session.commit()
            return jsonify({'success': True, 'message': 'Varsayılan sıraya döndürüldü.'}), 200

        raw_order = data.get('order')
        if not isinstance(raw_order, list) or not raw_order:
            return jsonify({'success': False, 'message': 'Geçersiz sıralama verisi.'}), 400

        valid_ids = {d.id for d in Ders.query.filter_by(sinif_id=id).with_entities(Ders.id).all()}
        clean_ids = []
        seen = set()
        for item in raw_order:
            try:
                did = int(item)
            except (TypeError, ValueError):
                continue
            if did in valid_ids and did not in seen:
                clean_ids.append(did)
                seen.add(did)

        if not clean_ids:
            return jsonify({'success': False, 'message': 'Geçerli ders bulunamadı.'}), 400

        Settings.set(key, json.dumps(clean_ids))
        db.session.commit()
        return jsonify({'success': True, 'order': clean_ids, 'message': 'Ders sıralaması kaydedildi.'}), 200
    except Exception as e:
        db.session.rollback()
        app.logger.error(f'Ders sıralama hatası: {str(e)}')
        return jsonify({'success': False, 'message': 'Sıralama kaydedilirken hata oluştu.'}), 500


@app.route('/konu_ekleme/<int:id>/<int:sub_id>', methods=['GET', 'POST'])
@admin_required  # Sadece adminler yeni admin ekleyebilir   
def update_ders(id, sub_id):
    ders = Ders.query.get_or_404(sub_id)
    form = DersForm()
    
    try:
        if form.validate_on_submit():
            # Aynı isimde ders kontrolü
            mevcut_ders = Ders.query.filter(
                Ders.ders_adi == form.ders.data,
                Ders.id != sub_id, Ders.sinif_id == id).first()
            
            if mevcut_ders:
                flash('Bu ders adı zaten kullanılıyor!', 'warning')
                return redirect(url_for('update_ders', id=id, sub_id=sub_id))

            new_slug = create_slug(form.ders.data)
            if Ders.query.filter(Ders.slug == new_slug, Ders.id != sub_id).first():
                flash('Bu isme çok benzer bir ders zaten mevcut (slug çakışması). Lütfen farklı bir isim kullanın.', 'warning')
                return redirect(url_for('update_ders', id=id, sub_id=sub_id))

            ders.ders_adi = form.ders.data
            ders.slug = new_slug
            db.session.commit()

            # 🔍 IndexNow: Güncellenen dersi bildir
            try:
                if ders.sinif and ders.sinif.slug and ders.slug:
                    IndexNowService.notify_content_change(
                        sinif_slug=ders.sinif.slug,
                        ders_slug=ders.slug,
                        background=True
                    )
            except Exception as ex:
                app.logger.warning(f"IndexNow update_ders bildirim hatası: {ex}")

            flash('Ders başarıyla güncellendi.', 'success')
            return redirect(url_for('add_ders', id=ders.sinif_id))
            
        elif request.method == 'GET':
            form.ders.data = ders.ders_adi
            
    except Exception as e:
        db.session.rollback()
        flash('Güncelleme sırasında bir hata oluştu!', 'error')
        app.logger.error(f'Güncelleme hatası: {str(e)}')
        
    return render_template('update_ders.html', form=form, ders=ders)


@app.route('/konu_ekleme/<int:id>/<int:sub_id>/delete', methods=['GET', 'POST'])
@admin_required  # Sadece adminler yeni admin ekleyebilir  
def delete_ders(id, sub_id):
    ders = Ders.query.get_or_404(sub_id)
    try:
        del_sinif_slug = ders.sinif.slug if ders.sinif else None
        del_ders_slug = ders.slug
        sinif_id = ders.sinif_id

        db.session.delete(ders)
        db.session.commit()
        _prune_order_setting(f'ders_order:{sinif_id}', sub_id)

        # 🔍 IndexNow: Silinen dersi bildir
        if del_sinif_slug and del_ders_slug:
            try:
                IndexNowService.notify_content_change(
                    sinif_slug=del_sinif_slug,
                    ders_slug=del_ders_slug,
                    background=True
                )
            except Exception as ex:
                app.logger.warning(f"IndexNow delete_ders bildirim hatası: {ex}")

        flash('Ders başarı ile silinmiştir. ', 'success')  
        return redirect(url_for('add_ders', id=sinif_id))
    except Exception as e:
        db.session.rollback()
        app.logger.error(f"Ders silme hatası: {str(e)}")
        flash('İşlem esnasında bir sorun ile karşılaşıldı. Tekrar deneyiniz.', 'danger')
        return redirect(url_for('add_ders', id=id))
    
    

## Ünite Ekleme Bölümü


@app.route('/konu_ekleme/<int:id>/<int:sub_id>/unite_ekleme', methods=['GET', 'POST'])
@admin_required  # Sadece adminler yeni admin ekleyebilir
def add_unite(id, sub_id):
    form = UniteForm()
    ders = Ders.query.get_or_404(sub_id)
    
    try:
        if form.validate_on_submit():
            # Duplicate kontrolü
            mevcut_unite = Unite.query.filter_by(unite=form.unite.data, ders_id=sub_id).first()
            
            if mevcut_unite:
                flash('Bu ünite zaten mevcut!', 'warning')
                return redirect(url_for('add_unite', id=id, sub_id=sub_id))
            
            # Yeni ünite oluştur
            unite = Unite(unite=form.unite.data, ders_id=sub_id)
            db.session.add(unite)
            db.session.commit()
            
            # 🔍 IndexNow: Yeni üniteyi bildir (ders sayfası güncellendi)
            try:
                if ders.sinif and ders.sinif.slug and ders.slug:
                    IndexNowService.notify_content_change(
                        sinif_slug=ders.sinif.slug,
                        ders_slug=ders.slug,
                        background=True
                    )
            except Exception as ex:
                app.logger.warning(f"IndexNow add_unite bildirim hatası: {ex}")

            flash('Ünite başarıyla eklendi!', 'success')
            return redirect(url_for('add_unite', id=id, sub_id=sub_id))
            
    except SQLAlchemyError as e:
        db.session.rollback()
        flash('Veritabanı hatası: Ünite eklenemedi!', 'error')
        app.logger.error(f'DB Hatası: {str(e)}')
    
    # Mevcut üniteleri özel sırayla getir
    uniteler = get_ordered_uniteler(sub_id)
    return render_template('add_unite.html', form=form, uniteler=uniteler, ders=ders, id=id, sub_id=sub_id, title=f'{ders.ders_adi} — Ünite Yönetimi')


@app.route('/konu_ekleme/<int:id>/<int:sub_id>/unite_reorder', methods=['POST'])
@admin_required
def reorder_uniteler(id, sub_id):
    """Admin - Bir dersteki ünitelerin sırasını kaydet"""
    import json
    try:
        data = request.get_json(silent=True) or {}
        key = f'unite_order:{sub_id}'
        if data.get('reset'):
            Settings.set(key, '')
            db.session.commit()
            return jsonify({'success': True, 'message': 'Varsayılan sıraya döndürüldü.'}), 200

        raw_order = data.get('order')
        if not isinstance(raw_order, list) or not raw_order:
            return jsonify({'success': False, 'message': 'Geçersiz sıralama verisi.'}), 400

        valid_ids = {u.id for u in Unite.query.filter_by(ders_id=sub_id).with_entities(Unite.id).all()}
        clean_ids = []
        seen = set()
        for item in raw_order:
            try:
                uid = int(item)
            except (TypeError, ValueError):
                continue
            if uid in valid_ids and uid not in seen:
                clean_ids.append(uid)
                seen.add(uid)

        if not clean_ids:
            return jsonify({'success': False, 'message': 'Geçerli ünite bulunamadı.'}), 400

        Settings.set(key, json.dumps(clean_ids))
        db.session.commit()
        return jsonify({'success': True, 'order': clean_ids, 'message': 'Ünite sıralaması kaydedildi.'}), 200
    except Exception as e:
        db.session.rollback()
        app.logger.error(f'Ünite sıralama hatası: {str(e)}')
        return jsonify({'success': False, 'message': 'Sıralama kaydedilirken hata oluştu.'}), 500


@app.route('/konu_ekleme/<int:id>/<int:sub_id>/unite_delete/<int:unite_id>', methods=['GET', 'POST'])
@admin_required  # Sadece adminler yeni admin ekleyebilir   
def delete_unite(id, sub_id, unite_id):
    konu = Unite.query.get_or_404(unite_id)
    try:
        del_sinif_slug = konu.ders.sinif.slug if (konu.ders and konu.ders.sinif) else None
        del_ders_slug = konu.ders.slug if konu.ders else None

        # İçeriği sil
        db.session.delete(konu)
        db.session.commit()
        _prune_order_setting(f'unite_order:{sub_id}', unite_id)
        
        # 🔍 IndexNow: Silinen üniteyi bildir
        if del_sinif_slug and del_ders_slug:
            try:
                IndexNowService.notify_content_change(
                    sinif_slug=del_sinif_slug,
                    ders_slug=del_ders_slug,
                    background=True
                )
            except Exception as ex:
                app.logger.warning(f"IndexNow delete_unite bildirim hatası: {ex}")

        flash('Ünite başarıyla silindi.', 'success')
        return redirect(url_for('add_unite', id=id, sub_id=sub_id))
    except Exception as e:
        db.session.rollback()
        app.logger.error(f"Silme hatası: {str(e)}")
        flash('İşlem sırasında bir hata oluştu.', 'danger')
        return redirect(url_for('add_unite', id=id, sub_id=sub_id))
    
    
@app.route('/konu_ekleme/<int:id>/<int:sub_id>/icerik_edit/<int:unite_id>', methods=['GET', 'POST'])
@admin_required  # Sadece adminler yeni admin ekleyebilir
def edit_unite(id, sub_id, unite_id):
    ders = Ders.query.get_or_404(sub_id)
    konu = Unite.query.get_or_404(unite_id)
    form = UniteForm()
    if form.validate_on_submit():
        try:
            new_slug = create_slug(form.unite.data)
            if Unite.query.filter(Unite.slug == new_slug, Unite.id != unite_id).first():
                flash('Bu isme çok benzer bir ünite zaten mevcut (slug çakışması). Lütfen farklı bir isim kullanın.', 'warning')
                return redirect(url_for('add_unite', id=id, sub_id=sub_id))
            konu.unite = form.unite.data
            konu.slug = new_slug
            db.session.commit()

            # 🔍 IndexNow: Güncellenen üniteyi bildir
            try:
                if ders.sinif and ders.sinif.slug and ders.slug:
                    IndexNowService.notify_content_change(
                        sinif_slug=ders.sinif.slug,
                        ders_slug=ders.slug,
                        background=True
                    )
            except Exception as ex:
                app.logger.warning(f"IndexNow edit_unite bildirim hatası: {ex}")

            flash('İçerik başarı ile güncellendi.')
            return redirect(url_for('add_unite', id=id, sub_id=sub_id))
        except Exception as e:
            db.session.rollback()
            app.logger.error(f"Güncelleme hatası: {str(e)}")
            flash('İçerik güncellenirken bir hata oluştu.')
            return redirect(url_for('add_unite', id=id, sub_id=sub_id))
    elif request.method == 'GET':
        form.unite.data = konu.unite
    return render_template('update_unite.html',ders=ders, form=form, konu=konu, id=id, sub_id=sub_id)


def get_image_urls_from_content(content):
    """İçerikteki resim URL'lerini (hem mutlak hem göreli) güvenli şekilde çıkar"""
    if not content:
        return []
    
    try:
        # Hem göreli (/static/uploads/...) hem de tam domainli (http.../static/uploads/...) URL'leri yakala
        pattern = r'src=[\'"](?:https?://[^\'"]+)?(/static/uploads/([^\'"?#]+))(?:\?[^\'"]*)?[\'"]'
        
        matches = re.findall(pattern, content)
        
        filtered_urls = []
        seen = set()
        
        for full_url, filename in matches:
            clean_filename = filename.strip()
            if not clean_filename or clean_filename in seen:
                continue
            seen.add(clean_filename)
            
            # Güvenlik: Path traversal (..) ve eğik çizgi engelle
            if '..' in clean_filename or '/' in clean_filename or '\\' in clean_filename:
                continue
                
            filtered_urls.append(f"/static/uploads/{clean_filename}")
            
        return filtered_urls
        
    except Exception as e:
        app.logger.error(f'URL parsing hatası: {str(e)}')
        return []
    
    
def delete_image_files(image_urls, exclude_icerik_id=None):
    """Belirtilen URL'lerdeki resim dosyalarını güvenli şekilde diskten sil"""
    for url in image_urls:
        try:
            # URL'den dosya adını temiz şekilde çıkar
            filename = url.split('/')[-1].split('?')[0].split('#')[0].strip()
            if not filename or '..' in filename or '/' in filename or '\\' in filename:
                continue

            # ✅ Güvenlik: Bu görsel başka bir içerikte hala kullanılıyor mu?
            query = Icerik.query.filter(Icerik.icerik.like(f'%{filename}%'))
            if exclude_icerik_id:
                query = query.filter(Icerik.id != exclude_icerik_id)
            other_usage = query.first()
            if other_usage:
                app.logger.info(f"Görsel başka bir içerik (ID: {other_usage.id}) tarafından kullanıldığı için silinmedi: {filename}")
                continue

            fullpath = _abspath_join(app.config['UPLOAD_FOLDER'], filename)

            # Dosya varsa ve uploads klasöründeyse sil
            if is_within_directory(app.config['UPLOAD_FOLDER'], fullpath) and os.path.exists(fullpath):
                os.remove(fullpath)
                app.logger.info(f"Kullanılmayan editör görseli başarıyla silindi: {filename}")
            
        except Exception as e:
            app.logger.error(f"Dosya silme hatası: {str(e)}")
            
            
@app.route('/upload', methods=['POST'])
@admin_required
@limiter.limit("200 per hour")
def upload_file():
    try:
        if 'upload' not in request.files:
            return jsonify({'error': 'Dosya yok'}), 400
            
        file = request.files['upload']
        if file.filename == '':
            return jsonify({'error': 'Dosya seçilmedi'}), 400
        
        # ✅ Dosya adını temizle
        filename = SecurityService.sanitize_input(file.filename, 255)
        
        if not allowed_file(filename):
            return jsonify({'error': 'İzin verilmeyen dosya türü'}), 400
        
        # ✅ Dosya boyutu kontrolü (5MB maksimum)
        file.seek(0, 2)  # Dosya sonuna git
        file_size = file.tell()
        file.seek(0)  # Başa dön
        
        if file_size > 5 * 1024 * 1024:  # 5MB
            return jsonify({'error': 'Dosya boyutu 5MB\'dan büyük olamaz'}), 400
        
        # ✅ MIME type kontrolü (ek güvenlik)
        import mimetypes
        mimetypes.add_type('image/webp', '.webp')
        mime_type, _ = mimetypes.guess_type(filename)
        allowed_mimes = ['image/jpeg', 'image/png', 'image/gif', 'image/jpg', 'image/webp']
        
        if mime_type not in allowed_mimes:
            return jsonify({'error': 'Geçersiz dosya türü'}), 400
        
        # ✅ Güvenli dosya adı oluştur
        secure_name = secure_filename(filename)
        timestamp = datetime.utcnow().strftime('%Y%m%d_%H%M%S')
        unique_filename = f"{timestamp}_{secure_name}"
        
        # ✅ Dosya yolu güvenlik kontrolü
        fullpath = _abspath_join(app.config['UPLOAD_FOLDER'], unique_filename)

        # Path traversal saldırısını önle
        if not is_within_directory(app.config['UPLOAD_FOLDER'], fullpath):
            return jsonify({'error': 'Güvenlik hatası: Geçersiz dosya yolu'}), 400

        # ✅ Dosyayı kaydet
        file.save(fullpath)
        
        # ✅ URL oluştur - _external=True KALDIRILDI
        # Artık göreli URL dönecek: /static/uploads/dosya.png
        # Bu URL hem localhost'ta hem Render'da çalışır
        url = url_for('static', filename=f'uploads/{unique_filename}')
        
        # ✅ Güvenli log
        app.logger.info(f"Admin {current_user.id} uploaded file - Size: {file_size} bytes, Type: {mime_type}")
        
        return jsonify({
            'url': url, 
            'uploaded': 1, 
            'fileName': unique_filename,
            'fileSize': file_size
        })
        
    except Exception as e:
        app.logger.error(f'Upload hatası: {str(e)}')
        return jsonify({'error': 'Dosya yüklenirken hata oluştu'}), 500
    
    
def get_client_ip():
    """
    İstemcinin gerçek IP adresini güvenli şekilde alır.
    ProxyFix(x_for=1) arkasında remote_addr güvenilir istemci IP'sidir.
    """
    ip = (request.remote_addr or '').strip()
    if not ip:
        xff = request.headers.get('X-Forwarded-For', '')
        ip = xff.split(',')[0].strip() if xff else 'unknown'
    if ip and len(ip) > 45:
        ip = ip[:45]
    return ip


def get_user_agent():
    """
    İstemcinin User-Agent bilgisini güvenli şekilde alır.
    """
    user_agent = request.headers.get('User-Agent', '')
    # Max 500 karakter (veritabanı sınırı)
    if user_agent and len(user_agent) > 500:
        user_agent = user_agent[:500]
    return user_agent


def get_yanlis_sorular_kesin(user_id, icerik_ids=None):
    """
    Son çözümü YANLIŞ olan soruları bulur (puan=0.0)
    
    Args:
        user_id: Kullanıcı ID
        icerik_ids: İçerik ID listesi (opsiyonel)
    
    Returns:
        dict: {icerik_id: yanlis_soru_sayisi}
    """
    from sqlalchemy import func, and_
    
    # 🔥 DÜZELTİLDİ: İçerik bazlı son kaydı bul
    # Her soru için o içerikteki son kaydı al
    sub_query = db.session.query(
        UserProgress.soru_id,
        UserProgress.icerik_id,
        func.max(UserProgress.tarih).label('max_tarih')
    ).filter(
        UserProgress.user_id == user_id,
        UserProgress.activity_type == ActivityType.QUESTION_SOLVING,
        UserProgress.soru_id.isnot(None),  # soru_id null olmamalı
        UserProgress.icerik_id.isnot(None)  # 🔥 YENİ: icerik_id null olmamalı
    )
    
    # İçerik filtresi subquery'ye ekle
    if icerik_ids:
        sub_query = sub_query.filter(UserProgress.icerik_id.in_(icerik_ids))
    
    sub_query = sub_query.group_by(
        UserProgress.soru_id, 
        UserProgress.icerik_id
    ).subquery()
    
    # Son kayıtlarda puan=0.0 (YANLIŞ) olanları getir
    query = db.session.query(
        UserProgress.soru_id,
        UserProgress.icerik_id
    ).join(
        sub_query,
        and_(
            UserProgress.soru_id == sub_query.c.soru_id,
            UserProgress.icerik_id == sub_query.c.icerik_id,
            UserProgress.tarih == sub_query.c.max_tarih
        )
    ).filter(
        UserProgress.puan == 0.0,  # 🎯 Son çözüm YANLIŞ
        UserProgress.user_id == user_id  # 🔥 YENİ: User filtresi (güvenlik)
    )
    
    # 🔥 YENİ: Ana sorguda da icerik filtresi
    if icerik_ids:
        query = query.filter(UserProgress.icerik_id.in_(icerik_ids))
    
    # İçerik bazında grupla
    yanlis_sorular = {}
    results = query.all()
    
    # 🔥 DEBUG LOG
    app.logger.debug(f"get_yanlis_sorular_kesin - User: {user_id}, Icerik count: {len(icerik_ids) if icerik_ids else 0}, Results: {len(results)}")
    
    for soru_id, icerik_id in results:
        if icerik_id:  # None kontrolü
            yanlis_sorular[icerik_id] = yanlis_sorular.get(icerik_id, 0) + 1
    
    app.logger.debug(f"get_yanlis_sorular_kesin - Yanlis sorular: {yanlis_sorular}")
    
    return yanlis_sorular


def log_user_action(user_id, action_type, success=True, details=None):
    """
    Kullanıcı aksiyonunu loglar (5651 Sayılı Kanun Uyumu).
    
    Args:
        user_id: Kullanıcı ID
        action_type: LogActionType sabitlerinden biri
        success: İşlem başarılı mı
        details: Ek detaylar (opsiyonel)
    """
    try:
        ip_address = get_client_ip()
        user_agent = get_user_agent()
        
        log = UserLoginLog(
            user_id=user_id,
            action_type=action_type,
            ip_address=ip_address,
            user_agent=user_agent,
            success=success,
            details=details[:255] if details and len(details) > 255 else details
        )
        db.session.add(log)
        # NOT: db.session.commit() çağırmıyoruz, ana işlemle birlikte commit edilecek
        return log
    except Exception as e:
        app.logger.error(f"Log kaydı hatası: {str(e)}")
        return None
            
            
            

@app.route('/konu_ekleme/<int:id>/<int:sub_id>/<int:unite_id>/icerik_ekleme', methods=['GET', 'POST'])
@admin_required  # Sadece adminler yeni admin ekleyebilir
def add_icerik(id, sub_id, unite_id):
    form = IcerikForm()
    unite = Unite.query.get_or_404(unite_id)
    
    try:
        if form.validate_on_submit():
            icerik = Icerik(
                baslik=form.baslik.data,
                icerik=form.icerik.data,
                unite_id=unite_id,
                meta_title=form.meta_title.data.strip() if form.meta_title.data and form.meta_title.data.strip() else None,
                meta_description=form.meta_description.data.strip() if form.meta_description.data and form.meta_description.data.strip() else None,
                meta_keywords=form.meta_keywords.data.strip() if form.meta_keywords.data and form.meta_keywords.data.strip() else None
            )
            db.session.add(icerik)
            db.session.commit()
            
            # 🔍 IndexNow: Yeni içeriği bildir
            try:
                ders = unite.ders if unite else None
                sinif = ders.sinif if ders else None
                if sinif and ders and unite and icerik.slug:
                    IndexNowService.notify_content_change(
                        sinif_slug=sinif.slug,
                        ders_slug=ders.slug,
                        unite_slug=unite.slug,
                        icerik_slug=icerik.slug,
                        background=True
                    )
            except Exception as ex:
                app.logger.warning(f"IndexNow add_icerik bildirim hatası: {ex}")

            flash('İçerik başarıyla eklendi!', 'success')
            return redirect(url_for('add_icerik', id=id, sub_id=sub_id, unite_id=unite_id))
    
    except SQLAlchemyError as e:
        db.session.rollback()
        flash('İçerik eklenirken hata oluştu!', 'error')
        app.logger.error(f'DB Hatası: {str(e)}')
    
    icerikler = get_ordered_icerikler(unite_id)
    return render_template('add_icerik.html', form=form, unite=unite, icerikler=icerikler, id=id, sub_id=sub_id, unite_id=unite_id, title=f'{unite.unite} — İçerik Yönetimi')


@app.route('/konu_ekleme/<int:id>/<int:sub_id>/<int:unite_id>/icerik_reorder', methods=['POST'])
@admin_required
def reorder_icerikler(id, sub_id, unite_id):
    """Admin - Bir ünitedeki içeriklerin sırasını kaydet"""
    import json
    try:
        data = request.get_json(silent=True) or {}
        key = f'icerik_order:{unite_id}'
        if data.get('reset'):
            Settings.set(key, '')
            db.session.commit()
            return jsonify({'success': True, 'message': 'Varsayılan sıraya döndürüldü.'}), 200

        raw_order = data.get('order')
        if not isinstance(raw_order, list) or not raw_order:
            return jsonify({'success': False, 'message': 'Geçersiz sıralama verisi.'}), 400

        valid_ids = {ic.id for ic in Icerik.query.filter_by(unite_id=unite_id).with_entities(Icerik.id).all()}
        clean_ids = []
        seen = set()
        for item in raw_order:
            try:
                icid = int(item)
            except (TypeError, ValueError):
                continue
            if icid in valid_ids and icid not in seen:
                clean_ids.append(icid)
                seen.add(icid)

        if not clean_ids:
            return jsonify({'success': False, 'message': 'Geçerli içerik bulunamadı.'}), 400

        Settings.set(key, json.dumps(clean_ids))
        db.session.commit()
        return jsonify({'success': True, 'order': clean_ids, 'message': 'İçerik sıralaması kaydedildi.'}), 200
    except Exception as e:
        db.session.rollback()
        app.logger.error(f'İçerik sıralama hatası: {str(e)}')
        return jsonify({'success': False, 'message': 'Sıralama kaydedilirken hata oluştu.'}), 500


@app.route('/konu_ekleme/<int:id>/<int:sub_id>/<int:unite_id>/icerik_edit/<int:icerik_id>', methods=['GET', 'POST'])
@admin_required  # Sadece adminler yeni admin ekleyebilir
def edit_icerik(id, sub_id, unite_id, icerik_id):
    icerik = Icerik.query.get_or_404(icerik_id)
    unite = Unite.query.get_or_404(unite_id)
    form = IcerikForm()
    
    try:
        if form.validate_on_submit():
            
            # Eski içerikteki resimleri al
            old_images = set(get_image_urls_from_content(icerik.icerik))
            # Yeni içerikteki resimleri al
            new_images = set(get_image_urls_from_content(form.icerik.data))
            # Sadece bu içeriğe ait olup artık kullanılmayan resimleri bul
            unused_images = old_images - new_images
            
            # İçeriği güncelle
            new_slug = create_slug(form.baslik.data)
            if Icerik.query.filter(Icerik.slug == new_slug, Icerik.id != icerik.id).first():
                flash('Bu başlığa çok benzer bir içerik zaten mevcut (slug çakışması). Lütfen farklı bir başlık kullanın.', 'warning')
                return redirect(url_for('add_icerik', id=id, sub_id=sub_id, unite_id=unite_id))
            icerik.baslik = form.baslik.data
            icerik.icerik = form.icerik.data
            icerik.slug = new_slug
            icerik.meta_title = form.meta_title.data.strip() if form.meta_title.data and form.meta_title.data.strip() else None
            icerik.meta_description = form.meta_description.data.strip() if form.meta_description.data and form.meta_description.data.strip() else None
            icerik.meta_keywords = form.meta_keywords.data.strip() if form.meta_keywords.data and form.meta_keywords.data.strip() else None
            
            # Değişiklikleri kaydet
            db.session.commit()

            # 🔍 IndexNow: Güncellenen içeriği bildir
            try:
                ders = unite.ders if unite else None
                sinif = ders.sinif if ders else None
                if sinif and ders and unite and icerik.slug:
                    IndexNowService.notify_content_change(
                        sinif_slug=sinif.slug,
                        ders_slug=ders.slug,
                        unite_slug=unite.slug,
                        icerik_slug=icerik.slug,
                        background=True
                    )
            except Exception as ex:
                app.logger.warning(f"IndexNow edit_icerik bildirim hatası: {ex}")
            
            # Kullanılmayan resimleri sil
            delete_image_files(unused_images, exclude_icerik_id=icerik.id)
            
            flash('İçerik başarıyla güncellendi!', 'success')
            return redirect(url_for('add_icerik', id=id, sub_id=sub_id, unite_id=unite_id))
            
        elif request.method == 'GET':
            form.baslik.data = icerik.baslik
            form.icerik.data = icerik.icerik
            
            # SEO alanları: Mevcut varsa onu doldur, yoksa otomatik üretileni form kutusuna öneri olarak yaz
            seo_suggest = get_content_seo(icerik, unite_obj=unite)
            form.meta_title.data = icerik.meta_title if (icerik.meta_title and icerik.meta_title.strip()) else seo_suggest['title']
            form.meta_description.data = icerik.meta_description if (icerik.meta_description and icerik.meta_description.strip()) else seo_suggest['description']
            form.meta_keywords.data = icerik.meta_keywords if (icerik.meta_keywords and icerik.meta_keywords.strip()) else seo_suggest['keywords']
            
    except SQLAlchemyError as e:
        db.session.rollback()
        flash('Güncelleme sırasında bir hata oluştu!', 'error')
        app.logger.error(f'DB Hatası: {str(e)}')
    
    return render_template('update_icerik.html', form=form, icerik=icerik, unite=unite, id=id, sub_id=sub_id, unite_id=unite_id,kaydedilmis_icerik=icerik.icerik)


@app.route('/konu_ekleme/<int:id>/<int:sub_id>/<int:unite_id>/icerik_delete/<int:icerik_id>', methods=['GET', 'POST'])
@admin_required  # Sadece adminler yeni admin ekleyebilir
def delete_icerik(id, sub_id, unite_id, icerik_id):
    try:
        # İçeriği bul
        icerik = Icerik.query.get_or_404(icerik_id)

        # IndexNow için silinmeden önce slug bilgilerini al
        del_sinif_slug = None
        del_ders_slug = None
        del_unite_slug = None
        del_icerik_slug = icerik.slug
        try:
            if icerik.unite and icerik.unite.ders and icerik.unite.ders.sinif:
                del_sinif_slug = icerik.unite.ders.sinif.slug
                del_ders_slug = icerik.unite.ders.slug
                del_unite_slug = icerik.unite.slug
        except Exception:
            pass
        
        # Önce bu içeriğe bağlı soruları bul
        bagli_sorular = Soru.query.filter_by(icerik_id=icerik_id).all()
        
        # Bağlı soruların resimlerini sil
        for soru in bagli_sorular:
            if soru.soru_resim:
                image_path = _abspath_join(app.config['SORU_UPLOAD_FOLDER'], soru.soru_resim)
                if is_within_directory(app.config['SORU_UPLOAD_FOLDER'], image_path) and os.path.exists(image_path):
                    os.remove(image_path)
            
            # Soruyu veritabanından sil
            db.session.delete(soru)
        
        # İçerikteki resimleri bul ve sil
        image_urls = get_image_urls_from_content(icerik.icerik)
        delete_image_files(image_urls, exclude_icerik_id=icerik_id)
        
        # İçeriği sil
        db.session.delete(icerik)
        db.session.commit()
        _prune_order_setting(f'icerik_order:{unite_id}', icerik_id)

        # 🔍 IndexNow: Silinen içeriği bildir
        if del_sinif_slug and del_ders_slug and del_unite_slug and del_icerik_slug:
            try:
                IndexNowService.notify_content_change(
                    sinif_slug=del_sinif_slug,
                    ders_slug=del_ders_slug,
                    unite_slug=del_unite_slug,
                    icerik_slug=del_icerik_slug,
                    background=True
                )
            except Exception as ex:
                app.logger.warning(f"IndexNow delete_icerik bildirim hatası: {ex}")
        
        flash('İçerik ve bağlı tüm sorular başarıyla silindi!', 'success')
        return redirect(url_for('add_icerik', id=id, sub_id=sub_id, unite_id=unite_id))
        
    except SQLAlchemyError as e:
        db.session.rollback()
        flash('Silme sırasında bir hata oluştu!', 'danger')
        app.logger.error(f'DB Hatası: {str(e)}')
        return redirect(url_for('add_icerik', id=id, sub_id=sub_id, unite_id=unite_id))
    
    
## Soru Ekleme Bölümü


@app.route('/soru_ekleme', methods=['GET', 'POST'])
@admin_required
def add_soru():
    """Admin - Soru Ekleme (AJAX / Klasik Uyumlu)"""
    is_ajax = request.headers.get('X-Requested-With') == 'XMLHttpRequest' or 'application/json' in request.headers.get('Accept', '')
    
    def return_error(message, status_code=400):
        if is_ajax:
            return jsonify({'success': False, 'message': message}), status_code
        flash(message, 'danger')
        return redirect(request.url)

    try:
        form = SoruEkleForm()

        # ✅ Başlangıç seçeneklerini güvenli şekilde ayarla
        try:
            siniflar = get_ordered_siniflar()
            form.sinif.choices = [(0, 'Sınıf Seçiniz')] + [(s.id, s.sinif) for s in siniflar]
        except Exception as e:
            app.logger.error(f"Sınıf seçenekleri yükleme hatası: {str(e)}")
            form.sinif.choices = [(0, 'Sınıf Seçiniz')]
            
        form.ders.choices = [(0, 'Önce Sınıf Seçiniz')]
        form.unite.choices = [(0, 'Önce Ders Seçiniz')]
        form.icerik.choices = [(0, 'Önce Ünite Seçiniz')]

        if request.method == 'POST':
            # ✅ POST isteğinde seçili değerlere göre choices'ları güvenli güncelle
            sinif_id = SecurityService.sanitize_input(str(form.sinif.data), 10) if form.sinif.data else None
            ders_id = SecurityService.sanitize_input(str(form.ders.data), 10) if form.ders.data else None
            unite_id = SecurityService.sanitize_input(str(form.unite.data), 10) if form.unite.data else None
            
            # ✅ Sınıf seçimi güvenli kontrolü
            if sinif_id and sinif_id.isdigit():
                try:
                    dersler = get_ordered_dersler(int(sinif_id))
                    form.ders.choices = [(0, 'Ders Seçiniz')] + [(d.id, d.ders_adi) for d in dersler]
                except Exception as e:
                    app.logger.error(f"Ders seçenekleri yükleme hatası: {str(e)}")
                    form.ders.choices = [(0, 'Ders Seçiniz')]
            
            # ✅ Ders seçimi güvenli kontrolü
            if ders_id and ders_id.isdigit():
                try:
                    uniteler = get_ordered_uniteler(int(ders_id))
                    form.unite.choices = [(0, 'Ünite Seçiniz')] + [(u.id, u.unite) for u in uniteler]
                except Exception as e:
                    app.logger.error(f"Ünite seçenekleri yükleme hatası: {str(e)}")
                    form.unite.choices = [(0, 'Ünite Seçiniz')]
            
            # ✅ Ünite seçimi güvenli kontrolü
            if unite_id and unite_id.isdigit():
                try:
                    icerikler = get_ordered_icerikler(int(unite_id))
                    form.icerik.choices = [(0, 'İçerik Seçiniz')] + [(i.id, i.baslik) for i in icerikler]
                except Exception as e:
                    app.logger.error(f"İçerik seçenekleri yükleme hatası: {str(e)}")
                    form.icerik.choices = [(0, 'İçerik Seçiniz')]

        if form.validate_on_submit():
            try:
                # ✅ Dosya varlık kontrolü
                if 'soru' not in request.files:
                    return return_error('Soru resmi yüklenmedi!')
                
                file = request.files['soru']
                if file.filename == '':
                    return return_error('Dosya seçilmedi!')
                
                # ✅ Dosya güvenlik kontrolü
                if not file or not allowed_file(file.filename):
                    return return_error('İzin verilmeyen dosya türü! Sadece JPG, JPEG, PNG, GIF dosyaları yüklenebilir.')
                
                # ✅ Dosya boyutu kontrolü (5MB maksimum)
                file.seek(0, 2)  # Dosya sonuna git
                file_size = file.tell()
                file.seek(0)  # Başa dön
                
                if file_size > 5 * 1024 * 1024:  # 5MB
                    return return_error("Dosya boyutu 5MB'dan büyük olamaz!")
                
                # ✅ Form verilerini güvenli şekilde al
                cevap = SecurityService.sanitize_input(form.cevap.data, 10)
                unite_id = form.unite.data
                icerik_id = form.icerik.data
                
                # ✅ Cevap doğrulama - sadece A-E harfleri
                if not cevap or cevap.upper() not in ['A', 'B', 'C', 'D', 'E']:
                    return return_error('Geçersiz cevap seçimi! Cevap A, B, C, D veya E olmalıdır.')
                
                # ✅ İlişki doğrulama - unite ve icerik uyumlu mu?
                if unite_id and icerik_id:
                    icerik_check = Icerik.query.filter_by(id=icerik_id, unite_id=unite_id).first()
                    if not icerik_check:
                        return return_error('Seçilen ünite ve içerik uyumsuz!')
                
                # ✅ Güvenli dosya adı oluştur
                filename = secure_filename(file.filename)
                timestamp = datetime.utcnow().strftime('%Y%m%d_%H%M%S')
                unique_filename = f"{timestamp}_{filename}"
                
                # ✅ Dosya kaydetme yolu kontrolü
                upload_path = _abspath_join(app.config['SORU_UPLOAD_FOLDER'], unique_filename)

                # Dosya yolu güvenlik kontrolü
                if not is_within_directory(app.config['SORU_UPLOAD_FOLDER'], upload_path):
                    return return_error('Güvenlik hatası: Geçersiz dosya yolu!')

                # ✅ Dosyayı güvenli şekilde kaydet
                file.save(upload_path)
                
                # ✅ Video yükleme kontrolü (opsiyonel)
                video_path = None
                if form.video.data and form.video.data.filename:
                    video_file = form.video.data
                    if allowed_video_file(video_file.filename):
                        video_filename = secure_filename(video_file.filename)
                        video_unique_filename = f"{datetime.utcnow().strftime('%Y%m%d%H%M%S')}_video_{video_filename}"
                        video_upload_path = _abspath_join(app.config['VIDEO_UPLOAD_FOLDER'], video_unique_filename)
                        if not is_within_directory(app.config['VIDEO_UPLOAD_FOLDER'], video_upload_path):
                            return return_error('Güvenlik hatası: Geçersiz video yolu!')
                        video_file.save(video_upload_path)
                        video_path = video_unique_filename
                    else:
                        return return_error('Geçersiz video formatı. Sadece MP4 desteklenir.')
                
                # ✅ Çözüm resmi yükleme kontrolü (opsiyonel)
                cozum_path = None
                if form.cozum_resim.data and form.cozum_resim.data.filename:
                    cozum_file = form.cozum_resim.data
                    if allowed_file(cozum_file.filename):
                        cozum_filename = secure_filename(cozum_file.filename)
                        cozum_unique_filename = f"{datetime.utcnow().strftime('%Y%m%d%H%M%S')}_cozum_{cozum_filename}"
                        cozum_upload_path = _abspath_join(app.config['COZUM_UPLOAD_FOLDER'], cozum_unique_filename)
                        if not is_within_directory(app.config['COZUM_UPLOAD_FOLDER'], cozum_upload_path):
                            return return_error('Güvenlik hatası: Geçersiz çözüm resmi yolu!')
                        cozum_file.save(cozum_upload_path)
                        cozum_path = cozum_unique_filename
                    else:
                        return return_error('Geçersiz çözüm resmi formatı.')
                
                # ✅ Soru nesnesini oluştur
                soru = Soru(
                    soru_resim=unique_filename,
                    cevap=cevap.upper(),  # Büyük harfe çevir
                    unite_id=unite_id,
                    icerik_id=icerik_id,
                    video_path=video_path,
                    cozum_resim=cozum_path
                )
                
                db.session.add(soru)
                db.session.commit()
                
                # ✅ Güvenli log yazma
                app.logger.info(f"Admin {current_user.id} added question - Unite: {unite_id}, Content: {icerik_id}, Answer: {cevap}")
                
                if is_ajax:
                    return jsonify({
                        'success': True,
                        'message': f'Soru başarıyla eklendi! (Ref: {soru.reference_code})',
                        'reference_code': soru.reference_code,
                        'soru_id': soru.id
                    })
                
                flash('Soru başarıyla eklendi!', 'success')
                return redirect(url_for('add_soru'))
                
            except Exception as e:
                db.session.rollback()

                # ✅ Hata durumunda dosyaları temizle
                if 'unique_filename' in locals():
                    try:
                        error_file_path = _abspath_join(app.config['SORU_UPLOAD_FOLDER'], unique_filename)
                        if is_within_directory(app.config['SORU_UPLOAD_FOLDER'], error_file_path) and os.path.exists(error_file_path):
                            os.remove(error_file_path)
                    except Exception:
                        pass

                # Video ve çözüm dosyalarını da temizle
                if 'video_unique_filename' in locals():
                    try:
                        error_video_path = _abspath_join(app.config['VIDEO_UPLOAD_FOLDER'], video_unique_filename)
                        if is_within_directory(app.config['VIDEO_UPLOAD_FOLDER'], error_video_path) and os.path.exists(error_video_path):
                            os.remove(error_video_path)
                    except Exception:
                        pass

                if 'cozum_unique_filename' in locals():
                    try:
                        error_cozum_path = _abspath_join(app.config['COZUM_UPLOAD_FOLDER'], cozum_unique_filename)
                        if is_within_directory(app.config['COZUM_UPLOAD_FOLDER'], error_cozum_path) and os.path.exists(error_cozum_path):
                            os.remove(error_cozum_path)
                    except Exception:
                        pass

                app.logger.error(f"Question adding error: {str(e)}")
                app.logger.error(traceback.format_exc())
                return return_error('Soru eklenirken bir hata oluştu. Lütfen daha sonra tekrar deneyiniz.', 500)

        # ✅ Form validation hataları
        if request.method == 'POST' and form.errors:
            error_messages = []
            for field, errors in form.errors.items():
                field_label = getattr(form, field).label.text if hasattr(form, field) and hasattr(getattr(form, field), 'label') else field
                for error in errors:
                    error_messages.append(f'{field_label}: {error}')
            if is_ajax:
                return jsonify({'success': False, 'message': ' | '.join(error_messages)}), 400
            for err in error_messages:
                flash(err, 'danger')

        return render_template('add_soru.html', 
                             form=form,
                             title='Soru Ekleme')
                             
    except Exception as e:
        db.session.rollback()
        app.logger.error(f"Add question page error: {str(e)}")
        app.logger.error(traceback.format_exc())
        flash('Sayfa yüklenirken hata oluştu.', 'danger')
        return redirect(url_for('admin'))
    
    

def _resolve_slide_button_url(form):
    """Slayt formundan güvenli ve tutarlı buton URL'si üretir."""
    url_type = form.button_url.data or ''
    if url_type == 'custom':
        return (form.custom_url.data or '').strip()
    if url_type == 'tel':
        phone = (form.phone_number.data or '').replace(' ', '').replace('-', '').strip()
        return f"tel:{phone}" if phone else ''
    if url_type == 'whatsapp':
        phone = (form.phone_number.data or '').replace(' ', '').replace('-', '').strip()
        if not phone:
            return ''
        if not phone.startswith('90'):
            phone = '90' + phone.lstrip('0')
        return f"https://wa.me/{phone}"
    return url_type


def _save_slide_image(image_file):
    """Slayt görselini uzantı/boyut doğrulaması ve benzersiz adla kaydeder."""
    import uuid
    allowed_exts = {'jpg', 'jpeg', 'png', 'webp'}
    orig_name = secure_filename(image_file.filename or '')
    ext = orig_name.rsplit('.', 1)[-1].lower() if '.' in orig_name else ''
    if ext not in allowed_exts:
        raise ValueError('Sadece JPG, PNG veya WebP görsel yükleyebilirsiniz.')

    stream = image_file.stream
    stream.seek(0, os.SEEK_END)
    size_bytes = stream.tell()
    stream.seek(0)
    if size_bytes > 5 * 1024 * 1024:
        raise ValueError('Görsel boyutu en fazla 5 MB olabilir.')

    upload_folder = os.path.join(current_app.root_path, 'static', 'homepage_slides')
    os.makedirs(upload_folder, exist_ok=True)
    stem = (orig_name.rsplit('.', 1)[0] or 'slide')[:40]
    unique_prefix = uuid.uuid4().hex[:12]

    try:
        from PIL import Image
        img = Image.open(stream)
        if img.mode in ('RGBA', 'LA') or (img.mode == 'P' and 'transparency' in img.info):
            img = img.convert('RGBA')
        else:
            img = img.convert('RGB')
        if img.width > 1400:
            new_height = int((1400 / img.width) * img.height)
            img = img.resize((1400, new_height), Image.LANCZOS)
        out_name = f"{unique_prefix}_{stem}.webp"
        img.save(os.path.join(upload_folder, out_name), 'WEBP', quality=82, method=6)
        return out_name
    except ImportError:
        stream.seek(0)
        out_name = f"{unique_prefix}_{stem}.{ext}"
        image_file.save(os.path.join(upload_folder, out_name))
        return out_name


@app.route(f'{app.config["ADMIN_URL_PREFIX"]}/homepage-slide/add', methods=['GET', 'POST'])
@admin_required
def add_homepage_slide():
    form = HomepageSlideForm()
    if form.validate_on_submit():
        image_path = None
        image_file = form.image.data
        if image_file and getattr(image_file, 'filename', ''):
            try:
                image_path = _save_slide_image(image_file)
            except ValueError as err:
                flash(str(err), 'danger')
                return render_template('admin/add_homepage_slide.html', form=form)

        button_url = _resolve_slide_button_url(form)

        slide = HomepageSlide(
            title=form.title.data,
            description=form.description.data,
            image_path=image_path,
            button_text=form.button_text.data,
            button_url=button_url,
            badge_text=form.badge_text.data,
            badge_color=form.badge_color.data,
            slide_type=form.slide_type.data,
            order=form.order.data or 0,
            is_active=form.is_active.data
        )
        db.session.add(slide)
        db.session.commit()
        flash('Slayt başarıyla eklendi!', 'success')
        return redirect(url_for('list_homepage_slides'))
    return render_template('admin/add_homepage_slide.html', form=form)


@app.route(f'{app.config["ADMIN_URL_PREFIX"]}/homepage-slides')
@admin_required
def list_homepage_slides():
    slides = HomepageSlide.query.order_by(HomepageSlide.order.asc()).all()
    return render_template('admin/list_homepage_slides.html', slides=slides)


@app.route(f'{app.config["ADMIN_URL_PREFIX"]}/homepage-slide/<int:slide_id>/edit', methods=['GET', 'POST'])
@admin_required
def edit_homepage_slide(slide_id):
    slide = HomepageSlide.query.get_or_404(slide_id)
    form = HomepageSlideForm(obj=slide)

    if form.validate_on_submit():
        image_file = form.image.data
        if image_file and getattr(image_file, 'filename', ''):
            try:
                new_filename = _save_slide_image(image_file)
            except ValueError as err:
                flash(str(err), 'danger')
                return render_template('admin/edit_homepage_slide.html', form=form, slide=slide)
            if slide.image_path:
                old_image_path = os.path.join(current_app.root_path, 'static', 'homepage_slides', slide.image_path)
                if os.path.exists(old_image_path):
                    os.remove(old_image_path)
            slide.image_path = new_filename
        elif form.remove_image.data and slide.image_path:
            old_image_path = os.path.join(current_app.root_path, 'static', 'homepage_slides', slide.image_path)
            if os.path.exists(old_image_path):
                os.remove(old_image_path)
            slide.image_path = None

        slide.title = form.title.data
        slide.description = form.description.data
        slide.button_text = form.button_text.data
        slide.button_url = _resolve_slide_button_url(form)
        slide.badge_text = form.badge_text.data
        slide.badge_color = form.badge_color.data
        slide.slide_type = form.slide_type.data
        slide.order = form.order.data or 0
        slide.is_active = form.is_active.data

        db.session.commit()
        flash('Slayt başarıyla güncellendi!', 'success')
        return redirect(url_for('list_homepage_slides'))

    elif request.method == 'GET':
        known_urls = [choice[0] for choice in form.button_url.choices]
        if slide.button_url:
            if slide.button_url.startswith('tel:'):
                form.button_url.data = 'tel'
                form.phone_number.data = slide.button_url[4:]
            elif slide.button_url.startswith('https://wa.me/'):
                form.button_url.data = 'whatsapp'
                form.phone_number.data = slide.button_url.replace('https://wa.me/', '', 1)
            elif slide.button_url not in known_urls:
                form.button_url.data = 'custom'
                form.custom_url.data = slide.button_url

    return render_template('admin/edit_homepage_slide.html', form=form, slide=slide)


@app.route(f'{app.config["ADMIN_URL_PREFIX"]}/homepage-slide/<int:slide_id>/toggle', methods=['POST'])
@admin_required
def toggle_homepage_slide(slide_id):
    slide = HomepageSlide.query.get_or_404(slide_id)
    slide.is_active = not bool(slide.is_active)
    db.session.commit()
    flash(f"Slayt {'aktif' if slide.is_active else 'pasif'} hale getirildi.", 'success')
    return redirect(url_for('list_homepage_slides'))


@app.route(f'{app.config["ADMIN_URL_PREFIX"]}/homepage-slide/<int:slide_id>/delete', methods=['POST'])
@admin_required
def delete_homepage_slide(slide_id):
    slide = HomepageSlide.query.get_or_404(slide_id)
    if slide.image_path:
        image_path = os.path.join(current_app.root_path, 'static', 'homepage_slides', slide.image_path)
        if os.path.exists(image_path):
            os.remove(image_path)
    db.session.delete(slide)
    db.session.commit()
    flash('Slayt başarıyla silindi!', 'success')
    return redirect(url_for('list_homepage_slides'))



@app.route(f'{app.config["ADMIN_URL_PREFIX"]}/student/<int:student_id>')
@admin_required
def admin_student_detail(student_id):
    """Admin - Öğrenci Detay Sayfası"""
    try:
        default_stats = {
            'subject_completion_stats': {'subjects': [], 'overall_completion': 0},
            'question_analytics': {'subject_stats': [], 'weak_topics': []},
            'performance_trends': {'daily_performance': [], 'weekly_trend': []},
            'time_analytics': {
                'total_time': {'hours': 0, 'minutes': 0},
                'recent_time': {'hours': 0, 'minutes': 0},
                'avg_daily_time': {'hours': 0, 'minutes': 0},
                'active_days': 0
            },
            'risk_analysis': [],
            'achievement_summary': {
                'total_points': 0,
                'total_questions': 0,
                'correct_answers': 0,
                'overall_success_rate': 0
            }
        }

        # ✅ Güvenli ID kontrolü
        if student_id <= 0:
            flash('Geçersiz öğrenci ID.', 'danger')
            return redirect(url_for('admin_students'))
        
        # ✅ Öğrenci varlık kontrolü - sadece 'user' rolü
        student = User.query.filter_by(id=student_id, role='user').first()
        if not student:
            flash('Öğrenci bulunamadı.', 'danger')
            app.logger.warning(f"Admin {current_user.id} attempted to access non-existent student {student_id}")
            return redirect(url_for('admin_students'))
        
        # ✅ İstatistik servisi - güvenli çağrı
        try:
            stats_service = StudentStatisticsService(student_id)
            comprehensive_stats = stats_service.get_comprehensive_stats()
        except Exception as e:
            app.logger.error(f"Statistics service error for student {student_id}: {str(e)}")
            comprehensive_stats = default_stats.copy()

        # Servis None/eksik payload dönerse template kırılmasın.
        if not comprehensive_stats or not isinstance(comprehensive_stats, dict):
            comprehensive_stats = default_stats.copy()
        else:
            for key, value in default_stats.items():
                if key not in comprehensive_stats or comprehensive_stats[key] is None:
                    comprehensive_stats[key] = value
        
        # ✅ Leaderboard servisi - güvenli fallback
        student_leaderboard = None
        try:
            leaderboard_service = LeaderboardService()
            student_leaderboard = leaderboard_service.get_student_leaderboard_data(student_id)
            
            # Güvenli leaderboard yapısı kontrolü
            if not student_leaderboard or not isinstance(student_leaderboard, dict):
                student_leaderboard = None
                
        except Exception as e:
            app.logger.error(f"Leaderboard service error for student {student_id}: {str(e)}")
            student_leaderboard = None
        
        # ✅ Fallback leaderboard yapısı
        if not student_leaderboard:
            student_leaderboard = {
                'daily': {'general': {'my_rank': '?', 'my_points': 0}},
                'weekly': {'general': {'my_rank': '?', 'my_points': 0}}, 
                'monthly': {'general': {'my_rank': '?', 'my_points': 0}},
                'all_time': {'general': {'my_rank': '?', 'my_points': 0}},
                'user_info': {
                    'competition_group_name': f'{student.class_no}. Sınıf Grubu' if student.class_no else 'Standart Grup',
                    'competing_classes': [f"{student.class_no}. Sınıf"] if student.class_no else ['Sınıf Bilgisi Yok'],
                    'school_name': student.school.name if student.school else 'Belirtilmemiş',
                    'district_name': student.school.district.name if student.school and student.school.district else 'Belirtilmemiş',
                    'province_name': student.school.district.province.name if student.school and student.school.district and student.school.district.province else 'Belirtilmemiş'
                }
            }
        
        # ✅ YENİ: Kullanıcı Login Loglarını Al (Son 100 kayıt)
        login_logs = []
        try:
            login_logs = UserLoginLog.query.filter_by(user_id=student_id)\
                .order_by(UserLoginLog.action_date.desc())\
                .limit(100)\
                .all()
        except Exception as e:
            app.logger.error(f"Login logs error for student {student_id}: {str(e)}")
            login_logs = []
        
        # ✅ YENİ: Sözleşme Onaylarını Al (KVKK Uyumu)
        user_consents = []
        try:
            user_consents = UserConsent.query.filter_by(user_id=student_id)\
                .order_by(UserConsent.accepted_at.desc())\
                .all()
        except Exception as e:
            app.logger.error(f"User consents error for student {student_id}: {str(e)}")
            user_consents = []
        
        # ✅ YENİ: Log istatistikleri
        log_stats = {
            'total_logs': len(login_logs),
            'successful_logins': len([l for l in login_logs if l.action_type == LogActionType.LOGIN and l.success]),
            'failed_logins': len([l for l in login_logs if l.action_type == LogActionType.FAILED_LOGIN]),
            'unique_ips': len(set([l.ip_address for l in login_logs if l.ip_address])),
            'last_login': None,
            'last_login_ip': None,
            'total_consents': len(user_consents),  # ✅ Sözleşme sayısı
            'withdrawn_consents': len([c for c in user_consents if c.withdrawn_at])  # ✅ Geri çekilen sözleşmeler
        }
        
        # Son başarılı giriş bilgisi
        last_successful_login = next(
            (l for l in login_logs if l.action_type == LogActionType.LOGIN and l.success), 
            None
        )
        if last_successful_login:
            log_stats['last_login'] = last_successful_login.action_date
            log_stats['last_login_ip'] = last_successful_login.ip_address
        
        # ✅ Güvenli öğrenci JSON verisi
        student_json = {
            "id": student.id,
            "username": SecurityService.sanitize_input(student.username, 50),
            "first_name": SecurityService.sanitize_input(student.first_name, 50) if student.first_name else None,
            "last_name": SecurityService.sanitize_input(student.last_name, 50) if student.last_name else None,
            "class_no": SecurityService.sanitize_input(str(student.class_no), 10) if student.class_no else None,
            "class_name": SecurityService.sanitize_input(student.class_name, 10) if student.class_name else None,
            "school_name": student.school.name if student.school else None,
            "email": student.email,
            "profile_completed": student.profile_completed,
            "is_active": getattr(student, 'is_active', True),
            "date_created": student.date_created.strftime('%Y-%m-%d') if student.date_created else None,
            # ✅ YENİ: IP bilgileri
            "registration_ip": student.registration_ip,
            "last_login_ip": student.last_login_ip
        }
        
        # ✅ Son aktivite bilgileri (güvenli)
        try:
            last_login = db.session.query(UserProgress.tarih).filter_by(
                user_id=student_id
            ).order_by(UserProgress.tarih.desc()).first()
            
            if last_login:
                student_json["last_activity"] = last_login[0].strftime('%Y-%m-%d %H:%M')
            else:
                student_json["last_activity"] = "Hiç aktivite yok"
                
        except Exception as e:
            app.logger.error(f"Last activity query error: {str(e)}")
            student_json["last_activity"] = "Belirlenemedi"
        
        # ✅ Güvenli log yazma - kişisel bilgi yok
        app.logger.info(f"Admin {current_user.id} viewed student detail - Student ID: {student_id}, Has Stats: {bool(comprehensive_stats)}")
        
        return render_template('admin_student_detail.html',
                            student=student,
                            student_json=student_json,
                            stats=comprehensive_stats,
                            leaderboard=student_leaderboard,
                            login_logs=login_logs,  # ✅ YENİ
                            log_stats=log_stats,    # ✅ YENİ
                            user_consents=user_consents,  # ✅ YENİ: Sözleşme onayları
                            ConsentType=ConsentType,  # ✅ YENİ: Template'de kullanmak için
                            LogActionType=LogActionType,  # ✅ YENİ: Template'de kullanmak için
                            title=f'Öğrenci Detayı - {student.username}')
                             
    except Exception as e:
        app.logger.error(f"Admin student detail error: {str(e)}")
        app.logger.error(traceback.format_exc())
        flash('Öğrenci detayları yüklenirken hata oluştu.', 'danger')
        return redirect(url_for('admin_students'))
    


@app.route(f'{app.config["ADMIN_URL_PREFIX"]}/students/bulk-action', methods=['POST'])
@admin_required
def admin_students_bulk_action():
    """Admin - Öğrenciler Toplu İşlem"""
    try:
        form = BulkActionForm()
        
        if form.validate_on_submit():
            # ✅ Input sanitization
            action = SecurityService.sanitize_input(form.action.data, 50)
            student_ids = request.form.getlist('student_ids')
            
            # ✅ Güvenlik kontrolleri
            if not action or action not in ['activate', 'deactivate', 'delete', 'complete_profile', 'change_class']:
                flash('Geçersiz işlem türü.', 'danger')
                return redirect(url_for('admin_students'))
            
            if not student_ids:
                flash('Lütfen işlem yapılacak öğrencileri seçin.', 'warning')
                return redirect(url_for('admin_students'))
            
            # ✅ Student ID'leri sayısal kontrolü
            try:
                student_ids = [int(sid) for sid in student_ids if str(sid).isdigit()]
            except (ValueError, TypeError):
                flash('Geçersiz öğrenci ID formatı.', 'danger')
                return redirect(url_for('admin_students'))
            
            # ✅ Maximum işlem sayısı kontrolü
            if len(student_ids) > 100:
                flash('Tek seferde en fazla 100 öğrenci seçebilirsiniz.', 'warning')
                return redirect(url_for('admin_students'))
            
            # ✅ Sadece 'user' rolündeki öğrencileri getir
            students = User.query.filter(
                User.id.in_(student_ids), 
                User.role == 'user'
            ).all()
            
            if not students:
                flash('Seçilen öğrenciler bulunamadı veya erişim yetkiniz yok.', 'warning')
                return redirect(url_for('admin_students'))
            
            # ✅ Güvenli işlem uygulaması
            processed_count = 0
            
            if action == 'activate':
                for student in students:
                    student.is_active = True
                    processed_count += 1
                flash(f'{processed_count} öğrenci aktif yapıldı.', 'success')
                
            elif action == 'deactivate':
                for student in students:
                    student.is_active = False
                    processed_count += 1
                flash(f'{processed_count} öğrenci pasif yapıldı.', 'success')
                
            elif action == 'delete':
                # ✅ Güvenlik: Admin kendini silemez
                admin_ids = [s.id for s in students if s.role == 'admin']
                if admin_ids:
                    flash('Admin hesapları silinemez.', 'danger')
                    return redirect(url_for('admin_students'))
                
                
            elif action == 'complete_profile':
                for student in students:
                    student.profile_completed = True
                    student.profile_completed_date = datetime.utcnow()
                    processed_count += 1
                flash(f'{processed_count} öğrencinin profili tamamlanmış olarak işaretlendi.', 'success')
                
            elif action == 'change_class':
                # ✅ Yeni sınıf verisi güvenli kontrolü
                new_class = SecurityService.sanitize_input(form.new_class.data, 10)
                
                # İzin verilen sınıf listesi
                allowed_classes = ['5', '6', '7', '8', '9', '10', '11', '12', 'LGS', 'TYT', 'AYT']
                
                if not new_class or new_class not in allowed_classes:
                    flash('Geçerli bir sınıf seçmelisiniz.', 'warning')
                    return redirect(url_for('admin_students'))
                
                for student in students:
                    student.class_no = new_class
                    processed_count += 1
                flash(f'{processed_count} öğrencinin sınıfı {new_class} olarak değiştirildi.', 'success')
            
            # ✅ Güvenli log yazma
            app.logger.info(f"Admin {current_user.id} performed bulk action '{action}' on {processed_count} students")
            
            db.session.commit()
        else:
            # Form validation hatası
            for field, errors in form.errors.items():
                for error in errors:
                    flash(f'{field}: {error}', 'danger')
        
        return redirect(url_for('admin_students'))
        
    except Exception as e:
        db.session.rollback()
        app.logger.error(f"Admin bulk action error: {str(e)}")
        app.logger.error(traceback.format_exc())
        flash('Toplu işlem sırasında hata oluştu.', 'danger')
        return redirect(url_for('admin_students'))
    
    
    


@app.route(f'{app.config["ADMIN_URL_PREFIX"]}/student/<int:student_id>/edit', methods=['GET', 'POST'])
@admin_required
def admin_student_edit(student_id):
    """Admin - Öğrenci Düzenleme"""
    try:
        # ✅ Güvenli ID kontrolü
        if student_id <= 0:
            flash('Geçersiz öğrenci ID.', 'danger')
            return redirect(url_for('admin_students'))
        
        # ✅ Öğrenci varlık kontrolü - sadece 'user' rolü
        student = User.query.filter_by(id=student_id, role='user').first()
        if not student:
            flash('Öğrenci bulunamadı.', 'danger')
            app.logger.warning(f"Admin {current_user.id} attempted to edit non-existent student {student_id}")
            return redirect(url_for('admin_students'))
        
        # ✅ Form oluştur ve güvenli seçenekler ekle
        form = AdminStudentEditForm(obj=student)
        
        # ✅ Sınıf seçenekleri - izin verilen değerler
        allowed_classes = ['5', '6', '7', '8', '9', '10', '11', '12', 'LGS', 'TYT', 'AYT']
        form.class_no.choices = [('', 'Sınıf Seçiniz')] + [
            (cls, f'{cls}. Sınıf' if cls.isdigit() else f'{cls} Hazırlık') 
            for cls in allowed_classes
        ]
        
        # ✅ Coğrafi filtre seçenekleri (cache destekli, Türkçe sıralı)
        try:
            province_choices = cache.get('admin_student_edit_province_choices_v2')
            if not province_choices:
                provinces = _get_sorted_provinces()
                province_choices = [(0, 'İl Seçiniz')] + [(p.id, p.name) for p in provinces]
                cache.set('admin_student_edit_province_choices_v2', province_choices, timeout=1800)
            form.province_id.choices = province_choices
        except Exception as e:
            app.logger.error(f"Province options loading error: {str(e)}")
            form.province_id.choices = [(0, 'İl Seçiniz')]

        try:
            school_type_choices = cache.get('admin_student_edit_school_type_choices_v2')
            if not school_type_choices:
                school_types = SchoolType.query.all()
                school_types.sort(key=lambda st: _turkish_sort_key(st.name))
                school_type_choices = [(0, 'Okul Türü Seçiniz')] + [(st.id, st.name) for st in school_types]
                cache.set('admin_student_edit_school_type_choices_v2', school_type_choices, timeout=1800)
            form.school_type_id.choices = school_type_choices
        except Exception as e:
            app.logger.error(f"School type options loading error: {str(e)}")
            form.school_type_id.choices = [(0, 'Okul Türü Seçiniz')]

        # GET'te mevcut okuldan zinciri doldur; POST'ta form değerlerini kullan.
        selected_province_id = 0
        selected_district_id = 0
        selected_school_type_id = 0
        selected_school_id = 0

        if request.method == 'POST':
            selected_province_id = form.province_id.data or 0
            selected_district_id = form.district_id.data or 0
            selected_school_type_id = form.school_type_id.data or 0
            selected_school_id = form.school_id.data or 0
        elif student.school and student.school.district:
            selected_school_id = student.school_id or 0
            selected_district_id = student.school.district_id or 0
            selected_province_id = student.school.district.province_id or 0
            selected_school_type_id = student.school.school_type_id or 0

        # İlçe seçenekleri
        if selected_province_id:
            try:
                districts = District.query.filter_by(province_id=selected_province_id).all()
                districts.sort(key=lambda d: _turkish_sort_key(d.name))
                form.district_id.choices = [(0, 'İlçe Seçiniz')] + [(d.id, d.name) for d in districts]
            except Exception as e:
                app.logger.error(f"District options loading error: {str(e)}")
                form.district_id.choices = [(0, 'İlçe Seçiniz')]
        else:
            form.district_id.choices = [(0, 'Önce il seçin')]

        # Okul seçenekleri
        if selected_district_id and selected_school_type_id:
            try:
                schools = School.query.filter_by(
                    district_id=selected_district_id,
                    school_type_id=selected_school_type_id
                ).all()
                schools.sort(key=lambda s: _turkish_sort_key(s.name))
                form.school_id.choices = [(0, 'Okul Seçiniz')] + [(s.id, s.name) for s in schools]
            except Exception as e:
                app.logger.error(f"School options loading error: {str(e)}")
                form.school_id.choices = [(0, 'Okul Seçiniz')]
        else:
            form.school_id.choices = [(0, 'Önce ilçe ve okul türü seçin')]

        if request.method == 'GET':
            form.province_id.data = selected_province_id
            form.district_id.data = selected_district_id
            form.school_type_id.data = selected_school_type_id
            form.school_id.data = selected_school_id
        
        if form.validate_on_submit():
            try:
                # ✅ Input sanitization
                new_username = SecurityService.sanitize_input(form.username.data, 50)
                new_email = SecurityService.sanitize_input(form.email.data, 100)
                new_first_name = SecurityService.sanitize_input(form.first_name.data, 50)
                new_last_name = SecurityService.sanitize_input(form.last_name.data, 50)
                new_class_name = SecurityService.sanitize_input(form.class_name.data, 50)
                
                # ✅ Sınıf doğrulama
                new_class_no = form.class_no.data
                if new_class_no and new_class_no not in allowed_classes:
                    flash('Geçersiz sınıf seçimi.', 'danger')
                    return redirect(url_for('admin_student_edit', student_id=student_id))
                
                # ✅ Okul ID doğrulama
                new_school_id = None
                if form.school_id.data and form.school_id.data > 0:
                    new_school_id = form.school_id.data
                    selected_district = form.district_id.data or 0
                    selected_school_type = form.school_type_id.data or 0

                    if not selected_district or not selected_school_type:
                        flash('Okul seçimi için ilçe ve okul türü seçmelisiniz.', 'danger')
                        return redirect(url_for('admin_student_edit', student_id=student_id))

                    school_match = School.query.filter_by(
                        id=new_school_id,
                        district_id=selected_district,
                        school_type_id=selected_school_type
                    ).first()
                    if not school_match:
                        flash('Geçersiz okul seçimi.', 'danger')
                        return redirect(url_for('admin_student_edit', student_id=student_id))
                
                # ✅ Username benzersizlik kontrolü
                if new_username != student.username:
                    existing_user = User.query.filter(
                        User.username == new_username,
                        User.id != student_id
                    ).first()
                    if existing_user:
                        flash('Bu kullanıcı adı zaten kullanılıyor.', 'danger')
                        return redirect(url_for('admin_student_edit', student_id=student_id))
                
                # ✅ Email benzersizlik kontrolü
                if new_email != student.email:
                    existing_email = User.query.filter(
                        User.email == new_email,
                        User.id != student_id
                    ).first()
                    if existing_email:
                        flash('Bu e-mail adresi zaten kullanılıyor.', 'danger')
                        return redirect(url_for('admin_student_edit', student_id=student_id))
                
                # ✅ Güvenli güncelleme
                old_data = {
                    'username': student.username,
                    'email': student.email,
                    'class_no': student.class_no,
                    'school_id': student.school_id
                }
                
                student.username = new_username
                student.email = new_email
                student.first_name = new_first_name
                student.last_name = new_last_name
                student.class_no = new_class_no
                student.class_name = new_class_name
                student.school_id = new_school_id
                student.profile_completed = form.profile_completed.data
                student.is_active = bool(form.is_active.data)
                
                # ✅ Şifre değişikliği - güvenli
                if form.password.data and len(form.password.data.strip()) > 0:
                    # Şifre gücü kontrolü
                    password = form.password.data.strip()
                    is_valid_password, password_errors = SecurityService.validate_password_strength(password)
                    if not is_valid_password:
                        flash(f"Şifre geçersiz: {'; '.join(password_errors)}", 'danger')
                        return redirect(url_for('admin_student_edit', student_id=student_id))
                    
                    student.password = bcrypt.generate_password_hash(password).decode('utf-8')
                
                db.session.commit()
                
                # ✅ Güvenli log yazma
                changes = []
                for key, old_value in old_data.items():
                    new_value = getattr(student, key)
                    if old_value != new_value:
                        changes.append(key)
                
                app.logger.info(f"Admin {current_user.id} updated student {student_id} - Changed fields: {changes}")
                
                flash(f'{student.username} başarıyla güncellendi.', 'success')
                return redirect(url_for('admin_student_detail', student_id=student.id))
                
            except Exception as e:
                db.session.rollback()
                app.logger.error(f"Student update error: {str(e)}")
                app.logger.error(traceback.format_exc())
                flash('Öğrenci güncellenirken hata oluştu.', 'danger')
        else:
            # ✅ Form validation hataları
            for field, errors in form.errors.items():
                for error in errors:
                    flash(f'{field}: {error}', 'danger')
        
        return render_template('admin_student_edit.html',
                             form=form,
                             student=student,
                             title=f'Öğrenci Düzenle - {student.username}')
                             
    except Exception as e:
        db.session.rollback()
        app.logger.error(f"Admin student edit error: {str(e)}")
        app.logger.error(traceback.format_exc())
        flash('Öğrenci düzenleme sayfası yüklenirken hata oluştu.', 'danger')
        return redirect(url_for('admin_students'))
    
    
    

@app.route(f'{app.config["ADMIN_URL_PREFIX"]}/student/<int:student_id>/delete', methods=['POST'])
@admin_required
def admin_student_delete(student_id):
    """Admin - Öğrenci Silme"""
    try:
        student = User.query.filter_by(id=student_id, role='user').first()
        if not student:
            flash('Öğrenci bulunamadı.', 'danger')
            return redirect(url_for('admin_students'))
        
        username = student.username
        db.session.delete(student)
        db.session.commit()
        
        flash(f'{username} başarıyla silindi.', 'success')
        return redirect(url_for('admin_students'))
        
    except Exception as e:
        db.session.rollback()
        app.logger.error(f"Student delete error: {str(e)}")
        flash('Öğrenci silinirken hata oluştu.', 'danger')
        return redirect(url_for('admin_students'))
    
    

    
@app.route(f'{app.config["ADMIN_URL_PREFIX"]}/provinces', methods=['GET', 'POST'])
@admin_required
def admin_provinces():
    """Admin - İl Yönetimi - Güvenli"""
    try:
        provinces = _get_sorted_provinces()
        
        if request.method == 'POST':
            # ✅ Input sanitization
            name = SecurityService.sanitize_input(request.form.get('name', '').strip(), 100)
            code = SecurityService.sanitize_input(request.form.get('code', '').strip(), 10)
            
            # ✅ Güvenlik kontrolleri
            if not name or not code:
                flash('İl adı ve kodu boş olamaz!', 'danger')
                return redirect(url_for('admin_provinces'))
            
            # ✅ Veri doğrulama
            if len(name) < 2:
                flash('İl adı en az 2 karakter olmalıdır.', 'warning')
                return redirect(url_for('admin_provinces'))
            
            if len(code) < 1 or len(code) > 3:
                flash('İl kodu 1-3 karakter arasında olmalıdır.', 'warning')
                return redirect(url_for('admin_provinces'))
            
            # ✅ Kod formatı kontrolü (sadece rakam)
            if not code.isdigit():
                flash('İl kodu sadece rakam içermelidir.', 'warning')
                return redirect(url_for('admin_provinces'))
            
            # ✅ Benzersizlik kontrolleri - güvenli sorgular
            existing_name = Province.query.filter_by(name=name).first()
            if existing_name:
                flash('Bu isimde bir il zaten mevcut!', 'warning')
                return redirect(url_for('admin_provinces'))
            
            existing_code = Province.query.filter_by(code=code).first()
            if existing_code:
                flash('Bu kodda bir il zaten mevcut!', 'warning')
                return redirect(url_for('admin_provinces'))
            
            try:
                # ✅ Güvenli il oluşturma
                province = Province(name=name, code=code)
                db.session.add(province)
                db.session.commit()
                
                # ✅ Güvenli log yazma
                app.logger.info(f"Admin {current_user.id} added province - Name: {name}, Code: {code}")
                
                flash('İl başarıyla eklendi!', 'success')
                return redirect(url_for('admin_provinces'))
                
            except Exception as e:
                db.session.rollback()
                app.logger.error(f"Province creation error: {str(e)}")
                flash('İl eklenirken bir hata oluştu.', 'danger')
                return redirect(url_for('admin_provinces'))
        
        return render_template('admin_provinces.html', 
                             provinces=provinces, 
                             title='İl Yönetimi')
                             
    except Exception as e:
        db.session.rollback()
        app.logger.error(f"Admin provinces error: {str(e)}")
        app.logger.error(traceback.format_exc())
        flash('Sayfa yüklenirken hata oluştu.', 'danger')
        return redirect(url_for('admin'))

@app.route(f'{app.config["ADMIN_URL_PREFIX"]}/province/<int:province_id>/edit', methods=['GET', 'POST'])
@admin_required
def admin_province_edit(province_id):
    """Admin - İl Düzenleme - Güvenli"""
    try:
        # ✅ Güvenli ID kontrolü
        if province_id <= 0:
            flash('Geçersiz il ID.', 'danger')
            return redirect(url_for('admin_provinces'))
        
        # ✅ İl varlık kontrolü
        province = Province.query.get_or_404(province_id)
        
        if request.method == 'POST':
            # ✅ Input sanitization
            name = SecurityService.sanitize_input(request.form.get('name', '').strip(), 100)
            code = SecurityService.sanitize_input(request.form.get('code', '').strip(), 10)
            
            # ✅ Güvenlik kontrolleri
            if not name or not code:
                flash('İl adı ve kodu boş olamaz!', 'danger')
                return redirect(url_for('admin_province_edit', province_id=province_id))
            
            # ✅ Veri doğrulama
            if len(name) < 2:
                flash('İl adı en az 2 karakter olmalıdır.', 'warning')
                return redirect(url_for('admin_province_edit', province_id=province_id))
            
            if len(code) < 1 or len(code) > 3:
                flash('İl kodu 1-3 karakter arasında olmalıdır.', 'warning')
                return redirect(url_for('admin_province_edit', province_id=province_id))
            
            # ✅ Kod formatı kontrolü
            if not code.isdigit():
                flash('İl kodu sadece rakam içermelidir.', 'warning')
                return redirect(url_for('admin_province_edit', province_id=province_id))
            
            # ✅ Benzersizlik kontrolleri - mevcut kayıt hariç
            existing_name = Province.query.filter(
                Province.name == name,
                Province.id != province_id
            ).first()
            if existing_name:
                flash('Bu isimde başka bir il zaten mevcut!', 'warning')
                return redirect(url_for('admin_province_edit', province_id=province_id))
            
            existing_code = Province.query.filter(
                Province.code == code,
                Province.id != province_id
            ).first()
            if existing_code:
                flash('Bu kodda başka bir il zaten mevcut!', 'warning')
                return redirect(url_for('admin_province_edit', province_id=province_id))
            
            try:
                # ✅ Güvenli güncelleme
                old_name = province.name
                old_code = province.code
                
                province.name = name
                province.code = code
                db.session.commit()
                
                # ✅ Güvenli log yazma
                app.logger.info(f"Admin {current_user.id} updated province {province_id} - Old: {old_name}({old_code}), New: {name}({code})")
                
                flash('İl başarıyla güncellendi!', 'success')
                return redirect(url_for('admin_provinces'))
                
            except Exception as e:
                db.session.rollback()
                app.logger.error(f"Province update error: {str(e)}")
                flash('İl güncellenirken bir hata oluştu.', 'danger')
                return redirect(url_for('admin_province_edit', province_id=province_id))
        
        return render_template('admin_province_edit.html', 
                             province=province, 
                             title='İl Düzenle')
                             
    except Exception as e:
        db.session.rollback()
        app.logger.error(f"Admin province edit error: {str(e)}")
        app.logger.error(traceback.format_exc())
        flash('Sayfa yüklenirken hata oluştu.', 'danger')
        return redirect(url_for('admin_provinces'))

@app.route(f'{app.config["ADMIN_URL_PREFIX"]}/province/<int:province_id>/delete', methods=['POST'])
@admin_required
def admin_province_delete(province_id):
    """Admin - İl Silme - Güvenli"""
    try:
        # ✅ Güvenli ID kontrolü
        if province_id <= 0:
            flash('Geçersiz il ID.', 'danger')
            return redirect(url_for('admin_provinces'))
        
        # ✅ İl varlık kontrolü
        province = Province.query.get_or_404(province_id)
        
        # ✅ Bağımlılık kontrolü - ilçe var mı?
        district_count = District.query.filter_by(province_id=province_id).count()
        if district_count > 0:
            flash(f'Bu ile bağlı {district_count} ilçe bulunduğu için silinemez.', 'warning')
            return redirect(url_for('admin_provinces'))
        
        # ✅ Güvenli CSRF token kontrolü
        from flask_wtf.csrf import validate_csrf, CSRFError
        try:
            validate_csrf(request.form.get('csrf_token'))
        except Exception:
            flash('Güvenlik hatası. Sayfayı yenileyin.', 'danger')
            return redirect(url_for('admin_provinces'))
        
        try:
            # ✅ Güvenli silme
            province_name = province.name
            db.session.delete(province)
            db.session.commit()
            
            # ✅ Güvenli log yazma
            app.logger.info(f"Admin {current_user.id} deleted province - Name: {province_name}, ID: {province_id}")
            
            flash('İl başarıyla silindi.', 'success')
            return redirect(url_for('admin_provinces'))
            
        except Exception as e:
            db.session.rollback()
            app.logger.error(f"Province delete error: {str(e)}")
            flash('Silme sırasında hata oluştu.', 'danger')
            return redirect(url_for('admin_provinces'))
            
    except Exception as e:
        db.session.rollback()
        app.logger.error(f"Admin province delete error: {str(e)}")
        app.logger.error(traceback.format_exc())
        flash('Silme işlemi sırasında hata oluştu.', 'danger')
        return redirect(url_for('admin_provinces'))





@app.route(f'{app.config["ADMIN_URL_PREFIX"]}/districts', methods=['GET', 'POST'])
@admin_required
def admin_districts():
    provinces = _get_sorted_provinces()
    province_id = request.args.get('province_id', type=int)
    if province_id:
        districts = District.query.filter_by(province_id=province_id).all()
    else:
        districts = District.query.all()
    districts.sort(key=lambda d: _turkish_sort_key(d.name))
    if request.method == 'POST':
        name = request.form.get('name', '').strip()
        province_id_form = request.form.get('province_id', type=int)
        if not name or not province_id_form:
            flash('İlçe adı ve il seçimi zorunludur.', 'danger')
        else:
            # Aynı isimde ilçe var mı kontrol et (aynı ilde)
            if District.query.filter_by(name=name, province_id=province_id_form).first():
                flash('Bu ilde aynı isimde bir ilçe zaten mevcut!', 'warning')
            else:
                district = District(name=name, province_id=province_id_form)
                db.session.add(district)
                db.session.commit()
                flash('İlçe başarıyla eklendi!', 'success')
        return redirect(url_for('admin_districts', province_id=province_id_form or province_id))
    return render_template('admin_districts.html', districts=districts, provinces=provinces, province_id=province_id, title='İlçe Yönetimi')

@app.route(f'{app.config["ADMIN_URL_PREFIX"]}/district/<int:district_id>/edit', methods=['GET', 'POST'])
@admin_required
def admin_district_edit(district_id):
    district = District.query.get_or_404(district_id)
    provinces = _get_sorted_provinces()
    if request.method == 'POST':
        name = request.form.get('name', '').strip()
        province_id_form = request.form.get('province_id', type=int)
        if not name or not province_id_form:
            flash('İlçe adı ve il seçimi zorunludur.', 'danger')
        else:
            # Aynı isimde ilçe var mı kontrol et (aynı ilde)
            existing = District.query.filter(
                District.name == name,
                District.province_id == province_id_form,
                District.id != district_id
            ).first()
            if existing:
                flash('Bu ilde aynı isimde başka bir ilçe zaten mevcut!', 'warning')
            else:
                district.name = name
                district.province_id = province_id_form
                db.session.commit()
                flash('İlçe başarıyla güncellendi!', 'success')
                return redirect(url_for('admin_districts', province_id=province_id_form))
    return render_template('admin_district_edit.html', district=district, provinces=provinces, title='İlçe Düzenle')

@app.route(f'{app.config["ADMIN_URL_PREFIX"]}/district/<int:district_id>/delete', methods=['POST'])
@admin_required
def admin_district_delete(district_id):
    district = District.query.get_or_404(district_id)
    province_id = district.province_id
    try:
        db.session.delete(district)
        db.session.commit()
        flash('İlçe başarıyla silindi.', 'success')
    except Exception as e:
        db.session.rollback()
        flash('Silme sırasında hata oluştu.', 'danger')
    return redirect(url_for('admin_districts', province_id=province_id))




@app.route(f'{app.config["ADMIN_URL_PREFIX"]}/schools', methods=['GET', 'POST'])
@admin_required
def admin_schools():
    provinces = _get_sorted_provinces()
    districts = []
    schools = []
    province_id = request.args.get('province_id', type=int)
    district_id = request.args.get('district_id', type=int)
    school_type_id = request.args.get('school_type_id', type=int)
    school_types = SchoolType.query.all()
    school_types.sort(key=lambda st: _turkish_sort_key(st.name))

    # Filtreye göre ilçeleri getir
    if province_id:
        districts = District.query.filter_by(province_id=province_id).all()
        districts.sort(key=lambda d: _turkish_sort_key(d.name))
    else:
        districts = []

    # Okul filtreleme: İl/ilçe seçilmeden okul listesi BOŞ gelsin
    if district_id:
        schools = School.query.filter_by(district_id=district_id).all()
        schools.sort(key=lambda s: _turkish_sort_key(s.name))
    elif province_id:
        district_ids = [d.id for d in District.query.filter_by(province_id=province_id).all()]
        schools = School.query.filter(School.district_id.in_(district_ids)).all()
        schools.sort(key=lambda s: _turkish_sort_key(s.name))
    else:
        schools = []  # Açılışta okul listesi boş

    # Okul türü filtresi uygula
    if school_type_id:
        schools = [s for s in schools if s.school_type_id == school_type_id]

    # Okul ekleme
    if request.method == 'POST':
        name = request.form.get('name', '').strip()
        district_id_form = request.form.get('district_id', type=int)
        school_type_id_form = request.form.get('school_type_id', type=int)
        if not name or not district_id_form or not school_type_id_form:
            flash('Okul adı, ilçe ve okul türü zorunludur.', 'danger')
        else:
            if School.query.filter_by(name=name, district_id=district_id_form).first():
                flash('Bu ilçede aynı isimde bir okul zaten mevcut!', 'warning')
            else:
                school = School(name=name, district_id=district_id_form, school_type_id=school_type_id_form)
                db.session.add(school)
                db.session.commit()
                flash('Okul başarıyla eklendi!', 'success')
        return redirect(url_for('admin_schools', province_id=province_id, district_id=district_id, school_type_id=school_type_id))

    return render_template(
        'admin_schools.html',
        schools=schools,
        provinces=provinces,
        districts=districts,
        school_types=school_types,
        province_id=province_id,
        district_id=district_id,
        school_type_id=school_type_id,
        title='Okul Yönetimi'
    )



@app.route(f'{app.config["ADMIN_URL_PREFIX"]}/school/<int:school_id>/edit', methods=['GET', 'POST'])
@admin_required
def admin_school_edit(school_id):
    school = School.query.get_or_404(school_id)
    provinces = _get_sorted_provinces()
    districts = District.query.filter_by(province_id=school.district.province_id).all()
    districts.sort(key=lambda d: _turkish_sort_key(d.name))
    school_types = SchoolType.query.all()
    school_types.sort(key=lambda st: _turkish_sort_key(st.name))
    if request.method == 'POST':
        name = request.form.get('name', '').strip()
        district_id = request.form.get('district_id', type=int)
        school_type_id = request.form.get('school_type_id', type=int)
        if not name or not district_id or not school_type_id:
            flash('Okul adı, ilçe ve okul türü zorunludur.', 'danger')
        else:
            existing = School.query.filter(
                School.name == name,
                School.district_id == district_id,
                School.id != school_id
            ).first()
            if existing:
                flash('Bu ilçede aynı isimde başka bir okul zaten mevcut!', 'warning')
            else:
                school.name = name
                school.district_id = district_id
                school.school_type_id = school_type_id
                db.session.commit()
                flash('Okul başarıyla güncellendi!', 'success')
                return redirect(url_for('admin_schools', province_id=school.district.province_id, district_id=school.district_id, school_type_id=school.school_type_id))
    return render_template('admin_school_edit.html', school=school, provinces=provinces, districts=districts, school_types=school_types, title='Okul Düzenle')

@app.route(f'{app.config["ADMIN_URL_PREFIX"]}/school/<int:school_id>/delete', methods=['POST'])
@admin_required
def admin_school_delete(school_id):
    school = School.query.get_or_404(school_id)
    province_id = school.district.province_id
    district_id = school.district_id
    school_type_id = school.school_type_id
    try:
        db.session.delete(school)
        db.session.commit()
        flash('Okul başarıyla silindi.', 'success')
    except Exception as e:
        db.session.rollback()
        flash('Silme sırasında hata oluştu.', 'danger')
    return redirect(url_for('admin_schools', province_id=province_id, district_id=district_id, school_type_id=school_type_id)) 

  
@app.route(f'{app.config["ADMIN_URL_PREFIX"]}/students')
@admin_required
def admin_students():
    """Admin - Öğrenci Listesi"""
    try:
        page = request.args.get('page', 1, type=int)
        per_page = 20
        
        # Filtreleme parametreleri
        search = request.args.get('search', '').strip()
        class_filter = request.args.get('class_no', '')
        status_filter = request.args.get('status', '')
        
        # Base query - sadece 'user' rolündeki kullanıcılar
        query = User.query.filter_by(role='user')
        
        # Arama filtresi
        if search:
            search_term = f"%{search}%"
            query = query.filter(
                db.or_(
                    User.username.ilike(search_term),
                    User.email.ilike(search_term),
                    User.first_name.ilike(search_term),
                    User.last_name.ilike(search_term)
                )
            )
        
        # Sınıf filtresi
        if class_filter:
            query = query.filter(User.class_no == class_filter)
        
        # Durum filtresi
        if status_filter == 'active':
            query = query.filter(User.is_active == True)
        elif status_filter == 'inactive':
            query = query.filter(User.is_active == False)
        elif status_filter == 'profile_incomplete':
            query = query.filter(User.profile_completed == False)
        
        # Sıralama ve sayfalama
        pagination = query.order_by(User.date_created.desc()).paginate(
            page=page, per_page=per_page, error_out=False
        )
        students = pagination.items
        
        # İstatistikler
        total_students = User.query.filter_by(role='user').count()
        active_students = User.query.filter_by(role='user', is_active=True).count()
        profile_completed = User.query.filter_by(role='user', profile_completed=True).count()
        
        # Sınıf listesi (filtre için)
        class_options = ['5', '6', '7', '8', '9', '10', '11', '12', 'LGS', 'TYT', 'AYT']
        
        # Form nesnesi (toplu işlemler için)
        form = BulkActionForm()
        
        return render_template('admin_students.html',
                             students=students,
                             pagination=pagination,
                             search=search,
                             class_filter=class_filter,
                             status_filter=status_filter,
                             class_options=class_options,
                             total_students=total_students,
                             active_students=active_students,
                             profile_completed=profile_completed,
                             form=form,
                             title='Öğrenci Yönetimi')
                             
    except Exception as e:
        app.logger.error(f"Admin students list error: {str(e)}")
        app.logger.error(traceback.format_exc())
        flash('Öğrenci listesi yüklenirken hata oluştu.', 'danger')
        return redirect(url_for('admin'))



@app.route('/get_dersler/<int:sinif_id>')
def get_dersler(sinif_id):
    dersler = get_ordered_dersler(sinif_id)
    return jsonify([{'id': d.id, 'ders_adi': d.ders_adi} for d in dersler])

@app.route('/get_uniteler/<int:ders_id>')
def get_uniteler(ders_id):
    uniteler = get_ordered_uniteler(ders_id)
    return jsonify([{'id': u.id, 'unite': u.unite} for u in uniteler])

@app.route('/get_icerikler/<int:unite_id>')
def get_icerikler(unite_id):
    icerikler = get_ordered_icerikler(unite_id)
    return jsonify([{'id': i.id, 'baslik': i.baslik} for i in icerikler])



@app.route(f'{app.config["ADMIN_URL_PREFIX"]}/sorular', methods=['GET'])
@login_required
@admin_required
def list_sorular():
    # Form nesnesi
    form = SoruEkleForm()
    
    # Sayfalama parametresi
    page = request.args.get('page', 1, type=int)
    per_page = 20
    
    # Filtreleme parametreleri
    sinif_id = request.args.get('sinif_id', type=int)
    ders_id = request.args.get('ders_id', type=int)
    unite_id = request.args.get('unite_id', type=int)
    icerik_id = request.args.get('icerik_id', type=int)
    
    # Referans Kodu filtresi
    reference_code = request.args.get('reference_code', '')
    
    # Tüm sınıfları getir (filtreleme için)
    siniflar = get_ordered_siniflar()
    
    # Ders filtreleme
    dersler = []
    if sinif_id:
        dersler = get_ordered_dersler(sinif_id)
    
    # Ünite filtreleme
    uniteler = []
    if ders_id:
        uniteler = get_ordered_uniteler(ders_id)
    
    # İçerik filtreleme
    icerikler = []
    if unite_id:
        icerikler = get_ordered_icerikler(unite_id)
    
    # ✅ DÜZELTİLDİ: Sorgu oluştur - JOIN'ları tek seferde yap
    query = Soru.query
    
    # ✅ Eğer sinif veya ders filtresi varsa, JOIN'ları bir kez yap
    if sinif_id or ders_id:
        query = query.join(Unite, Soru.unite_id == Unite.id).join(Ders, Unite.ders_id == Ders.id)
        
        if sinif_id:
            query = query.filter(Ders.sinif_id == sinif_id)
        if ders_id:
            query = query.filter(Unite.ders_id == ders_id)
    
    # ✅ Ünite filtresi (JOIN gerekmez, Soru tablosunda unite_id var)
    if unite_id:
        query = query.filter(Soru.unite_id == unite_id)
    
    # ✅ İçerik filtresi
    if icerik_id:
        query = query.filter(Soru.icerik_id == icerik_id)
        
    # Referans kodu ile filtreleme
    if reference_code:
        query = query.filter(Soru.reference_code.ilike(f'%{reference_code}%'))
    
    # Pagination
    pagination = query.order_by(Soru.id.desc()).paginate(page=page, per_page=per_page)
    sorular = pagination.items
    
    return render_template(
        'list_sorular.html',
        sorular=sorular,
        siniflar=siniflar,
        dersler=dersler,
        uniteler=uniteler,
        icerikler=icerikler,
        sinif_id=sinif_id,
        ders_id=ders_id,
        unite_id=unite_id,
        icerik_id=icerik_id,
        pagination=pagination,
        form=form,
        reference_code=reference_code
    )
    


@app.route('/soru_edit/<int:id>', methods=['GET', 'POST'])
@admin_required
def edit_soru(id):
    """Admin - Soru Düzenleme - Güvenli"""
    try:
        # ✅ Güvenli ID kontrolü
        if id <= 0:
            flash('Geçersiz soru ID.', 'danger')
            return redirect(url_for('list_sorular'))
        
        # ✅ Soru varlık kontrolü
        soru = Soru.query.get_or_404(id)
        form = SoruEditForm()
        
        # ✅ Select field choices'ları güvenli şekilde ayarla
        try:
            siniflar = get_ordered_siniflar()
            form.sinif.choices = [(0, 'Sınıf Seçiniz')] + [(s.id, s.sinif) for s in siniflar]
        except Exception as e:
            app.logger.error(f"Sınıf seçenekleri yükleme hatası: {str(e)}")
            form.sinif.choices = [(0, 'Sınıf Seçiniz')]
        
        # ✅ POST isteğinde seçili değerlere göre choices'ları güncelle
        if request.method == 'POST':
            sinif_id = SecurityService.sanitize_input(str(form.sinif.data), 10) if form.sinif.data else None
            ders_id = SecurityService.sanitize_input(str(form.ders.data), 10) if form.ders.data else None
            unite_id = SecurityService.sanitize_input(str(form.unite.data), 10) if form.unite.data else None
            
            # ✅ Sınıf seçimi güvenli kontrolü
            if sinif_id and sinif_id.isdigit():
                try:
                    dersler = get_ordered_dersler(int(sinif_id))
                    form.ders.choices = [(0, 'Ders Seçiniz')] + [(d.id, d.ders_adi) for d in dersler]
                except Exception as e:
                    app.logger.error(f"Ders seçenekleri yükleme hatası: {str(e)}")
                    form.ders.choices = [(0, 'Ders Seçiniz')]
            else:
                form.ders.choices = [(0, 'Önce Sınıf Seçiniz')]
            
            # ✅ Ders seçimi güvenli kontrolü
            if ders_id and ders_id.isdigit():
                try:
                    uniteler = get_ordered_uniteler(int(ders_id))
                    form.unite.choices = [(0, 'Ünite Seçiniz')] + [(u.id, u.unite) for u in uniteler]
                except Exception as e:
                    app.logger.error(f"Ünite seçenekleri yükleme hatası: {str(e)}")
                    form.unite.choices = [(0, 'Ünite Seçiniz')]
            else:
                form.unite.choices = [(0, 'Önce Ders Seçiniz')]
            
            # ✅ Ünite seçimi güvenli kontrolü
            if unite_id and unite_id.isdigit():
                try:
                    icerikler = get_ordered_icerikler(int(unite_id))
                    form.icerik.choices = [(0, 'İçerik Seçiniz')] + [(i.id, i.baslik) for i in icerikler]
                except Exception as e:
                    app.logger.error(f"İçerik seçenekleri yükleme hatası: {str(e)}")
                    form.icerik.choices = [(0, 'İçerik Seçiniz')]
            else:
                form.icerik.choices = [(0, 'Önce Ünite Seçiniz')]
        else:
            # ✅ GET isteği - mevcut verilere göre seçenekleri ayarla
            try:
                icerik = Icerik.query.get(soru.icerik_id)
                unite = Unite.query.get(soru.unite_id)
                ders = Ders.query.get(unite.ders_id)
                sinif = Sinif.query.get(ders.sinif_id)
                
                dersler = get_ordered_dersler(sinif.id)
                form.ders.choices = [(0, 'Ders Seçiniz')] + [(d.id, d.ders_adi) for d in dersler]
                
                uniteler = get_ordered_uniteler(ders.id)
                form.unite.choices = [(0, 'Ünite Seçiniz')] + [(u.id, u.unite) for u in uniteler]
                
                icerikler = get_ordered_icerikler(unite.id)
                form.icerik.choices = [(0, 'İçerik Seçiniz')] + [(i.id, i.baslik) for i in icerikler]
                
                # Form alanlarını doldur
                form.sinif.data = sinif.id
                form.ders.data = ders.id
                form.unite.data = unite.id
                form.icerik.data = soru.icerik_id
                form.cevap.data = soru.cevap
                
            except Exception as e:
                app.logger.error(f"Mevcut veri yükleme hatası: {str(e)}")
                form.ders.choices = [(0, 'Önce Sınıf Seçiniz')]
                form.unite.choices = [(0, 'Önce Ders Seçiniz')]
                form.icerik.choices = [(0, 'Önce Ünite Seçiniz')]

        if form.validate_on_submit():
            try:
                # ✅ Form verilerini güvenli şekilde al
                cevap = SecurityService.sanitize_input(form.cevap.data, 10)
                unite_id = form.unite.data
                icerik_id = form.icerik.data
                
                # ✅ Cevap doğrulama - sadece A-E harfleri
                if not cevap or cevap.upper() not in ['A', 'B', 'C', 'D', 'E']:
                    flash('Geçersiz cevap seçimi! Cevap A, B, C, D veya E olmalıdır.', 'danger')
                    return redirect(url_for('edit_soru', id=id))
                
                # ✅ İlişki doğrulama - unite ve icerik uyumlu mu?
                if unite_id and icerik_id:
                    icerik_check = Icerik.query.filter_by(id=icerik_id, unite_id=unite_id).first()
                    if not icerik_check:
                        flash('Seçilen ünite ve içerik uyumsuz!', 'danger')
                        return redirect(url_for('edit_soru', id=id))
                
                # ✅ Dosya değiştirildi mi kontrol et - güvenli
                if form.soru.data and form.soru.data.filename:
                    file = form.soru.data
                    
                    # ✅ Dosya güvenlik kontrolü
                    if not allowed_file(file.filename):
                        flash('İzin verilmeyen dosya türü! Sadece JPG, JPEG, PNG, GIF dosyaları yüklenebilir.', 'danger')
                        return redirect(url_for('edit_soru', id=id))
                    
                    # ✅ Dosya boyutu kontrolü (5MB maksimum)
                    file.seek(0, 2)  # Dosya sonuna git
                    file_size = file.tell()
                    file.seek(0)  # Başa dön
                    
                    if file_size > 5 * 1024 * 1024:  # 5MB
                        flash('Dosya boyutu 5MB\'dan büyük olamaz!', 'danger')
                        return redirect(url_for('edit_soru', id=id))
                    
                    # ✅ Eski resmi güvenli şekilde sil
                    if soru.soru_resim:
                        old_image_path = _abspath_join(app.config['SORU_UPLOAD_FOLDER'], soru.soru_resim)
                        try:
                            if is_within_directory(app.config['SORU_UPLOAD_FOLDER'], old_image_path) and os.path.exists(old_image_path):
                                os.remove(old_image_path)
                        except Exception as e:
                            app.logger.error(f"Eski dosya silme hatası: {str(e)}")
                    
                    # ✅ Güvenli dosya adı oluştur
                    filename = secure_filename(file.filename)
                    timestamp = datetime.utcnow().strftime('%Y%m%d_%H%M%S')
                    unique_filename = f"{timestamp}_{filename}"
                    
                    # ✅ Dosya kaydetme yolu kontrolü
                    upload_path = _abspath_join(app.config['SORU_UPLOAD_FOLDER'], unique_filename)

                    # Path traversal saldırısını önle
                    if not is_within_directory(app.config['SORU_UPLOAD_FOLDER'], upload_path):
                        flash('Güvenlik hatası: Geçersiz dosya yolu!', 'danger')
                        return redirect(url_for('edit_soru', id=id))

                    # ✅ Yeni resmi kaydet
                    file.save(upload_path)
                    soru.soru_resim = unique_filename

                # ✅ Video dosyası kontrolü ve yükleme - YENİ
                if form.video.data and form.video.data.filename:
                    video_file = form.video.data
                    
                    # ✅ Video dosyası güvenlik kontrolü
                    if not allowed_video_file(video_file.filename):
                        flash('Geçersiz video formatı. Sadece MP4 desteklenir.', 'danger')
                        return redirect(url_for('edit_soru', id=id))
                    
                    # ✅ Video boyutu kontrolü (20MB maksimum)
                    video_file.seek(0, 2)
                    video_size = video_file.tell()
                    video_file.seek(0)
                    
                    if video_size > 20 * 1024 * 1024:  # 20MB
                        flash('Video boyutu 20MB\'dan büyük olamaz!', 'danger')
                        return redirect(url_for('edit_soru', id=id))
                    
                    # ✅ Eski video dosyasını sil (eğer varsa)
                    if soru.video_path:
                        old_video_path = _abspath_join(app.config['VIDEO_UPLOAD_FOLDER'], soru.video_path)
                        try:
                            if is_within_directory(app.config['VIDEO_UPLOAD_FOLDER'], old_video_path) and os.path.exists(old_video_path):
                                os.remove(old_video_path)
                        except Exception as e:
                            app.logger.error(f"Eski video silme hatası: {str(e)}")
                    
                    # ✅ Güvenli video dosya adı oluştur
                    video_filename = secure_filename(video_file.filename)
                    video_timestamp = datetime.utcnow().strftime('%Y%m%d%H%M%S')
                    video_unique_filename = f"{video_timestamp}_video_{video_filename}"
                    
                    # ✅ Video dosya yolu kontrolü
                    video_upload_path = _abspath_join(app.config['VIDEO_UPLOAD_FOLDER'], video_unique_filename)

                    # Path traversal saldırısını önle
                    if not is_within_directory(app.config['VIDEO_UPLOAD_FOLDER'], video_upload_path):
                        flash('Güvenlik hatası: Geçersiz video dosya yolu!', 'danger')
                        return redirect(url_for('edit_soru', id=id))

                    # ✅ Yeni videoyu kaydet
                    video_file.save(video_upload_path)
                    soru.video_path = video_unique_filename

                # ✅ Çözüm resmi kontrolü ve yükleme - YENİ
                if form.cozum_resim.data and form.cozum_resim.data.filename:
                    cozum_file = form.cozum_resim.data
                    
                    # ✅ Çözüm resmi güvenlik kontrolü
                    if not allowed_file(cozum_file.filename):
                        flash('Geçersiz çözüm resmi formatı.', 'danger')
                        return redirect(url_for('edit_soru', id=id))
                    
                    # ✅ Çözüm resmi boyutu kontrolü (5MB maksimum)
                    cozum_file.seek(0, 2)
                    cozum_size = cozum_file.tell()
                    cozum_file.seek(0)
                    
                    if cozum_size > 5 * 1024 * 1024:  # 5MB
                        flash('Çözüm resmi boyutu 5MB\'dan büyük olamaz!', 'danger')
                        return redirect(url_for('edit_soru', id=id))
                    
                    # ✅ Eski çözüm resmini sil (eğer varsa)
                    if soru.cozum_resim:
                        old_cozum_path = _abspath_join(app.config['COZUM_UPLOAD_FOLDER'], soru.cozum_resim)
                        try:
                            if is_within_directory(app.config['COZUM_UPLOAD_FOLDER'], old_cozum_path) and os.path.exists(old_cozum_path):
                                os.remove(old_cozum_path)
                        except Exception as e:
                            app.logger.error(f"Eski çözüm resmi silme hatası: {str(e)}")
                    
                    # ✅ Güvenli çözüm resmi dosya adı oluştur
                    cozum_filename = secure_filename(cozum_file.filename)
                    cozum_timestamp = datetime.utcnow().strftime('%Y%m%d%H%M%S')
                    cozum_unique_filename = f"{cozum_timestamp}_cozum_{cozum_filename}"
                    
                    # ✅ Çözüm resmi dosya yolu kontrolü
                    cozum_upload_path = _abspath_join(app.config['COZUM_UPLOAD_FOLDER'], cozum_unique_filename)

                    # Path traversal saldırısını önle
                    if not is_within_directory(app.config['COZUM_UPLOAD_FOLDER'], cozum_upload_path):
                        flash('Güvenlik hatası: Geçersiz çözüm resmi dosya yolu!', 'danger')
                        return redirect(url_for('edit_soru', id=id))

                    # ✅ Yeni çözüm resmini kaydet
                    cozum_file.save(cozum_upload_path)
                    soru.cozum_resim = cozum_unique_filename

                # ✅ Güvenli güncelleme
                old_data = {
                    'cevap': soru.cevap,
                    'unite_id': soru.unite_id,
                    'icerik_id': soru.icerik_id
                }
                
                soru.cevap = cevap.upper()
                soru.unite_id = unite_id
                soru.icerik_id = icerik_id
                
                db.session.commit()
                
                # ✅ Güvenli log yazma
                changes = []
                for key, old_value in old_data.items():
                    new_value = getattr(soru, key)
                    if old_value != new_value:
                        changes.append(key)
                
                app.logger.info(f"Admin {current_user.id} updated question {id} - Changed fields: {changes}")
                
                flash('Soru başarıyla güncellendi!', 'success')
                return redirect(url_for('list_sorular'))
                
            except Exception as e:
                db.session.rollback()
                
                # ✅ Hata durumunda yeni yüklenen dosyaları temizle
                if 'unique_filename' in locals():
                    try:
                        error_file_path = _abspath_join(app.config['SORU_UPLOAD_FOLDER'], unique_filename)
                        if is_within_directory(app.config['SORU_UPLOAD_FOLDER'], error_file_path) and os.path.exists(error_file_path):
                            os.remove(error_file_path)
                    except Exception:
                        pass
                        
                # ✅ Hata durumunda video ve çözüm dosyalarını da temizle - YENİ
                if 'video_unique_filename' in locals():
                    try:
                        error_video_path = _abspath_join(app.config['VIDEO_UPLOAD_FOLDER'], video_unique_filename)
                        if is_within_directory(app.config['VIDEO_UPLOAD_FOLDER'], error_video_path) and os.path.exists(error_video_path):
                            os.remove(error_video_path)
                    except Exception:
                        pass
                
                if 'cozum_unique_filename' in locals():
                    try:
                        error_cozum_path = _abspath_join(app.config['COZUM_UPLOAD_FOLDER'], cozum_unique_filename)
                        if is_within_directory(app.config['COZUM_UPLOAD_FOLDER'], error_cozum_path) and os.path.exists(error_cozum_path):
                            os.remove(error_cozum_path)
                    except Exception:
                        pass
                
                app.logger.error(f"Question update error: {str(e)}")
                app.logger.error(traceback.format_exc())
                flash('Soru güncellenirken bir hata oluştu. Lütfen daha sonra tekrar deneyiniz.', 'danger')
                return redirect(url_for('edit_soru', id=id))

        # ✅ Form validation hataları
        if form.errors:
            for field, errors in form.errors.items():
                for error in errors:
                    flash(f'{field}: {error}', 'danger')

        return render_template('edit_soru.html', 
                             form=form, 
                             soru=soru,
                             title='Soru Düzenle')
                             
    except Exception as e:
        db.session.rollback()
        app.logger.error(f"Edit question page error: {str(e)}")
        app.logger.error(traceback.format_exc())
        flash('Sayfa yüklenirken hata oluştu.', 'danger')
        return redirect(url_for('list_sorular'))


@app.route('/soru_delete/<int:id>', methods=['POST'])
@admin_required
def delete_soru(id):
    """Admin - Soru Silme - Güvenli"""
    try:
        # ✅ Güvenli ID kontrolü
        if id <= 0:
            flash('Geçersiz soru ID.', 'danger')
            return redirect(url_for('list_sorular'))
        
        # ✅ Soru varlık kontrolü
        soru = Soru.query.get_or_404(id)
        
        # ✅ Güvenli CSRF token kontrolü
        from flask_wtf.csrf import validate_csrf, CSRFError
        try:
            validate_csrf(request.form.get('csrf_token'))
        except Exception:
            flash('Güvenlik hatası. Sayfayı yenileyin.', 'danger')
            return redirect(url_for('list_sorular'))
        
        # ✅ Admin yetki kontrolü (ek güvenlik)
        if not current_user.is_authenticated or current_user.role != 'admin':
            flash('Bu işlem için yetkiniz yok.', 'danger')
            return redirect(url_for('list_sorular'))
        
        try:
            # ✅ İlgili UserProgress kayıtlarını temizle (veri bütünlüğü)
            related_progress = UserProgress.query.filter_by(soru_id=id).all()
            progress_count = len(related_progress)
            
            for progress in related_progress:
                db.session.delete(progress)
            
            # ✅ Soru resmini güvenli şekilde sil
            if soru.soru_resim:
                image_path = _abspath_join(app.config['SORU_UPLOAD_FOLDER'], soru.soru_resim)

                # Path traversal saldırısını önle
                if not is_within_directory(app.config['SORU_UPLOAD_FOLDER'], image_path):
                    app.logger.warning(f"Suspicious file path detected: {image_path}")
                else:
                    try:
                        if os.path.exists(image_path):
                            os.remove(image_path)
                            app.logger.info(f"Deleted image file: {soru.soru_resim}")
                    except Exception as e:
                        app.logger.error(f"Image deletion error: {str(e)}")

            # ✅ Video çözüm dosyasını güvenli şekilde sil
            if soru.video_path:
                video_file_path = _abspath_join(app.config['VIDEO_UPLOAD_FOLDER'], soru.video_path)
                if is_within_directory(app.config['VIDEO_UPLOAD_FOLDER'], video_file_path):
                    try:
                        if os.path.exists(video_file_path):
                            os.remove(video_file_path)
                            app.logger.info(f"Deleted video file: {soru.video_path}")
                    except Exception as e:
                        app.logger.error(f"Video deletion error: {str(e)}")

            # ✅ Çözüm resmini güvenli şekilde sil
            if soru.cozum_resim:
                cozum_file_path = _abspath_join(app.config['COZUM_UPLOAD_FOLDER'], soru.cozum_resim)
                if is_within_directory(app.config['COZUM_UPLOAD_FOLDER'], cozum_file_path):
                    try:
                        if os.path.exists(cozum_file_path):
                            os.remove(cozum_file_path)
                            app.logger.info(f"Deleted cozum image file: {soru.cozum_resim}")
                    except Exception as e:
                        app.logger.error(f"Cozum image deletion error: {str(e)}")
            
            # ✅ Soru bilgilerini log için sakla
            soru_info = {
                'id': soru.id,
                'unite_id': soru.unite_id,
                'icerik_id': soru.icerik_id,
                'cevap': soru.cevap,
                'image_name': soru.soru_resim
            }
            
            # ✅ Soruyu veritabanından sil
            db.session.delete(soru)
            db.session.commit()
            
            # ✅ Güvenli log yazma
            app.logger.info(f"Admin {current_user.id} deleted question {id} - Unite: {soru_info['unite_id']}, Content: {soru_info['icerik_id']}, Related progress records: {progress_count}")
            
            flash('Soru ve ilgili tüm veriler başarıyla silindi.', 'success')
            return redirect(url_for('list_sorular'))
            
        except Exception as e:
            db.session.rollback()
            app.logger.error(f"Question deletion error: {str(e)}")
            app.logger.error(traceback.format_exc())
            flash('Soru silinirken bir hata oluştu.', 'danger')
            return redirect(url_for('list_sorular'))
            
    except Exception as e:
        db.session.rollback()
        app.logger.error(f"Delete question page error: {str(e)}")
        app.logger.error(traceback.format_exc())
        flash('Silme işlemi sırasında hata oluştu.', 'danger')
        return redirect(url_for('list_sorular'))


@app.route(f'{app.config["ADMIN_URL_PREFIX"]}/sorular/toplu_sil', methods=['POST'])
@login_required
@admin_required
def bulk_delete_sorular():
    """Admin - Toplu Soru Silme (Bulk Delete)"""
    is_ajax = request.headers.get('X-Requested-With') == 'XMLHttpRequest' or request.is_json
    try:
        # ✅ Güvenli CSRF token kontrolü
        from flask_wtf.csrf import validate_csrf, CSRFError
        csrf_token = request.headers.get('X-CSRFToken') or request.form.get('csrf_token')
        if not csrf_token and request.is_json:
            csrf_token = (request.get_json(silent=True) or {}).get('csrf_token')
        
        try:
            validate_csrf(csrf_token)
        except Exception as e:
            app.logger.warning(f"Bulk delete CSRF validation failed: {str(e)}")
            if is_ajax:
                return jsonify({'success': False, 'message': 'Güvenlik doğrulaması başarısız oldu. Lütfen sayfayı yenileyiniz.'}), 400
            flash('Güvenlik doğrulaması başarısız. Lütfen sayfayı yenileyin.', 'danger')
            return redirect(url_for('list_sorular'))

        # ✅ Soru ID listesini al (JSON veya Form)
        raw_ids = []
        if request.is_json:
            data = request.get_json(silent=True) or {}
            raw_ids = data.get('question_ids', [])
        else:
            raw_ids = request.form.getlist('selected_soru_ids')

        # ✅ Sayısal ID doğrulama ve temizleme
        valid_ids = []
        for qid in raw_ids:
            try:
                val = int(qid)
                if val > 0:
                    valid_ids.append(val)
            except (ValueError, TypeError):
                continue

        if not valid_ids:
            msg = 'Lütfen silmek için en az bir soru seçiniz.'
            if is_ajax:
                return jsonify({'success': False, 'message': msg}), 400
            flash(msg, 'warning')
            return redirect(url_for('list_sorular'))

        # ✅ Üst sınır kontrolü (güvenlik / DoS engelleme)
        if len(valid_ids) > 200:
            msg = 'Tek seferde en fazla 200 soru silebilirsiniz.'
            if is_ajax:
                return jsonify({'success': False, 'message': msg}), 400
            flash(msg, 'warning')
            return redirect(url_for('list_sorular'))

        # ✅ Soruları veritabanından çek
        sorular = Soru.query.filter(Soru.id.in_(valid_ids)).all()
        if not sorular:
            msg = 'Seçilen sorular sistemde bulunamadı.'
            if is_ajax:
                return jsonify({'success': False, 'message': msg}), 404
            flash(msg, 'warning')
            return redirect(url_for('list_sorular'))

        deleted_ids = [s.id for s in sorular]
        files_to_remove = []

        # ✅ Transaction ile güvenli silme (önce DB commit, sonra disk temizliği)
        try:
            total_progress_deleted = UserProgress.query.filter(
                UserProgress.soru_id.in_(deleted_ids)
            ).delete(synchronize_session=False)

            for soru in sorular:
                if soru.soru_resim:
                    img_path = _abspath_join(app.config['SORU_UPLOAD_FOLDER'], soru.soru_resim)
                    if is_within_directory(app.config['SORU_UPLOAD_FOLDER'], img_path):
                        files_to_remove.append(img_path)
                if soru.video_path:
                    vid_path = _abspath_join(app.config['VIDEO_UPLOAD_FOLDER'], soru.video_path)
                    if is_within_directory(app.config['VIDEO_UPLOAD_FOLDER'], vid_path):
                        files_to_remove.append(vid_path)
                if soru.cozum_resim:
                    cozum_path = _abspath_join(app.config['COZUM_UPLOAD_FOLDER'], soru.cozum_resim)
                    if is_within_directory(app.config['COZUM_UPLOAD_FOLDER'], cozum_path):
                        files_to_remove.append(cozum_path)
                db.session.delete(soru)

            db.session.commit()

            for fpath in files_to_remove:
                try:
                    if os.path.exists(fpath):
                        os.remove(fpath)
                except Exception as file_err:
                    app.logger.error(f"Toplu silmede dosya silinemedi ({fpath}): {str(file_err)}")

            app.logger.info(f"Admin {current_user.id} toplu olarak {len(deleted_ids)} soru sildi (ID'ler: {deleted_ids}, İlerleme Kayıtları: {total_progress_deleted})")

            success_msg = f'{len(deleted_ids)} adet soru ve ilişkili tüm veriler başarıyla silindi.'
            if is_ajax:
                return jsonify({
                    'success': True,
                    'message': success_msg,
                    'deleted_ids': deleted_ids,
                    'count': len(deleted_ids)
                }), 200

            flash(success_msg, 'success')
            return redirect(url_for('list_sorular'))

        except Exception as db_err:
            db.session.rollback()
            app.logger.error(f"Toplu soru silme DB hatası: {str(db_err)}")
            app.logger.error(traceback.format_exc())
            err_msg = 'Sorular silinirken bir veritabanı hatası oluştu.'
            if is_ajax:
                return jsonify({'success': False, 'message': err_msg}), 500
            flash(err_msg, 'danger')
            return redirect(url_for('list_sorular'))

    except Exception as general_err:
        db.session.rollback()
        app.logger.error(f"Toplu soru silme genel hatası: {str(general_err)}")
        app.logger.error(traceback.format_exc())
        err_msg = 'Silme işlemi sırasında beklenmeyen bir hata oluştu.'
        if is_ajax:
            return jsonify({'success': False, 'message': err_msg}), 500
        flash(err_msg, 'danger')
        return redirect(url_for('list_sorular'))


def _save_last_curriculum_selection(sinif_id, ders_id, unite_id, icerik_id):
    """Son seçilen Sınıf/Ders/Ünite/İçerik bilgisini admin oturumunda saklar."""
    try:
        sid = int(sinif_id or 0)
        did = int(ders_id or 0)
        uid = int(unite_id or 0)
        icid = int(icerik_id or 0)
        if sid > 0:
            session['last_resource_selection'] = {
                'sinif_id': sid,
                'ders_id': did,
                'unite_id': uid,
                'icerik_id': icid,
            }
            session.modified = True
    except (TypeError, ValueError):
        pass


def _populate_curriculum_form(form, is_post=False):
    """
    Sınıf/Ders/Ünite/İçerik seçeneklerini özel sıralamayla doldurur.
    GET isteğinde oturumdaki son seçimi (varsa) otomatik geri yükler.
    """
    siniflar = get_ordered_siniflar()
    form.sinif.choices = [(0, 'Sınıf Seçiniz')] + [(s.id, s.sinif) for s in siniflar]
    form.ders.choices = [(0, 'Önce Sınıf Seçiniz')]
    form.unite.choices = [(0, 'Önce Ders Seçiniz')]
    form.icerik.choices = [(0, 'Önce Ünite Seçiniz')]

    if is_post:
        sel_sinif = int(form.sinif.data or 0)
        sel_ders = int(form.ders.data or 0)
        sel_unite = int(form.unite.data or 0)
        sel_icerik = int(form.icerik.data or 0)
        _save_last_curriculum_selection(sel_sinif, sel_ders, sel_unite, sel_icerik)
    else:
        saved = session.get('last_resource_selection') or {}
        sel_sinif = int(saved.get('sinif_id') or 0)
        sel_ders = int(saved.get('ders_id') or 0)
        sel_unite = int(saved.get('unite_id') or 0)
        sel_icerik = int(saved.get('icerik_id') or 0)

    valid_sinif_ids = {s.id for s in siniflar}
    if sel_sinif not in valid_sinif_ids:
        sel_sinif = sel_ders = sel_unite = sel_icerik = 0

    if sel_sinif > 0:
        dersler = get_ordered_dersler(sel_sinif)
        form.ders.choices = [(0, 'Ders Seçiniz')] + [(d.id, d.ders_adi) for d in dersler]
        if sel_ders not in {d.id for d in dersler}:
            sel_ders = sel_unite = sel_icerik = 0

    if sel_ders > 0:
        uniteler = get_ordered_uniteler(sel_ders)
        form.unite.choices = [(0, 'Ünite Seçiniz')] + [(u.id, u.unite) for u in uniteler]
        if sel_unite not in {u.id for u in uniteler}:
            sel_unite = sel_icerik = 0

    if sel_unite > 0:
        icerikler = get_ordered_icerikler(sel_unite)
        form.icerik.choices = [(0, 'İçerik Seçiniz')] + [(i.id, i.baslik) for i in icerikler]
        if sel_icerik not in {i.id for i in icerikler}:
            sel_icerik = 0

    if not is_post:
        form.sinif.data = sel_sinif
        form.ders.data = sel_ders
        form.unite.data = sel_unite
        form.icerik.data = sel_icerik

    return sel_sinif, sel_ders, sel_unite, sel_icerik


def _next_video_sira(icerik_id, is_short=False):
    """Seçili içerik için sıradaki boş sıra numarasını (max + 1) hesaplar."""
    if not icerik_id or icerik_id <= 0:
        return 1
    q = db.session.query(func.max(VideoIcerik.sira)).filter(VideoIcerik.icerik_id == icerik_id)
    if is_short:
        q = q.filter(VideoIcerik.video_url.ilike('%/shorts/%'))
    else:
        q = q.filter(~VideoIcerik.video_url.ilike('%/shorts/%'))
    max_sira = q.scalar()
    return (max_sira + 1) if max_sira is not None else 1


@app.route('/ders_notu_ekle', methods=['GET', 'POST'])
@admin_required
def add_ders_notu():
    """Admin - Ders Notu Ekleme - Güvenli"""
    try:
        form = DersNotuForm()
        _populate_curriculum_form(form, is_post=(request.method == 'POST'))

        if form.validate_on_submit():
            try:
                # ✅ Dosya varlık kontrolü
                if not form.pdf.data or form.pdf.data.filename == '':
                    flash('PDF dosyası seçilmedi!', 'danger')
                    return redirect(request.url)

                file = form.pdf.data
                
                # ✅ Dosya güvenlik kontrolü - PDF dosyası mı?
                if not allowed_pdf_file(file.filename):
                    flash('Sadece PDF dosyası yüklenebilir!', 'danger')
                    return redirect(request.url)
                
                # ✅ Dosya boyutu kontrolü (10MB maksimum)
                file.seek(0, 2)  # Dosya sonuna git
                file_size = file.tell()
                file.seek(0)  # Başa dön
                
                if file_size > 10 * 1024 * 1024:  # 10MB
                    flash('PDF dosyası 10MB\'dan büyük olamaz!', 'danger')
                    return redirect(request.url)
                
                # ✅ MIME type kontrolü (ek güvenlik)
                import mimetypes
                mime_type, _ = mimetypes.guess_type(file.filename)
                allowed_pdf_mimes = ['application/pdf']
                
                if mime_type not in allowed_pdf_mimes:
                    flash('Geçersiz dosya türü! Sadece PDF dosyaları kabul edilir.', 'danger')
                    return redirect(request.url)
                
                # ✅ Form verilerini güvenli şekilde al
                baslik = SecurityService.sanitize_input(form.baslik.data, 200)
                sinif_id = form.sinif.data
                ders_id = form.ders.data
                unite_id = form.unite.data
                icerik_id = form.icerik.data
                
                # ✅ Başlık kontrolü
                if not baslik or len(baslik.strip()) < 3:
                    flash('Başlık en az 3 karakter olmalıdır.', 'warning')
                    return redirect(request.url)
                
                # ✅ İlişki doğrulama - unite ve icerik uyumlu mu?
                if unite_id and icerik_id:
                    icerik_check = Icerik.query.filter_by(id=icerik_id, unite_id=unite_id).first()
                    if not icerik_check:
                        flash('Seçilen ünite ve içerik uyumsuz!', 'danger')
                        return redirect(request.url)
                
                # ✅ Güvenli dosya adı oluştur
                filename = secure_filename(file.filename)
                timestamp = datetime.utcnow().strftime('%Y%m%d_%H%M%S')
                unique_filename = f"{timestamp}_{filename}"
                
                # ✅ Dosya kaydetme yolu kontrolü
                upload_path = _abspath_join(app.config['PDF_UPLOAD_FOLDER'], unique_filename)

                # Path traversal saldırısını önle
                if not is_within_directory(app.config['PDF_UPLOAD_FOLDER'], upload_path):
                    flash('Güvenlik hatası: Geçersiz dosya yolu!', 'danger')
                    return redirect(request.url)
                
                # ✅ Aynı başlıkta ders notu var mı kontrol et
                existing_note = DersNotu.query.filter_by(
                    baslik=baslik,
                    icerik_id=icerik_id
                ).first()
                if existing_note:
                    flash('Aynı başlıkta bir ders notu zaten mevcut!', 'warning')
                    return redirect(request.url)
                
                # ✅ Dosyayı güvenli şekilde kaydet
                file.save(upload_path)

                # ✅ Ders notu nesnesini oluştur
                ders_notu = DersNotu(
                    baslik=baslik,
                    dosya_adi=unique_filename,
                    sinif_id=sinif_id,
                    ders_id=ders_id,
                    unite_id=unite_id,
                    icerik_id=icerik_id,
                    eklenme_tarihi=datetime.utcnow()
                )
                
                db.session.add(ders_notu)
                db.session.commit()
                
                # ✅ Güvenli log yazma
                app.logger.info(f"Admin {current_user.id} added PDF note - Title: {baslik}, Size: {file_size} bytes, Content: {icerik_id}")
                
                flash('Ders notu başarıyla yüklendi!', 'success')
                return redirect(url_for('add_ders_notu'))
                
            except Exception as e:
                db.session.rollback()
                
                # ✅ Hata durumunda dosyayı temizle
                if 'unique_filename' in locals():
                    try:
                        error_file_path = _abspath_join(app.config['PDF_UPLOAD_FOLDER'], unique_filename)
                        if is_within_directory(app.config['PDF_UPLOAD_FOLDER'], error_file_path) and os.path.exists(error_file_path):
                            os.remove(error_file_path)
                    except Exception:
                        pass
                
                app.logger.error(f"PDF upload error: {str(e)}")
                app.logger.error(traceback.format_exc())
                flash('Ders notu eklenirken bir hata oluştu. Lütfen daha sonra tekrar deneyiniz.', 'danger')
                return redirect(request.url)

        # ✅ Form validation hataları
        if form.errors:
            for field, errors in form.errors.items():
                for error in errors:
                    flash(f'{field}: {error}', 'danger')

        return render_template('add_ders_notu.html', 
                             form=form,
                             title='Ders Notu Ekleme')
                             
    except Exception as e:
        db.session.rollback()
        app.logger.error(f"Add PDF note page error: {str(e)}")
        app.logger.error(traceback.format_exc())
        flash('Sayfa yüklenirken hata oluştu.', 'danger')
        return redirect(url_for('admin'))

@app.route('/ders_notlari')
@admin_required
def list_ders_notlari():
    try:
        form = DersNotuForm()
        page = request.args.get('page', 1, type=int)
        per_page = 10
        
        # Filtreleme parametrelerini al
        sinif_id = request.args.get('sinif_id', type=int)
        ders_id = request.args.get('ders_id', type=int)
        unite_id = request.args.get('unite_id', type=int)
        icerik_id = request.args.get('icerik_id', type=int)
        
        # Base query
        query = DersNotu.query

        # Filtreleri uygula
        if sinif_id:
            query = query.filter(DersNotu.sinif_id == sinif_id)
        if ders_id:
            query = query.filter(DersNotu.ders_id == ders_id)
        if unite_id:
            query = query.filter(DersNotu.unite_id == unite_id)
        if icerik_id:
            query = query.filter(DersNotu.icerik_id == icerik_id)
        
        # Sıralama ve sayfalama
        pagination = query.order_by(DersNotu.eklenme_tarihi.desc()).paginate(
            page=page, per_page=per_page, error_out=False
        )
        ders_notlari = pagination.items
        
        # Filtre seçeneklerini getir
        siniflar = get_ordered_siniflar()
        dersler = get_ordered_dersler(sinif_id) if sinif_id else []
        uniteler = get_ordered_uniteler(ders_id) if ders_id else []
        icerikler = get_ordered_icerikler(unite_id) if unite_id else []

        return render_template(
            'list_ders_notlari.html',
            form=form,
            ders_notlari=ders_notlari,
            pagination=pagination,
            siniflar=siniflar,
            dersler=dersler,
            uniteler=uniteler,
            icerikler=icerikler,
            sinif_id=sinif_id,
            ders_id=ders_id,
            unite_id=unite_id,
            icerik_id=icerik_id
        )
                            
    except Exception as e:
        app.logger.error(f'Ders notları listeleme hatası: {str(e)}')
        app.logger.error(traceback.format_exc())
        flash('Ders notları listelenirken bir hata oluştu.', 'error')
        return redirect(url_for('admin'))
    
    


@app.route('/ders_notu_edit/<int:id>', methods=['GET', 'POST'])
@admin_required
def edit_ders_notu(id):
    """Admin - Ders Notu Düzenleme - Güvenli"""
    try:
        # ✅ Güvenli ID kontrolü
        if id <= 0:
            flash('Geçersiz ders notu ID.', 'danger')
            return redirect(url_for('list_ders_notlari'))
        
        # ✅ Ders notu varlık kontrolü
        ders_notu = DersNotu.query.get_or_404(id)
        form = DersNotuEditForm()

        # ✅ İçeriğin bağlı olduğu bilgileri güvenli şekilde al
        try:
            icerik = Icerik.query.get(ders_notu.icerik_id)
            unite = Unite.query.get(icerik.unite_id)
            ders = Ders.query.get(unite.ders_id)
            sinif = Sinif.query.get(ders.sinif_id)
        except Exception as e:
            app.logger.error(f"Related data loading error: {str(e)}")
            flash('İlişkili veriler yüklenirken hata oluştu.', 'danger')
            return redirect(url_for('list_ders_notlari'))

        # ✅ Select field choices'ları güvenli şekilde ayarla
        try:
            siniflar = get_ordered_siniflar()
            form.sinif.choices = [(0, 'Sınıf Seçiniz')] + [(s.id, s.sinif) for s in siniflar]
        except Exception as e:
            app.logger.error(f"Sınıf seçenekleri yükleme hatası: {str(e)}")
            form.sinif.choices = [(0, 'Sınıf Seçiniz')]

        if request.method == 'POST':
            # ✅ POST isteğinde seçili değerlere göre choices'ları güvenli güncelle
            sinif_id = SecurityService.sanitize_input(str(form.sinif.data), 10) if form.sinif.data else None
            ders_id = SecurityService.sanitize_input(str(form.ders.data), 10) if form.ders.data else None
            unite_id = SecurityService.sanitize_input(str(form.unite.data), 10) if form.unite.data else None
            
            # ✅ Sınıf seçimi güvenli kontrolü
            if sinif_id and sinif_id.isdigit():
                try:
                    dersler = get_ordered_dersler(int(sinif_id))
                    form.ders.choices = [(0, 'Ders Seçiniz')] + [(d.id, d.ders_adi) for d in dersler]
                except Exception as e:
                    app.logger.error(f"Ders seçenekleri yükleme hatası: {str(e)}")
                    form.ders.choices = [(0, 'Ders Seçiniz')]
            
            # ✅ Ders seçimi güvenli kontrolü
            if ders_id and ders_id.isdigit():
                try:
                    uniteler = get_ordered_uniteler(int(ders_id))
                    form.unite.choices = [(0, 'Ünite Seçiniz')] + [(u.id, u.unite) for u in uniteler]
                except Exception as e:
                    app.logger.error(f"Ünite seçenekleri yükleme hatası: {str(e)}")
                    form.unite.choices = [(0, 'Ünite Seçiniz')]
            
            # ✅ Ünite seçimi güvenli kontrolü
            if unite_id and unite_id.isdigit():
                try:
                    icerikler = get_ordered_icerikler(int(unite_id))
                    form.icerik.choices = [(0, 'İçerik Seçiniz')] + [(i.id, i.baslik) for i in icerikler]
                except Exception as e:
                    app.logger.error(f"İçerik seçenekleri yükleme hatası: {str(e)}")
                    form.icerik.choices = [(0, 'İçerik Seçiniz')]
        else:
            # ✅ GET isteği - mevcut verilere göre seçenekleri ayarla
            try:
                dersler = get_ordered_dersler(sinif.id)
                form.ders.choices = [(0, 'Ders Seçiniz')] + [(d.id, d.ders_adi) for d in dersler]
                
                uniteler = get_ordered_uniteler(ders.id)
                form.unite.choices = [(0, 'Ünite Seçiniz')] + [(u.id, u.unite) for u in uniteler]
                
                icerikler = get_ordered_icerikler(unite.id)
                form.icerik.choices = [(0, 'İçerik Seçiniz')] + [(i.id, i.baslik) for i in icerikler]

                # ✅ Form alanlarını güvenli şekilde doldur
                form.sinif.data = sinif.id
                form.ders.data = ders.id
                form.unite.data = unite.id
                form.icerik.data = ders_notu.icerik_id
                form.baslik.data = ders_notu.baslik
            except Exception as e:
                app.logger.error(f"Form initialization error: {str(e)}")
                flash('Form verileri yüklenirken hata oluştu.', 'danger')
                return redirect(url_for('list_ders_notlari'))

        if form.validate_on_submit():
            try:
                # ✅ Form verilerini güvenli şekilde al
                new_baslik = SecurityService.sanitize_input(form.baslik.data, 200)
                new_icerik_id = form.icerik.data
                
                # ✅ Başlık kontrolü
                if not new_baslik or len(new_baslik.strip()) < 3:
                    flash('Başlık en az 3 karakter olmalıdır.', 'warning')
                    return redirect(url_for('edit_ders_notu', id=id))
                
                # ✅ İçerik doğrulama
                if not new_icerik_id:
                    flash('İçerik seçimi zorunludur.', 'warning')
                    return redirect(url_for('edit_ders_notu', id=id))
                
                # ✅ Aynı başlıkta başka ders notu var mı kontrol et
                if new_baslik != ders_notu.baslik or new_icerik_id != ders_notu.icerik_id:
                    existing_note = DersNotu.query.filter(
                        DersNotu.baslik == new_baslik,
                        DersNotu.icerik_id == new_icerik_id,
                        DersNotu.id != id
                    ).first()
                    if existing_note:
                        flash('Aynı başlıkta bir ders notu zaten mevcut!', 'warning')
                        return redirect(url_for('edit_ders_notu', id=id))
                
                # ✅ PDF dosyası değiştirildi mi kontrol et - güvenli
                if form.pdf.data and form.pdf.data.filename:
                    file = form.pdf.data
                    
                    # ✅ Dosya güvenlik kontrolü
                    if not allowed_pdf_file(file.filename):
                        flash('Sadece PDF dosyası yüklenebilir!', 'danger')
                        return redirect(url_for('edit_ders_notu', id=id))
                    
                    # ✅ Dosya boyutu kontrolü (10MB maksimum)
                    file.seek(0, 2)  # Dosya sonuna git
                    file_size = file.tell()
                    file.seek(0)  # Başa dön
                    
                    if file_size > 10 * 1024 * 1024:  # 10MB
                        flash('PDF dosyası 10MB\'dan büyük olamaz!', 'danger')
                        return redirect(url_for('edit_ders_notu', id=id))
                    
                    # ✅ MIME type kontrolü (ek güvenlik)
                    import mimetypes
                    mime_type, _ = mimetypes.guess_type(file.filename)
                    allowed_pdf_mimes = ['application/pdf']
                    
                    if mime_type not in allowed_pdf_mimes:
                        flash('Geçersiz dosya türü! Sadece PDF dosyaları kabul edilir.', 'danger')
                        return redirect(url_for('edit_ders_notu', id=id))
                    
                    # ✅ Eski PDF'i güvenli şekilde sil
                    if ders_notu.dosya_adi:
                        old_pdf_path = _abspath_join(app.config['PDF_UPLOAD_FOLDER'], ders_notu.dosya_adi)
                        try:
                            if is_within_directory(app.config['PDF_UPLOAD_FOLDER'], old_pdf_path) and os.path.exists(old_pdf_path):
                                os.remove(old_pdf_path)
                                app.logger.info(f"Deleted old PDF: {ders_notu.dosya_adi}")
                        except Exception as e:
                            app.logger.error(f"Old PDF deletion error: {str(e)}")
                    
                    # ✅ Güvenli dosya adı oluştur
                    filename = secure_filename(file.filename)
                    timestamp = datetime.utcnow().strftime('%Y%m%d_%H%M%S')
                    unique_filename = f"{timestamp}_{filename}"
                    
                    # ✅ Dosya kaydetme yolu kontrolü
                    upload_path = _abspath_join(app.config['PDF_UPLOAD_FOLDER'], unique_filename)

                    # Path traversal saldırısını önle
                    if not is_within_directory(app.config['PDF_UPLOAD_FOLDER'], upload_path):
                        flash('Güvenlik hatası: Geçersiz dosya yolu!', 'danger')
                        return redirect(url_for('edit_ders_notu', id=id))

                    # ✅ Yeni PDF'i kaydet
                    file.save(upload_path)
                    ders_notu.dosya_adi = unique_filename

                # ✅ Güvenli güncelleme
                old_data = {
                    'baslik': ders_notu.baslik,
                    'icerik_id': ders_notu.icerik_id
                }
                
                ders_notu.baslik = new_baslik
                ders_notu.icerik_id = new_icerik_id
                
                db.session.commit()
                
                # ✅ Güvenli log yazma
                changes = []
                for key, old_value in old_data.items():
                    new_value = getattr(ders_notu, key)
                    if old_value != new_value:
                        changes.append(key)
                
                app.logger.info(f"Admin {current_user.id} updated PDF note {id} - Changed fields: {changes}")
                
                flash('Ders notu başarıyla güncellendi!', 'success')
                return redirect(url_for('list_ders_notlari'))
                
            except Exception as e:
                db.session.rollback()
                
                # ✅ Hata durumunda yeni yüklenen dosyayı temizle
                if 'unique_filename' in locals():
                    try:
                        error_file_path = _abspath_join(app.config['PDF_UPLOAD_FOLDER'], unique_filename)
                        if is_within_directory(app.config['PDF_UPLOAD_FOLDER'], error_file_path) and os.path.exists(error_file_path):
                            os.remove(error_file_path)
                    except Exception:
                        pass
                
                app.logger.error(f"PDF note update error: {str(e)}")
                app.logger.error(traceback.format_exc())
                flash('Ders notu güncellenirken bir hata oluştu. Lütfen daha sonra tekrar deneyiniz.', 'danger')
                return redirect(url_for('edit_ders_notu', id=id))

        # ✅ Form validation hataları
        if form.errors:
            for field, errors in form.errors.items():
                for error in errors:
                    flash(f'{field}: {error}', 'danger')
        
        return render_template('edit_ders_notu.html', 
                             form=form, 
                             ders_notu=ders_notu,
                             title='Ders Notu Düzenle')
                             
    except Exception as e:
        db.session.rollback()
        app.logger.error(f"Edit PDF note page error: {str(e)}")
        app.logger.error(traceback.format_exc())
        flash('Sayfa yüklenirken hata oluştu.', 'danger')
        return redirect(url_for('list_ders_notlari'))
  


@app.route('/video_ekle', methods=['GET', 'POST'])
@admin_required
def video_ekle():
    """Admin - Video Ekleme - Güvenli"""
    try:
        form = VideoForm()
        _, _, _, pre_icerik_id = _populate_curriculum_form(form, is_post=(request.method == 'POST'))
        if request.method == 'GET' and pre_icerik_id > 0:
            form.sira.data = _next_video_sira(pre_icerik_id, is_short=False)

        if form.validate_on_submit():
            try:
                # ✅ Form verilerini güvenli şekilde al
                video_url = SecurityService.sanitize_input(form.video_url.data, 500)
                video_title = SecurityService.sanitize_input(form.video_title.data, 200)
                icerik_id = form.icerik.data
                sira = form.sira.data
                
                # ✅ Video URL kontrolü
                if not video_url or len(video_url.strip()) < 10:
                    flash('Geçerli bir video URL\'si giriniz.', 'danger')
                    return redirect(request.url)
                
                # ✅ Video başlığı kontrolü
                if not video_title or len(video_title.strip()) < 3:
                    flash('Video başlığı en az 3 karakter olmalıdır.', 'warning')
                    return redirect(request.url)
                
                # ✅ İçerik ID kontrolü
                if not icerik_id or icerik_id <= 0:
                    flash('Lütfen geçerli bir içerik seçiniz.', 'warning')
                    return redirect(request.url)
                
                # ✅ İçerik varlık kontrolü
                icerik_check = Icerik.query.get(icerik_id)
                if not icerik_check:
                    flash('Seçilen içerik bulunamadı.', 'danger')
                    return redirect(request.url)
                
                # ✅ Shorts linki girildiyse ayrı Shorts ekranına yönlendir
                if '/shorts/' in video_url.lower():
                    flash('YouTube Shorts videoları için lütfen "Shorts Ekleme" bölümünü kullanınız.', 'warning')
                    return redirect(request.url)

                # ✅ Video URL format kontrolü (YouTube, Vimeo vb.)
                import re
                valid_patterns = [
                    r'(https?://)?(www\.)?(youtube\.com/watch\?v=|youtu\.be/)',
                    r'(https?://)?(www\.)?vimeo\.com/',
                    r'(https?://)?(www\.)?dailymotion\.com/',
                    r'(https?://)?(www\.)?facebook\.com/.*/videos/'
                ]
                
                is_valid_url = False
                for pattern in valid_patterns:
                    if re.search(pattern, video_url.lower()):
                        is_valid_url = True
                        break
                
                if not is_valid_url:
                    flash('Desteklenmeyen video platformu! YouTube, Vimeo, DailyMotion veya Facebook videoları kabul edilir.', 'warning')
                    return redirect(request.url)
                
                # ✅ Sıra numarası kontrolü
                if sira is None or sira < 0:
                    flash('Geçerli bir sıra numarası giriniz.', 'warning')
                    return redirect(request.url)
                
                # ✅ Aynı içerikte aynı sırada normal video var mı kontrolü (Shorts'lar ayrı sıralanır)
                existing_video = VideoIcerik.query.filter(
                    VideoIcerik.icerik_id == icerik_id,
                    VideoIcerik.sira == sira,
                    ~VideoIcerik.video_url.ilike('%/shorts/%')
                ).first()
                if existing_video:
                    flash(f'Bu içerikte {sira} sıra numarasında zaten bir video bulunuyor.', 'warning')
                    return redirect(request.url)
                
                # ✅ Video nesnesini oluştur
                video = VideoIcerik(
                    icerik_id=icerik_id,
                    video_url=video_url.strip(),
                    video_title=video_title.strip(),
                    sira=sira,
                    aktif=True,  # Yeni videolar aktif
                    eklenme_tarihi=datetime.utcnow()
                )
                
                db.session.add(video)
                db.session.commit()
                
                # ✅ Güvenli log yazma
                app.logger.info(f"Admin {current_user.id} added video - Title: {video_title}, Content: {icerik_id}, Order: {sira}")
                
                flash('Video başarıyla eklendi!', 'success')
                return redirect(url_for('video_ekle'))
                
            except Exception as e:
                db.session.rollback()
                app.logger.error(f"Video adding error: {str(e)}")
                app.logger.error(traceback.format_exc())
                flash('Video eklenirken bir hata oluştu. Lütfen daha sonra tekrar deneyiniz.', 'danger')
                return redirect(request.url)

        # ✅ Form validation hataları
        if form.errors:
            for field, errors in form.errors.items():
                for error in errors:
                    flash(f'{field}: {error}', 'danger')

        return render_template('video_ekle.html', 
                             form=form,
                             title='Video Ekleme')
                             
    except Exception as e:
        db.session.rollback()
        app.logger.error(f"Add video page error: {str(e)}")
        app.logger.error(traceback.format_exc())
        flash('Sayfa yüklenirken hata oluştu.', 'danger')
        return redirect(url_for('admin'))
    
    
    
@app.route('/video_delete/<int:id>', methods=['POST'])
@admin_required
def delete_video(id):
    video = VideoIcerik.query.get_or_404(id)
    db.session.delete(video)
    db.session.commit()
    flash('Video başarıyla silindi.', 'success')
    return redirect(url_for('list_videolar'))




@app.route('/videolar')
@admin_required
def list_videolar():
    form = VideoForm()
    page = request.args.get('page', 1, type=int)
    per_page = 10  # Her sayfada gösterilecek video sayısı
    
    # Filtreleme parametrelerini al
    sinif_id = request.args.get('sinif_id', type=int)
    ders_id = request.args.get('ders_id', type=int)
    unite_id = request.args.get('unite_id', type=int)
    icerik_id = request.args.get('icerik_id', type=int)
    
    # Base query - İlişkileri tek seferde yükle (sadece normal videolar, Shorts hariç)
    query = VideoIcerik.query.join(VideoIcerik.icerik).join(Icerik.unite).join(Unite.ders).join(Ders.sinif).filter(
        ~VideoIcerik.video_url.ilike('%/shorts/%')
    )
    
    # Filtreleri uygula
    if sinif_id:
        query = query.filter(Sinif.id == sinif_id)
    if ders_id:
        query = query.filter(Ders.id == ders_id)
    if unite_id:
        query = query.filter(Unite.id == unite_id)
    if icerik_id:
        query = query.filter(VideoIcerik.icerik_id == icerik_id)
    
    # Sıralama
    query = query.order_by(VideoIcerik.sira.asc())
    
    try:
        # Sayfalama
        pagination = query.paginate(page=page, per_page=per_page, error_out=False)
        videolar = pagination.items
        
        # Filtre seçeneklerini getir
        siniflar = get_ordered_siniflar()
        dersler = get_ordered_dersler(sinif_id) if sinif_id else []
        uniteler = get_ordered_uniteler(ders_id) if ders_id else []
        icerikler = get_ordered_icerikler(unite_id) if unite_id else []

        return render_template('list_videolar.html',
                            form=form,
                            videolar=videolar,
                            pagination=pagination,
                            siniflar=siniflar,
                            dersler=dersler,
                            uniteler=uniteler,
                            icerikler=icerikler,
                            sinif_id=sinif_id,
                            ders_id=ders_id,
                            unite_id=unite_id,
                            icerik_id=icerik_id)
                            
    except Exception as e:
        app.logger.error(f'Video listeleme hatası: {str(e)}')
        flash('Videolar listelenirken bir hata oluştu.', 'error')
        return redirect(url_for('admin'))
    
    
    

@app.route('/video_edit/<int:id>', methods=['GET', 'POST'])
@admin_required
def edit_video(id):
    """Admin - Video Düzenleme - Güvenli"""
    try:
        # ✅ Güvenli ID kontrolü
        if id <= 0:
            flash('Geçersiz video ID.', 'danger')
            return redirect(url_for('list_videolar'))
        
        # ✅ Video varlık kontrolü
        video = VideoIcerik.query.get_or_404(id)
        form = VideoEditForm()

        # ✅ İçeriğin bağlı olduğu bilgileri güvenli şekilde al
        try:
            icerik = Icerik.query.get(video.icerik_id)
            unite = Unite.query.get(icerik.unite_id)
            ders = Ders.query.get(unite.ders_id)
            sinif = Sinif.query.get(ders.sinif_id)
        except Exception as e:
            app.logger.error(f"Related data loading error: {str(e)}")
            flash('İlişkili veriler yüklenirken hata oluştu.', 'danger')
            return redirect(url_for('list_videolar'))

        # ✅ Select field choices'ları güvenli şekilde ayarla
        try:
            siniflar = get_ordered_siniflar()
            form.sinif.choices = [(0, 'Sınıf Seçiniz')] + [(s.id, s.sinif) for s in siniflar]
        except Exception as e:
            app.logger.error(f"Sınıf seçenekleri yükleme hatası: {str(e)}")
            form.sinif.choices = [(0, 'Sınıf Seçiniz')]

        if request.method == 'POST':
            # ✅ POST isteğinde seçili değerlere göre choices'ları güvenli güncelle
            sinif_id = SecurityService.sanitize_input(str(form.sinif.data), 10) if form.sinif.data else None
            ders_id = SecurityService.sanitize_input(str(form.ders.data), 10) if form.ders.data else None
            unite_id = SecurityService.sanitize_input(str(form.unite.data), 10) if form.unite.data else None
            
            # ✅ Sınıf seçimi güvenli kontrolü
            if sinif_id and sinif_id.isdigit():
                try:
                    dersler = get_ordered_dersler(int(sinif_id))
                    form.ders.choices = [(0, 'Ders Seçiniz')] + [(d.id, d.ders_adi) for d in dersler]
                except Exception as e:
                    app.logger.error(f"Ders seçenekleri yükleme hatası: {str(e)}")
                    form.ders.choices = [(0, 'Ders Seçiniz')]
            
            # ✅ Ders seçimi güvenli kontrolü
            if ders_id and ders_id.isdigit():
                try:
                    uniteler = get_ordered_uniteler(int(ders_id))
                    form.unite.choices = [(0, 'Ünite Seçiniz')] + [(u.id, u.unite) for u in uniteler]
                except Exception as e:
                    app.logger.error(f"Ünite seçenekleri yükleme hatası: {str(e)}")
                    form.unite.choices = [(0, 'Ünite Seçiniz')]
            
            # ✅ Ünite seçimi güvenli kontrolü
            if unite_id and unite_id.isdigit():
                try:
                    icerikler = get_ordered_icerikler(int(unite_id))
                    form.icerik.choices = [(0, 'İçerik Seçiniz')] + [(i.id, i.baslik) for i in icerikler]
                except Exception as e:
                    app.logger.error(f"İçerik seçenekleri yükleme hatası: {str(e)}")
                    form.icerik.choices = [(0, 'İçerik Seçiniz')]
        else:
            # ✅ GET isteği - mevcut verilere göre seçenekleri ayarla
            try:
                dersler = get_ordered_dersler(sinif.id)
                form.ders.choices = [(0, 'Ders Seçiniz')] + [(d.id, d.ders_adi) for d in dersler]
                
                uniteler = get_ordered_uniteler(ders.id)
                form.unite.choices = [(0, 'Ünite Seçiniz')] + [(u.id, u.unite) for u in uniteler]
                
                icerikler = get_ordered_icerikler(unite.id)
                form.icerik.choices = [(0, 'İçerik Seçiniz')] + [(i.id, i.baslik) for i in icerikler]

                # ✅ Form alanlarını güvenli şekilde doldur
                form.sinif.data = sinif.id
                form.ders.data = ders.id
                form.unite.data = unite.id
                form.icerik.data = video.icerik_id
                form.video_url.data = video.video_url
                form.video_title.data = video.video_title
                form.sira.data = video.sira
            except Exception as e:
                app.logger.error(f"Form initialization error: {str(e)}")
                flash('Form verileri yüklenirken hata oluştu.', 'danger')
                return redirect(url_for('list_videolar'))

        if form.validate_on_submit():
            try:
                # ✅ Form verilerini güvenli şekilde al
                new_video_url = SecurityService.sanitize_input(form.video_url.data, 500)
                new_video_title = SecurityService.sanitize_input(form.video_title.data, 200)
                new_icerik_id = form.icerik.data
                new_sira = form.sira.data
                
                # ✅ Video URL kontrolü
                if not new_video_url or len(new_video_url.strip()) < 10:
                    flash('Geçerli bir video URL\'si giriniz.', 'danger')
                    return redirect(url_for('edit_video', id=id))
                
                # ✅ Video başlığı kontrolü
                if not new_video_title or len(new_video_title.strip()) < 3:
                    flash('Video başlığı en az 3 karakter olmalıdır.', 'warning')
                    return redirect(url_for('edit_video', id=id))
                
                # ✅ İçerik ID kontrolü
                if not new_icerik_id or new_icerik_id <= 0:
                    flash('Lütfen geçerli bir içerik seçiniz.', 'warning')
                    return redirect(url_for('edit_video', id=id))
                
                # ✅ İçerik varlık kontrolü
                icerik_check = Icerik.query.get(new_icerik_id)
                if not icerik_check:
                    flash('Seçilen içerik bulunamadı.', 'danger')
                    return redirect(url_for('edit_video', id=id))
                
                # ✅ Shorts linki girildiyse uyar
                if '/shorts/' in new_video_url.lower():
                    flash('YouTube Shorts videoları için lütfen "Shorts Listesi" bölümünü kullanınız.', 'warning')
                    return redirect(url_for('edit_video', id=id))

                # ✅ Video URL format kontrolü (YouTube, Vimeo vb.)
                import re
                valid_patterns = [
                    r'(https?://)?(www\.)?(youtube\.com/watch\?v=|youtu\.be/)',
                    r'(https?://)?(www\.)?vimeo\.com/',
                    r'(https?://)?(www\.)?dailymotion\.com/',
                    r'(https?://)?(www\.)?facebook\.com/.*/videos/'
                ]
                
                is_valid_url = False
                for pattern in valid_patterns:
                    if re.search(pattern, new_video_url.lower()):
                        is_valid_url = True
                        break
                
                if not is_valid_url:
                    flash('Desteklenmeyen video platformu! YouTube, Vimeo, DailyMotion veya Facebook videoları kabul edilir.', 'warning')
                    return redirect(url_for('edit_video', id=id))
                
                # ✅ Sıra numarası kontrolü
                if new_sira is None or new_sira < 0:
                    flash('Geçerli bir sıra numarası giriniz.', 'warning')
                    return redirect(url_for('edit_video', id=id))
                
                # ✅ Aynı içerikte aynı sırada başka normal video var mı kontrolü
                if new_icerik_id != video.icerik_id or new_sira != video.sira:
                    existing_video = VideoIcerik.query.filter(
                        VideoIcerik.icerik_id == new_icerik_id,
                        VideoIcerik.sira == new_sira,
                        VideoIcerik.id != id,
                        ~VideoIcerik.video_url.ilike('%/shorts/%')
                    ).first()
                    if existing_video:
                        flash(f'Bu içerikte {new_sira} sıra numarasında zaten başka bir video bulunuyor.', 'warning')
                        return redirect(url_for('edit_video', id=id))
                
                # ✅ Güvenli güncelleme
                old_data = {
                    'video_url': video.video_url,
                    'video_title': video.video_title,
                    'icerik_id': video.icerik_id,
                    'sira': video.sira
                }
                
                video.icerik_id = new_icerik_id
                video.video_url = new_video_url.strip()
                video.video_title = new_video_title.strip()
                video.sira = new_sira
                
                db.session.commit()
                
                # ✅ Güvenli log yazma
                changes = []
                for key, old_value in old_data.items():
                    new_value = getattr(video, key)
                    if old_value != new_value:
                        changes.append(key)
                
                app.logger.info(f"Admin {current_user.id} updated video {id} - Changed fields: {changes}")
                
                flash('Video başarıyla güncellendi!', 'success')
                return redirect(url_for('list_videolar'))
                
            except Exception as e:
                db.session.rollback()
                app.logger.error(f"Video update error: {str(e)}")
                app.logger.error(traceback.format_exc())
                flash('Video güncellenirken bir hata oluştu. Lütfen daha sonra tekrar deneyiniz.', 'danger')
                return redirect(url_for('edit_video', id=id))

        # ✅ Form validation hataları
        if form.errors:
            for field, errors in form.errors.items():
                for error in errors:
                    flash(f'{field}: {error}', 'danger')

        return render_template('edit_video.html', 
                             form=form, 
                             video=video,
                             title='Video Düzenle')
                             
    except Exception as e:
        db.session.rollback()
        app.logger.error(f"Edit video page error: {str(e)}")
        app.logger.error(traceback.format_exc())
        flash('Sayfa yüklenirken hata oluştu.', 'danger')
        return redirect(url_for('list_videolar'))


# ==========================================
# YOUTUBE SHORTS YÖNETİMİ (AYRI ALAN - MEVCUT video_icerik TABLOSU)
# ==========================================

SHORTS_URL_PATTERN = r'^(https?://)?(www\.|m\.)?youtube\.com/shorts/[a-zA-Z0-9_-]+'


@app.route('/shorts_ekle', methods=['GET', 'POST'])
@admin_required
def shorts_ekle():
    """Admin - YouTube Shorts Ekleme"""
    try:
        form = VideoForm()
        _, _, _, pre_icerik_id = _populate_curriculum_form(form, is_post=(request.method == 'POST'))
        if request.method == 'GET' and pre_icerik_id > 0:
            form.sira.data = _next_video_sira(pre_icerik_id, is_short=True)

        if form.validate_on_submit():
            try:
                video_url = SecurityService.sanitize_input(form.video_url.data, 500)
                video_title = SecurityService.sanitize_input(form.video_title.data, 200)
                icerik_id = form.icerik.data
                sira = form.sira.data

                if not video_url or not re.search(SHORTS_URL_PATTERN, video_url.strip(), re.IGNORECASE):
                    flash('Lütfen geçerli bir YouTube Shorts linki giriniz. (Örn: https://www.youtube.com/shorts/VIDEO_ID)', 'warning')
                    return redirect(request.url)

                if not video_title or len(video_title.strip()) < 3:
                    flash('Shorts başlığı en az 3 karakter olmalıdır.', 'warning')
                    return redirect(request.url)

                if not icerik_id or icerik_id <= 0 or not Icerik.query.get(icerik_id):
                    flash('Lütfen geçerli bir içerik seçiniz.', 'warning')
                    return redirect(request.url)

                if sira is None or sira < 0:
                    flash('Geçerli bir sıra numarası giriniz.', 'warning')
                    return redirect(request.url)

                existing_short = VideoIcerik.query.filter(
                    VideoIcerik.icerik_id == icerik_id,
                    VideoIcerik.sira == sira,
                    VideoIcerik.video_url.ilike('%/shorts/%')
                ).first()
                if existing_short:
                    flash(f'Bu içerikte {sira} sıra numarasında zaten bir Shorts videosu bulunuyor.', 'warning')
                    return redirect(request.url)

                short_video = VideoIcerik(
                    icerik_id=icerik_id,
                    video_url=video_url.strip(),
                    video_title=video_title.strip(),
                    sira=sira,
                    aktif=True,
                    eklenme_tarihi=datetime.utcnow()
                )
                db.session.add(short_video)
                db.session.commit()

                app.logger.info(f"Admin {current_user.id} added Shorts - Title: {video_title}, Content: {icerik_id}, Order: {sira}")
                flash('YouTube Shorts başarıyla eklendi!', 'success')
                return redirect(url_for('shorts_ekle'))

            except Exception as e:
                db.session.rollback()
                app.logger.error(f"Shorts adding error: {str(e)}")
                app.logger.error(traceback.format_exc())
                flash('Shorts eklenirken bir hata oluştu. Lütfen tekrar deneyiniz.', 'danger')
                return redirect(request.url)

        if form.errors:
            for field, errors in form.errors.items():
                for error in errors:
                    flash(f'{field}: {error}', 'danger')

        return render_template('shorts_ekle.html', form=form, title='Shorts Ekleme')

    except Exception as e:
        db.session.rollback()
        app.logger.error(f"Add shorts page error: {str(e)}")
        app.logger.error(traceback.format_exc())
        flash('Sayfa yüklenirken hata oluştu.', 'danger')
        return redirect(url_for('admin'))


def _build_shorts_filter_query(sinif_id=None, ders_id=None, unite_id=None, icerik_id=None, q=None, eager=False):
    """Yalnızca YouTube Shorts kayıtlarını filtreleyen sorgu oluşturucu."""
    query = VideoIcerik.query.join(VideoIcerik.icerik).join(Icerik.unite).join(Unite.ders).join(Ders.sinif).filter(
        VideoIcerik.video_url.ilike('%/shorts/%')
    )
    if eager:
        query = query.options(
            joinedload(VideoIcerik.icerik)
            .joinedload(Icerik.unite)
            .joinedload(Unite.ders)
            .joinedload(Ders.sinif)
        )
    if sinif_id:
        query = query.filter(Sinif.id == sinif_id)
    if ders_id:
        query = query.filter(Ders.id == ders_id)
    if unite_id:
        query = query.filter(Unite.id == unite_id)
    if icerik_id:
        query = query.filter(VideoIcerik.icerik_id == icerik_id)
    if q:
        like_q = f'%{q}%'
        query = query.filter(db.or_(
            VideoIcerik.video_title.ilike(like_q),
            VideoIcerik.video_url.ilike(like_q)
        ))
    return query


def _renumber_shorts_for_icerikler(icerik_ids):
    """Etkilenen içeriklerde kalan Shorts sıra numaralarını 1, 2, 3... olarak yeniden düzenler."""
    for ic_id in sorted({i for i in icerik_ids if i}):
        remaining = (
            VideoIcerik.query
            .filter(
                VideoIcerik.icerik_id == ic_id,
                VideoIcerik.video_url.ilike('%/shorts/%')
            )
            .order_by(VideoIcerik.sira.asc(), VideoIcerik.id.asc())
            .all()
        )
        for idx, item in enumerate(remaining, start=1):
            item.sira = idx


def _shorts_redirect_params(src, include_page=True):
    """Shorts listeleme filtre ve sıralama parametrelerini yönlendirme için toplar."""
    params = {}
    for key in ('sinif_id', 'ders_id', 'unite_id', 'icerik_id'):
        raw = src.get(key)
        if raw:
            try:
                val = int(raw)
                if val > 0:
                    params[key] = val
            except (ValueError, TypeError):
                pass
    q_val = (src.get('q') or '').strip()
    if q_val:
        params['q'] = q_val
    sort_val = (src.get('sort') or '').strip()
    if sort_val in ('newest', 'oldest', 'sira'):
        params['sort'] = sort_val
    if include_page:
        raw_page = src.get('page')
        if raw_page:
            try:
                p_val = int(raw_page)
                if p_val > 1:
                    params['page'] = p_val
            except (ValueError, TypeError):
                pass
    return params


@app.route('/shorts')
@admin_required
def list_shorts():
    """Admin - YouTube Shorts Listesi"""
    form = VideoForm()
    page = max(1, request.args.get('page', 1, type=int) or 1)
    per_page = 25

    sinif_id = request.args.get('sinif_id', type=int)
    ders_id = request.args.get('ders_id', type=int)
    unite_id = request.args.get('unite_id', type=int)
    icerik_id = request.args.get('icerik_id', type=int)
    q = (request.args.get('q') or '').strip()
    raw_sort = (request.args.get('sort') or '').strip()
    effective_sort = raw_sort if raw_sort in ('newest', 'oldest', 'sira') else ('sira' if icerik_id else 'newest')

    query = _build_shorts_filter_query(
        sinif_id=sinif_id,
        ders_id=ders_id,
        unite_id=unite_id,
        icerik_id=icerik_id,
        q=q,
        eager=True,
    )

    if effective_sort == 'oldest':
        query = query.order_by(VideoIcerik.id.asc())
    elif effective_sort == 'sira':
        query = query.order_by(VideoIcerik.sira.asc(), VideoIcerik.id.asc())
    else:
        query = query.order_by(VideoIcerik.id.desc())

    try:
        pagination = query.paginate(page=page, per_page=per_page, error_out=False)
        if page > 1 and pagination.pages > 0 and page > pagination.pages:
            redirect_params = _shorts_redirect_params(request.args, include_page=False)
            if pagination.pages > 1:
                redirect_params['page'] = pagination.pages
            return redirect(url_for('list_shorts', **redirect_params))

        shorts_list = pagination.items

        siniflar = get_ordered_siniflar()
        dersler = get_ordered_dersler(sinif_id) if sinif_id else []
        uniteler = get_ordered_uniteler(ders_id) if ders_id else []
        icerikler = get_ordered_icerikler(unite_id) if unite_id else []

        scope_parts = []
        if sinif_id:
            s_obj = db.session.get(Sinif, sinif_id)
            if s_obj:
                scope_parts.append(s_obj.sinif)
        if ders_id:
            d_obj = db.session.get(Ders, ders_id)
            if d_obj:
                scope_parts.append(d_obj.ders_adi)
        if unite_id:
            u_obj = db.session.get(Unite, unite_id)
            if u_obj:
                scope_parts.append(u_obj.unite)
        if icerik_id:
            i_obj = db.session.get(Icerik, icerik_id)
            if i_obj:
                scope_parts.append(i_obj.baslik)

        filter_scope_label = ' › '.join(scope_parts) if scope_parts else 'Tüm Shorts Arşivi'
        if q:
            filter_scope_label += f' (Arama: "{q}")'

        has_active_filter = bool(sinif_id or ders_id or unite_id or icerik_id or q)

        return render_template(
            'list_shorts.html',
            form=form,
            shorts_list=shorts_list,
            pagination=pagination,
            siniflar=siniflar,
            dersler=dersler,
            uniteler=uniteler,
            icerikler=icerikler,
            sinif_id=sinif_id,
            ders_id=ders_id,
            unite_id=unite_id,
            icerik_id=icerik_id,
            q=q,
            sort=effective_sort,
            has_active_filter=has_active_filter,
            filter_scope_label=filter_scope_label,
        )
    except Exception as e:
        app.logger.error(f'Shorts listeleme hatası: {str(e)}')
        flash('Shorts videoları listelenirken bir hata oluştu.', 'danger')
        return redirect(url_for('admin'))


@app.route('/shorts_edit/<int:id>', methods=['GET', 'POST'])
@admin_required
def edit_shorts(id):
    """Admin - YouTube Shorts Düzenleme"""
    try:
        if id <= 0:
            flash('Geçersiz Shorts ID.', 'danger')
            return redirect(url_for('list_shorts'))

        video = VideoIcerik.query.get_or_404(id)
        if not video.is_short:
            flash('Bu kayıt bir YouTube Shorts değil; normal video düzenleme sayfasına yönlendirildiniz.', 'info')
            return redirect(url_for('edit_video', id=id))

        form = VideoEditForm()

        try:
            icerik = Icerik.query.get(video.icerik_id)
            unite = Unite.query.get(icerik.unite_id)
            ders = Ders.query.get(unite.ders_id)
            sinif = Sinif.query.get(ders.sinif_id)
        except Exception as e:
            app.logger.error(f"Shorts related data loading error: {str(e)}")
            flash('İlişkili veriler yüklenirken hata oluştu.', 'danger')
            return redirect(url_for('list_shorts'))

        siniflar = get_ordered_siniflar()
        form.sinif.choices = [(0, 'Sınıf Seçiniz')] + [(s.id, s.sinif) for s in siniflar]

        if request.method == 'POST':
            sinif_id = SecurityService.sanitize_input(str(form.sinif.data), 10) if form.sinif.data else None
            ders_id = SecurityService.sanitize_input(str(form.ders.data), 10) if form.ders.data else None
            unite_id = SecurityService.sanitize_input(str(form.unite.data), 10) if form.unite.data else None

            if sinif_id and sinif_id.isdigit() and int(sinif_id) > 0:
                dersler = get_ordered_dersler(int(sinif_id))
                form.ders.choices = [(0, 'Ders Seçiniz')] + [(d.id, d.ders_adi) for d in dersler]
            else:
                form.ders.choices = [(0, 'Ders Seçiniz')]

            if ders_id and ders_id.isdigit() and int(ders_id) > 0:
                uniteler = get_ordered_uniteler(int(ders_id))
                form.unite.choices = [(0, 'Ünite Seçiniz')] + [(u.id, u.unite) for u in uniteler]
            else:
                form.unite.choices = [(0, 'Ünite Seçiniz')]

            if unite_id and unite_id.isdigit() and int(unite_id) > 0:
                icerikler = get_ordered_icerikler(int(unite_id))
                form.icerik.choices = [(0, 'İçerik Seçiniz')] + [(i.id, i.baslik) for i in icerikler]
            else:
                form.icerik.choices = [(0, 'İçerik Seçiniz')]
        else:
            dersler = get_ordered_dersler(sinif.id)
            form.ders.choices = [(0, 'Ders Seçiniz')] + [(d.id, d.ders_adi) for d in dersler]

            uniteler = get_ordered_uniteler(ders.id)
            form.unite.choices = [(0, 'Ünite Seçiniz')] + [(u.id, u.unite) for u in uniteler]

            icerikler = get_ordered_icerikler(unite.id)
            form.icerik.choices = [(0, 'İçerik Seçiniz')] + [(i.id, i.baslik) for i in icerikler]

            form.sinif.data = sinif.id
            form.ders.data = ders.id
            form.unite.data = unite.id
            form.icerik.data = video.icerik_id
            form.video_url.data = video.video_url
            form.video_title.data = video.video_title
            form.sira.data = video.sira

        if form.validate_on_submit():
            try:
                new_video_url = SecurityService.sanitize_input(form.video_url.data, 500)
                new_video_title = SecurityService.sanitize_input(form.video_title.data, 200)
                new_icerik_id = form.icerik.data
                new_sira = form.sira.data

                if not new_video_url or not re.search(SHORTS_URL_PATTERN, new_video_url.strip(), re.IGNORECASE):
                    flash('Lütfen geçerli bir YouTube Shorts linki giriniz. (Örn: https://www.youtube.com/shorts/VIDEO_ID)', 'warning')
                    return redirect(url_for('edit_shorts', id=id))

                if not new_video_title or len(new_video_title.strip()) < 3:
                    flash('Shorts başlığı en az 3 karakter olmalıdır.', 'warning')
                    return redirect(url_for('edit_shorts', id=id))

                if not new_icerik_id or new_icerik_id <= 0 or not Icerik.query.get(new_icerik_id):
                    flash('Lütfen geçerli bir içerik seçiniz.', 'warning')
                    return redirect(url_for('edit_shorts', id=id))

                if new_sira is None or new_sira < 0:
                    flash('Geçerli bir sıra numarası giriniz.', 'warning')
                    return redirect(url_for('edit_shorts', id=id))

                if new_icerik_id != video.icerik_id or new_sira != video.sira:
                    existing_short = VideoIcerik.query.filter(
                        VideoIcerik.icerik_id == new_icerik_id,
                        VideoIcerik.sira == new_sira,
                        VideoIcerik.id != id,
                        VideoIcerik.video_url.ilike('%/shorts/%')
                    ).first()
                    if existing_short:
                        flash(f'Bu içerikte {new_sira} sıra numarasında zaten başka bir Shorts videosu bulunuyor.', 'warning')
                        return redirect(url_for('edit_shorts', id=id))

                video.icerik_id = new_icerik_id
                video.video_url = new_video_url.strip()
                video.video_title = new_video_title.strip()
                video.sira = new_sira
                db.session.commit()

                app.logger.info(f"Admin {current_user.id} updated Shorts {id}")
                flash('YouTube Shorts başarıyla güncellendi!', 'success')
                return redirect(url_for('list_shorts'))

            except Exception as e:
                db.session.rollback()
                app.logger.error(f"Shorts update error: {str(e)}")
                app.logger.error(traceback.format_exc())
                flash('Shorts güncellenirken bir hata oluştu.', 'danger')
                return redirect(url_for('edit_shorts', id=id))

        if form.errors:
            for field, errors in form.errors.items():
                for error in errors:
                    flash(f'{field}: {error}', 'danger')

        return render_template('edit_shorts.html', form=form, video=video, title='Shorts Düzenle')

    except Exception as e:
        db.session.rollback()
        app.logger.error(f"Edit shorts page error: {str(e)}")
        app.logger.error(traceback.format_exc())
        flash('Sayfa yüklenirken hata oluştu.', 'danger')
        return redirect(url_for('list_shorts'))


@app.route('/shorts_delete/<int:id>', methods=['POST'])
@admin_required
def delete_shorts(id):
    """Admin - YouTube Shorts Tekil Silme"""
    redirect_params = _shorts_redirect_params(request.form)
    video = VideoIcerik.query.get_or_404(id)
    if not video.is_short:
        flash('Bu kayıt bir YouTube Shorts videosu değil.', 'warning')
        return redirect(url_for('list_shorts', **redirect_params))
    try:
        affected_icerik_id = video.icerik_id
        db.session.delete(video)
        db.session.flush()
        _renumber_shorts_for_icerikler([affected_icerik_id])
        db.session.commit()
        flash('YouTube Shorts başarıyla silindi.', 'success')
    except Exception as e:
        db.session.rollback()
        app.logger.error(f"Shorts tekil silme hatası (ID={id}): {str(e)}")
        flash('YouTube Shorts silinirken bir hata oluştu.', 'danger')
    return redirect(url_for('list_shorts', **redirect_params))


@app.route('/shorts_bulk_delete', methods=['POST'])
@admin_required
def bulk_delete_shorts():
    """Admin - Seçilen YouTube Shorts Videolarını Toplu Silme"""
    redirect_params = _shorts_redirect_params(request.form)
    raw_ids = request.form.getlist('selected_short_ids')

    valid_ids = []
    for sid in raw_ids:
        try:
            val = int(sid)
            if val > 0:
                valid_ids.append(val)
        except (ValueError, TypeError):
            continue

    valid_ids = list(dict.fromkeys(valid_ids))
    if not valid_ids:
        flash('Lütfen silmek için en az bir Shorts videosu seçiniz.', 'warning')
        return redirect(url_for('list_shorts', **redirect_params))

    if len(valid_ids) > 500:
        flash('Tek seferde en fazla 500 Shorts silebilirsiniz.', 'warning')
        return redirect(url_for('list_shorts', **redirect_params))

    try:
        videos = VideoIcerik.query.filter(
            VideoIcerik.id.in_(valid_ids),
            VideoIcerik.video_url.ilike('%/shorts/%')
        ).all()
        if not videos:
            flash('Seçilen Shorts videoları bulunamadı.', 'warning')
            return redirect(url_for('list_shorts', **redirect_params))

        target_ids = [v.id for v in videos]
        affected_icerik_ids = {v.icerik_id for v in videos}

        VideoIcerik.query.filter(VideoIcerik.id.in_(target_ids)).delete(synchronize_session=False)
        db.session.flush()
        _renumber_shorts_for_icerikler(affected_icerik_ids)
        db.session.commit()

        app.logger.info(f"Admin {current_user.id} toplu olarak {len(target_ids)} Shorts sildi: {target_ids}")
        flash(f'{len(target_ids)} adet YouTube Shorts başarıyla silindi.', 'success')
    except Exception as e:
        db.session.rollback()
        app.logger.error(f"Shorts toplu silme hatası: {str(e)}")
        flash('Seçilen Shorts videoları silinirken bir hata oluştu.', 'danger')

    return redirect(url_for('list_shorts', **redirect_params))


@app.route('/shorts_delete_all', methods=['POST'])
@admin_required
def delete_all_shorts():
    """Admin - Aktif Filtre Kapsamındaki Tüm YouTube Shorts Videolarını Silme"""
    redirect_params = _shorts_redirect_params(request.form, include_page=False)
    confirm_text = (request.form.get('confirm_text') or '').strip()
    if confirm_text != 'SİL':
        flash('Onay metni hatalı ("SİL" yazılmalıdır). Silme işlemi iptal edildi.', 'danger')
        return redirect(url_for('list_shorts', **redirect_params))

    sinif_id = redirect_params.get('sinif_id')
    ders_id = redirect_params.get('ders_id')
    unite_id = redirect_params.get('unite_id')
    icerik_id = redirect_params.get('icerik_id')
    q = redirect_params.get('q')

    try:
        rows = _build_shorts_filter_query(
            sinif_id=sinif_id,
            ders_id=ders_id,
            unite_id=unite_id,
            icerik_id=icerik_id,
            q=q,
            eager=False,
        ).with_entities(VideoIcerik.id, VideoIcerik.icerik_id).all()

        if not rows:
            flash('Silinecek eşleşen Shorts videosu bulunamadı.', 'warning')
            return redirect(url_for('list_shorts', **redirect_params))

        target_ids = [r[0] for r in rows]
        affected_icerik_ids = {r[1] for r in rows}

        VideoIcerik.query.filter(VideoIcerik.id.in_(target_ids)).delete(synchronize_session=False)
        db.session.flush()
        _renumber_shorts_for_icerikler(affected_icerik_ids)
        db.session.commit()

        app.logger.warning(
            f"Admin {current_user.id} tümünü sil ile {len(target_ids)} Shorts sildi (filtre={redirect_params})"
        )
        flash(f'{len(target_ids)} adet YouTube Shorts kalıcı olarak silindi.', 'success')
    except Exception as e:
        db.session.rollback()
        app.logger.error(f"Shorts tümünü silme hatası: {str(e)}")
        flash('Shorts videoları silinirken bir hata oluştu.', 'danger')

    return redirect(url_for('list_shorts', **redirect_params))




@app.route('/ders_notu_delete/<int:id>', methods=['POST'])
@admin_required
def delete_ders_notu(id):
    """Admin - Ders Notu Silme - Güvenli"""
    try:
        # ✅ Güvenli ID kontrolü
        if id <= 0:
            flash('Geçersiz ders notu ID.', 'danger')
            return redirect(url_for('list_ders_notlari'))
        
        # ✅ Ders notu varlık kontrolü
        ders_notu = DersNotu.query.get_or_404(id)
        
        # ✅ Güvenli CSRF token kontrolü
        from flask_wtf.csrf import validate_csrf, CSRFError
        try:
            validate_csrf(request.form.get('csrf_token'))
        except Exception:
            flash('Güvenlik hatası. Sayfayı yenileyin.', 'danger')
            return redirect(url_for('list_ders_notlari'))
        
        # ✅ Admin yetki kontrolü (ek güvenlik)
        if not current_user.is_authenticated or current_user.role != 'admin':
            flash('Bu işlem için yetkiniz yok.', 'danger')
            return redirect(url_for('list_ders_notlari'))
        
        try:
            # ✅ Ders notu bilgilerini log için sakla
            note_info = {
                'id': ders_notu.id,
                'baslik': ders_notu.baslik,
                'icerik_id': ders_notu.icerik_id,
                'dosya_adi': ders_notu.dosya_adi
            }
            
            # ✅ PDF dosyasını güvenli şekilde sil
            if ders_notu.dosya_adi:
                pdf_path = _abspath_join(app.config['PDF_UPLOAD_FOLDER'], ders_notu.dosya_adi)

                # Path traversal saldırısını önle
                if not is_within_directory(app.config['PDF_UPLOAD_FOLDER'], pdf_path):
                    app.logger.warning(f"Suspicious PDF path detected: {pdf_path}")
                else:
                    try:
                        if os.path.exists(pdf_path):
                            os.remove(pdf_path)
                            app.logger.info(f"Deleted PDF file: {ders_notu.dosya_adi}")
                    except Exception as e:
                        app.logger.error(f"PDF file deletion error: {str(e)}")
                        # Dosya silme hatası kritik değil, devam et
            
            # ✅ Ders notunu veritabanından sil
            db.session.delete(ders_notu)
            db.session.commit()
            
            # ✅ Güvenli log yazma
            app.logger.info(f"Admin {current_user.id} deleted PDF note {id} - Title: {note_info['baslik']}, Content: {note_info['icerik_id']}")
            
            flash('Ders notu başarıyla silindi.', 'success')
            return redirect(url_for('list_ders_notlari'))
            
        except Exception as e:
            db.session.rollback()
            app.logger.error(f"PDF note deletion error: {str(e)}")
            app.logger.error(traceback.format_exc())
            flash('Ders notu silinirken bir hata oluştu.', 'danger')
            return redirect(url_for('list_ders_notlari'))
            
    except Exception as e:
        db.session.rollback()
        app.logger.error(f"Delete PDF note page error: {str(e)}")
        app.logger.error(traceback.format_exc())
        flash('Silme işlemi sırasında hata oluştu.', 'danger')
        return redirect(url_for('list_ders_notlari'))
    
    
    



# Admin routes bölümünün sonuna ekle:

@app.route(f'{app.config["ADMIN_URL_PREFIX"]}/system/database-health')
@admin_required  
def database_health_check():
    """Admin - Database sağlık kontrolü"""
    try:
        # Performance stats
        perf_stats = performance_monitor.get_performance_stats()
        
        # Basic query test
        start_time = time.time()
        user_count = User.query.filter_by(role='user').count()
        basic_query_time = time.time() - start_time
        
        # Complex query test  
        start_time = time.time()
        if user_count > 0:
            stats = QueryOptimizer.get_user_progress_stats(1)
        else:
            stats = {}
        complex_query_time = time.time() - start_time
        
        # Connection test
        try:
            db.session.execute(text('SELECT 1'))
            connection_status = 'healthy'
        except Exception as e:
            connection_status = f'error: {str(e)}'
        
        # Health assessment
        health_score = 100
        alerts = []
        
        if basic_query_time > 0.1:
            health_score -= 20
            alerts.append(f"Yavaş temel sorgu: {basic_query_time:.3f}s")
            
        if complex_query_time > 0.2:
            health_score -= 20  
            alerts.append(f"Yavaş karmaşık sorgu: {complex_query_time:.3f}s")
            
        if connection_status != 'healthy':
            health_score -= 50
            alerts.append("Database bağlantı sorunu")
        
        health_data = {
            'overall_health': health_score,
            'health_status': 'Excellent' if health_score >= 90 else 'Good' if health_score >= 70 else 'Poor',
            'alerts': alerts,
            'connection_status': connection_status,
            'query_performance': {
                'basic_query_time': f"{basic_query_time:.3f}s",
                'complex_query_time': f"{complex_query_time:.3f}s",
                'user_count': user_count
            },
            'performance_stats': perf_stats,
            'timestamp': datetime.utcnow().isoformat()
        }
        
        # Simple template için JSON response
        return jsonify(health_data)
                             
    except Exception as e:
        app.logger.error(f"Database health check error: {str(e)}")
        return jsonify({'error': str(e), 'timestamp': datetime.utcnow().isoformat()})
    
    
@app.route(f'{app.config["ADMIN_URL_PREFIX"]}/settings', methods=['GET', 'POST'])
@login_required
@admin_required  # Sadece admin erişebilsin
def admin_settings():
    # Ayarları .env dosyasından çek (gizli anahtarlar HTML DOM'a açık basılmaz)
    mail_sender = current_app.config.get('MAIL_DEFAULT_SENDER', '')
    mail_password = current_app.config.get('MAIL_PASSWORD', '')
    google_client_id = current_app.config.get('GOOGLE_CLIENT_ID', '') or ''
    google_client_secret = current_app.config.get('GOOGLE_CLIENT_SECRET', '')
    google_client_id_masked = (google_client_id[:12] + '...' + google_client_id[-8:]) if len(google_client_id) > 20 else ('Tanımlı' if google_client_id else 'Tanımlı değil')

    if request.method == 'POST':
        flash('Ayarlar .env ve Docker Secrets üzerinden yüklenmektedir. Değişiklikler için sunucu yapılandırmasını güncelleyiniz.', 'info')
        return redirect(url_for('admin_settings'))

    return render_template('admin_settings.html',
                           mail_sender=mail_sender,
                           mail_password_set=bool(mail_password),
                           google_client_id_masked=google_client_id_masked,
                           google_client_secret_set=bool(google_client_secret),
                           indexnow_status=IndexNowService.get_status())


@app.route(f'{app.config["ADMIN_URL_PREFIX"]}/indexnow/status', methods=['GET'])
@login_required
@admin_required
def indexnow_status_api():
    """IndexNow durumunu JSON olarak döndür"""
    return jsonify(IndexNowService.get_status())


@app.route(f'{app.config["ADMIN_URL_PREFIX"]}/indexnow/submit-url', methods=['POST'])
@login_required
@admin_required
def indexnow_submit_url():
    """Admin panelinden tekil URL'yi IndexNow'a bildir"""
    url = request.form.get('url', '').strip()
    if not url:
        flash('Lütfen geçerli bir URL giriniz.', 'warning')
        return redirect(url_for('admin_settings'))
    
    success, msg = IndexNowService.submit_url(url, background=False)
    if success:
        flash(f'IndexNow bildirimi başarılı: {msg}', 'success')
    else:
        flash(f'IndexNow bildirimi başarısız: {msg}', 'danger')
    
    return redirect(url_for('admin_settings'))


@app.route(f'{app.config["ADMIN_URL_PREFIX"]}/indexnow/submit-all', methods=['POST'])
@login_required
@admin_required
def indexnow_submit_all():
    """Admin panelinden tüm public URL'leri IndexNow'a toplu bildir"""
    success, msg = IndexNowService.submit_all_public_urls(background=True)
    if success:
        flash(f'Toplu IndexNow bildirimi başlatıldı: {msg}', 'success')
    else:
        flash(f'Toplu IndexNow bildirimi başlatılamadı: {msg}', 'danger')
    
    return redirect(url_for('admin_settings'))  


@app.route(f'{app.config["ADMIN_URL_PREFIX"]}/system/performance-test')
@admin_required
def performance_test():
    """Admin - Performance benchmark test"""
    try:
        # Benchmark testlerini çalıştır
        test_results = performance_monitor.run_performance_benchmark()
        
        # Advanced Query Optimizer testleri
        advanced_tests = []
        
        # Test: Minimal user data
        try:
            start_time = time.time()
            user = AdvancedQueryOptimizer.get_minimal_user_data(1)
            test_time = time.time() - start_time
            advanced_tests.append({
                'test': 'Minimal User Data',
                'time': f"{test_time:.4f}s",
                'result': 'Success' if user else 'No data',
                'status': 'fast' if test_time < 0.05 else 'slow'
            })
        except Exception as e:
            advanced_tests.append({
                'test': 'Minimal User Data',
                'time': '0.000s',
                'result': f'Error: {str(e)}',
                'status': 'error'
            })
        
        # Test: Content summary
        try:
            start_time = time.time()
            content = AdvancedQueryOptimizer.get_content_summary_optimized(10)
            test_time = time.time() - start_time
            advanced_tests.append({
                'test': 'Content Summary (10 items)',
                'time': f"{test_time:.4f}s",
                'result': f'{len(content)} items loaded',
                'status': 'fast' if test_time < 0.1 else 'slow'
            })
        except Exception as e:
            advanced_tests.append({
                'test': 'Content Summary',
                'time': '0.000s',
                'result': f'Error: {str(e)}',
                'status': 'error'
            })
        
        # Test: Raw SQL leaderboard
        try:
            start_time = time.time()
            leaderboard = AdvancedQueryOptimizer.get_leaderboard_raw_sql('weekly', None, 10)
            test_time = time.time() - start_time
            advanced_tests.append({
                'test': 'Raw SQL Leaderboard',
                'time': f"{test_time:.4f}s",
                'result': f'{len(leaderboard)} entries',
                'status': 'fast' if test_time < 0.1 else 'slow'
            })
        except Exception as e:
            advanced_tests.append({
                'test': 'Raw SQL Leaderboard',
                'time': '0.000s',
                'result': f'Error: {str(e)}',
                'status': 'error'
            })
        
        # Combine all results
        all_results = {
            'basic_tests': test_results,
            'advanced_tests': advanced_tests,
            'summary': {
                'total_tests': len(test_results) + len(advanced_tests),
                'fast_tests': len([t for t in test_results + advanced_tests if t['status'] == 'fast']),
                'slow_tests': len([t for t in test_results + advanced_tests if t['status'] == 'slow']),
                'error_tests': len([t for t in test_results + advanced_tests if t['status'] == 'error']),
                'timestamp': datetime.utcnow().isoformat()
            }
        }
        
        return jsonify(all_results)
                             
    except Exception as e:
        app.logger.error(f"Performance test error: {str(e)}")
        return jsonify({'error': 'Performans testi sırasında hata oluştu.', 'timestamp': datetime.utcnow().isoformat()}), 500

@app.route(f'{app.config["ADMIN_URL_PREFIX"]}/system/query-stats')
@admin_required
def query_statistics():
    """Admin - Query istatistikleri"""
    try:
        # Performance stats
        perf_stats = performance_monitor.get_performance_stats()
        
        # Slow query report
        slow_query_report = performance_monitor.get_slow_queries_report(24)
        
        stats = {
            'performance_stats': perf_stats,
            'slow_query_report': slow_query_report,
            'system_info': {
                'python_version': f"{db.engine.dialect.server_version_info if hasattr(db.engine.dialect, 'server_version_info') else 'Unknown'}",
                'sqlalchemy_version': '2.x',
                'database_type': db.engine.dialect.name
            },
            'recommendations': [
                'Query süreleri düzenli olarak izlenir',
                'Index kullanımı optimize edilmiştir',
                'Connection pool ayarları optimize edilmiştir',
                'N+1 query problemi çözülmüştür'
            ],
            'timestamp': datetime.utcnow().isoformat()
        }
        
        return jsonify(stats)
        
    except Exception as e:
        app.logger.error(f"Query stats error: {str(e)}")
        return jsonify({'error': str(e), 'timestamp': datetime.utcnow().isoformat()})
    
    
    
@app.route(f'{app.config["ADMIN_URL_PREFIX"]}/system/monitor')
@admin_required
def admin_system_monitor():
    return render_template('admin_system_monitor.html', title='Sistem İzleme')
    
    

@app.route('/ders_notu_filtre/<sinif_slug>/<ders_slug>')
def ders_notu_filtre(sinif_slug, ders_slug):
    sinif = Sinif.query.filter_by(slug=sinif_slug).first_or_404()
    ders = Ders.query.filter_by(slug=ders_slug, sinif_id=sinif.id).first_or_404()
    try:
        # Temel sorgu
        query = DersNotu.query.join(DersNotu.unite).join(Unite.ders).join(Ders.sinif)
        
        # Sınıf ve ders filtreleri
        query = query.filter(Sinif.id == sinif.id, Ders.id == ders.id)
        
        # Unite filtresi
        unite_id = request.args.get('unite_id', type=int)
        if unite_id:
            query = query.filter(Unite.id == unite_id)
            
        # İçerik filtresi
        icerik_id = request.args.get('icerik_id', type=int)
        if icerik_id:
            query = query.filter(DersNotu.icerik_id == icerik_id)
            
        # Sıralama
        query = query.order_by(Unite.id.asc(), DersNotu.eklenme_tarihi.desc())
        
        # Verileri al
        ders_notlari = query.all()
        uniteler = get_ordered_uniteler(ders.id)
        
        # İçerikleri al (eğer ünite seçilmişse)
        icerikler = []
        if unite_id:
            icerikler = get_ordered_icerikler(unite_id)
        
        return render_template('ders_notu_filtre.html',
                            ders_notlari=ders_notlari,
                            sinif=sinif,
                            ders=ders,
                            uniteler=uniteler,
                            icerikler=icerikler,
                            unite_id=unite_id,
                            icerik_id=icerik_id)
                            
    except Exception as e:
        flash('Ders notları yüklenirken bir hata oluştu.', 'danger')
        app.logger.error(f'Ders notları filtreleme hatası: {str(e)}')
        return redirect(url_for('home'))
    
    



    
@app.cli.command('update-slugs')
def update_slugs_command():
    """Eksik slugları günceller."""
    count = 0
    
    # Sınıf sluglarını kontrol et ve güncelle
    for sinif in Sinif.query.all():
        if not sinif.slug:
            sinif.slug = create_slug(sinif.sinif)
            count += 1
    
    # Ders sluglarını kontrol et ve güncelle
    for ders in Ders.query.all():
        if not ders.slug:
            ders.slug = create_slug(ders.ders_adi)
            count += 1
            
    # Ünite sluglarını kontrol et ve güncelle
    for unite in Unite.query.all():
        if not unite.slug:
            unite.slug = create_slug(unite.unite)
            count += 1
            
    # İçerik sluglarını kontrol et ve güncelle
    for icerik in Icerik.query.all():
        if not icerik.slug:
            icerik.slug = create_slug(icerik.baslik)
            count += 1
    
    # Değişiklikleri kaydet
    db.session.commit()
    
    app.logger.info(f'Toplam {count} slug güncellendi.')
    
    

    
    
@app.context_processor
def inject_footer_shortcuts():
    return {'footer_shortcuts': FOOTER_SHORTCUTS}


@app.context_processor
def inject_announcements_context():
    """Tüm HTML sayfalara aktif duyuru bandı listesi ve okunmamış bildirim sayısını enjekte eder."""
    if request.endpoint == 'static' or request.path.startswith('/api/'):
        return {'site_banner': None, 'site_banners': [], 'unread_announcements_count': 0}
    try:
        user_obj = current_user if current_user.is_authenticated else None
        banners = AnnouncementFeedService.get_active_banners(user=user_obj, limit=3)
        banner = banners[0] if banners else None
        unread = AnnouncementFeedService.get_unread_count(user_obj) if user_obj else 0
        return {'site_banner': banner, 'site_banners': banners, 'unread_announcements_count': unread}
    except Exception as e:
        app.logger.debug(f"Announcements context skipped: {str(e)}")
        return {'site_banner': None, 'site_banners': [], 'unread_announcements_count': 0}


@app.route('/yeni-eklenenler')
def yeni_eklenenler():
    """Herkese açık, sınıf ve tür filtreli yeni eklenenler ve duyurular akışı."""
    sinif_slug = (request.args.get('sinif') or 'all').strip()
    tur = (request.args.get('tur') or 'all').strip()

    all_siniflar = get_ordered_siniflar()
    selected_sinif = None
    if sinif_slug != 'all':
        selected_sinif = Sinif.query.filter_by(slug=sinif_slug).first()

    feed_items = AnnouncementFeedService.get_feed(
        sinif_id=selected_sinif.id if selected_sinif else None,
        item_type=tur,
        limit=40,
        days=90,
        user=current_user if current_user.is_authenticated else None
    )
    pinned_items = [i for i in feed_items if i.get('is_pinned')][:AnnouncementFeedService.MAX_PINNED]
    regular_items = [i for i in feed_items if not i.get('is_pinned')]

    return render_template(
        'yeni_eklenenler.html',
        feed_items=feed_items,
        pinned_items=pinned_items,
        regular_items=regular_items,
        siniflar=all_siniflar,
        selected_sinif=selected_sinif,
        selected_sinif_slug=sinif_slug,
        selected_tur=tur,
        title='Yeni Eklenenler ve Duyurular'
    )


_EXAM_COEFFICIENTS_CACHE = None


def _load_exam_coefficients():
    """LGS ve YKS katsayı yapılandırmasını JSON dosyasından yükler."""
    global _EXAM_COEFFICIENTS_CACHE
    if _EXAM_COEFFICIENTS_CACHE is None:
        import json
        config_path = os.path.join(os.path.dirname(__file__), 'data', 'exam_coefficients.json')
        with open(config_path, 'r', encoding='utf-8') as f:
            _EXAM_COEFFICIENTS_CACHE = json.load(f)
    return _EXAM_COEFFICIENTS_CACHE


def _normalize_tr_keyword(text):
    """Türkçe karakterleri ASCII küçük harfe indirger."""
    if not text:
        return ''
    tr_map = str.maketrans('çğıöşüÇĞİÖŞÜIİ', 'cgiosucgiosuii')
    return text.translate(tr_map).lower().strip()


def _build_calculator_course_links(exam_type):
    """Hesaplayıcıdaki düşük netli dersler için site içi ders linklerini hazırlar."""
    links = {}
    try:
        if exam_type == 'lgs':
            sinif_obj = Sinif.query.filter_by(slug='8-sinif').first()
            fallback_url = url_for('sinif', slug='8-sinif') if sinif_obj else url_for('yeni_eklenenler')
            keyword_map = {
                'turkce': ('turkce',),
                'matematik': ('matematik',),
                'fen': ('fen',),
                'inkilap': ('inkilap', 'tarih'),
                'din': ('din',),
                'yabanci_dil': ('ingilizce', 'yabanci'),
            }
            dersler = get_ordered_dersler(sinif_obj.id) if sinif_obj else []
            for key, keywords in keyword_map.items():
                matched = next(
                    (d for d in dersler if any(kw in _normalize_tr_keyword(d.ders_adi) for kw in keywords)),
                    None
                )
                links[key] = {
                    'label': matched.ders_adi if matched else '8. Sınıf Dersleri',
                    'url': url_for('ders', sinif_slug=sinif_obj.slug, ders_slug=matched.slug) if matched else fallback_url,
                }
        else:
            tyt_sinif = Sinif.query.filter_by(slug='tyt').first()
            ayt_sinif = Sinif.query.filter_by(slug='ayt').first()
            tyt_fallback = url_for('sinif', slug='tyt') if tyt_sinif else url_for('yeni_eklenenler')
            ayt_fallback = url_for('sinif', slug='ayt') if ayt_sinif else tyt_fallback

            tyt_dersler = get_ordered_dersler(tyt_sinif.id) if tyt_sinif else []
            ayt_dersler = get_ordered_dersler(ayt_sinif.id) if ayt_sinif else []

            def _pick_course(sinif_obj, ders_list, keywords, fallback, default_label):
                if sinif_obj and ders_list:
                    matched = next(
                        (d for d in ders_list if any(kw in _normalize_tr_keyword(d.ders_adi) for kw in keywords)),
                        None
                    )
                    if matched:
                        return {
                            'label': matched.ders_adi,
                            'url': url_for('ders', sinif_slug=sinif_obj.slug, ders_slug=matched.slug),
                        }
                return {'label': default_label, 'url': fallback}

            tyt_map = {
                'tyt_turkce': (('turkce',), 'TYT Türkçe'),
                'tyt_sosyal': (('sosyal', 'tarih', 'cografya', 'felsefe'), 'TYT Sosyal Bilimler'),
                'tyt_mat': (('matematik',), 'TYT Matematik'),
                'tyt_fen': (('fen', 'fizik', 'kimya', 'biyoloji'), 'TYT Fen Bilimleri'),
            }
            for key, (kws, lbl) in tyt_map.items():
                links[key] = _pick_course(tyt_sinif, tyt_dersler, kws, tyt_fallback, lbl)

            ayt_map = {
                'ayt_mat': (('matematik',), 'AYT Matematik'),
                'ayt_fizik': (('fizik',), 'AYT Fizik'),
                'ayt_kimya': (('kimya',), 'AYT Kimya'),
                'ayt_biyoloji': (('biyoloji',), 'AYT Biyoloji'),
                'ayt_edebiyat': (('edebiyat',), 'AYT Edebiyat'),
                'ayt_tarih1': (('tarih',), 'AYT Tarih'),
                'ayt_cografya1': (('cografya',), 'AYT Coğrafya'),
                'ayt_tarih2': (('tarih',), 'AYT Tarih'),
                'ayt_cografya2': (('cografya',), 'AYT Coğrafya'),
                'ayt_felsefe': (('felsefe',), 'AYT Felsefe'),
                'ayt_din': (('din',), 'AYT Din Kültürü'),
                'ydt': (('ingilizce', 'yabanci', 'dil'), 'YDT Hazırlık'),
            }
            for key, (kws, lbl) in ayt_map.items():
                links[key] = _pick_course(ayt_sinif, ayt_dersler, kws, ayt_fallback, lbl)
    except Exception as e:
        app.logger.debug(f"Calculator course links fallback: {str(e)}")
    return links


@app.route('/puan-hesaplama')
def puan_hesaplama_redirect():
    return redirect(url_for('yks_puan_hesaplama'), code=301)


@app.route('/lgs-puan-hesaplama')
def lgs_puan_hesaplama():
    coeffs = _load_exam_coefficients()
    return render_template(
        'lgs_puan_hesaplama.html',
        siniflar=get_ordered_siniflar(),
        exam_config=coeffs['lgs'],
        course_links=_build_calculator_course_links('lgs'),
        title='LGS Puan Hesaplama Robotu (2025)'
    )


@app.route('/yks-puan-hesaplama')
def yks_puan_hesaplama():
    coeffs = _load_exam_coefficients()
    return render_template(
        'yks_puan_hesaplama.html',
        siniflar=get_ordered_siniflar(),
        exam_config=coeffs['yks'],
        course_links=_build_calculator_course_links('yks'),
        title='TYT – AYT (YKS) Puan Hesaplama Robotu (2025)'
    )


@app.route('/api/announcements/recent')
def api_recent_announcements():
    """Navbar bildirim zili için son 6 duyuru/yeni içerik öğesini JSON döndürür."""
    try:
        user_obj = current_user if current_user.is_authenticated else None
        sinif_ids = AnnouncementFeedService.resolve_sinif_ids_for_user(user_obj) if user_obj else None
        items = AnnouncementFeedService.get_feed(
            sinif_ids=sinif_ids or None,
            limit=6,
            days=45,
            user=user_obj
        )
        serialized = [
            {
                'id': item['id'],
                'item_type': item['item_type'],
                'badge_label': item['badge_label'],
                'icon': item['icon'],
                'title': item['title'],
                'subtitle': item['subtitle'],
                'meta_sinif': item['meta_sinif'],
                'url': item['url'],
                'date_str': item['date_str'],
                'is_new': item['is_new'],
                'is_pinned': item['is_pinned'],
            }
            for item in items
        ]
        return jsonify({'ok': True, 'items': serialized})
    except Exception as e:
        app.logger.error(f"api_recent_announcements error: {str(e)}")
        return jsonify({'ok': False, 'items': []}), 500


@app.route('/api/announcements/mark-seen', methods=['POST'])
@login_required
def api_mark_announcements_seen():
    """Kullanıcının duyuru bildirimlerini okundu olarak işaretler."""
    try:
        AnnouncementFeedService.mark_seen(current_user.id)
        return jsonify({'ok': True})
    except Exception as e:
        app.logger.error(f"api_mark_announcements_seen error: {str(e)}")
        return jsonify({'ok': False}), 500


def _populate_announcement_scope_choices(form):
    base_choices = [
        ('all', 'Tüm Öğrenciler'),
        ('ortaokul', 'Ortaokul (5-8)'),
        ('lise', 'Lise (9-12 ve Mezun)'),
        ('lgs', 'LGS Grubu'),
        ('yks', 'YKS (TYT-AYT) Grubu'),
    ]
    sinif_choices = [(f'sinif:{s.id}', f'Sadece {s.sinif}') for s in get_ordered_siniflar()]
    form.target_scope.choices = base_choices + sinif_choices


def _parse_announcement_date(date_str):
    val = (date_str or '').strip()
    if not val:
        return None
    return datetime.strptime(val, '%Y-%m-%d')


@app.route(f'{app.config["ADMIN_URL_PREFIX"]}/announcements')
@admin_required
def list_announcements():
    announcements = Announcement.query.order_by(Announcement.is_pinned.desc(), Announcement.created_at.desc()).all()
    pinned_count = AnnouncementFeedService.count_active_pinned()
    return render_template(
        'admin/list_announcements.html',
        announcements=announcements,
        pinned_count=pinned_count,
        max_pinned=AnnouncementFeedService.MAX_PINNED
    )


@app.route(f'{app.config["ADMIN_URL_PREFIX"]}/announcement/add', methods=['GET', 'POST'])
@admin_required
def add_announcement():
    form = AnnouncementForm()
    _populate_announcement_scope_choices(form)
    pinned_count = AnnouncementFeedService.count_active_pinned()
    max_pinned = AnnouncementFeedService.MAX_PINNED

    if form.validate_on_submit():
        if bool(form.is_active.data) and bool(form.is_pinned.data) and pinned_count >= max_pinned:
            flash(
                f'En fazla {max_pinned} aktif duyuru sabitlenebilir. Yeni bir duyuruyu sabitlemek için mevcut sabit duyurulardan birini kaldırın.',
                'danger'
            )
            return render_template('admin/add_announcement.html', form=form, pinned_count=pinned_count, max_pinned=max_pinned)

        try:
            starts_at = _parse_announcement_date(form.starts_at.data)
            expires_at = _parse_announcement_date(form.expires_at.data)
            if expires_at:
                expires_at = expires_at.replace(hour=23, minute=59, second=59)
        except ValueError:
            flash('Tarih formatı YYYY-AA-GG şeklinde olmalıdır.', 'danger')
            return render_template('admin/add_announcement.html', form=form, pinned_count=pinned_count, max_pinned=max_pinned)

        ann = Announcement(
            title=form.title.data.strip(),
            summary=(form.summary.data or '').strip() or None,
            category=form.category.data,
            target_scope=form.target_scope.data,
            cta_text=(form.cta_text.data or '').strip() or None,
            cta_url=(form.cta_url.data or '').strip() or None,
            show_banner=bool(form.show_banner.data),
            is_pinned=bool(form.is_pinned.data),
            is_active=bool(form.is_active.data),
            starts_at=starts_at,
            expires_at=expires_at,
        )
        db.session.add(ann)
        db.session.commit()
        flash('Duyuru başarıyla oluşturuldu!', 'success')
        return redirect(url_for('list_announcements'))
    return render_template('admin/add_announcement.html', form=form, pinned_count=pinned_count, max_pinned=max_pinned)


@app.route(f'{app.config["ADMIN_URL_PREFIX"]}/announcement/<int:ann_id>/edit', methods=['GET', 'POST'])
@admin_required
def edit_announcement(ann_id):
    ann = Announcement.query.get_or_404(ann_id)
    form = AnnouncementForm(obj=ann)
    _populate_announcement_scope_choices(form)
    pinned_count = AnnouncementFeedService.count_active_pinned()
    max_pinned = AnnouncementFeedService.MAX_PINNED

    if request.method == 'GET':
        form.starts_at.data = ann.starts_at.strftime('%Y-%m-%d') if ann.starts_at else ''
        form.expires_at.data = ann.expires_at.strftime('%Y-%m-%d') if ann.expires_at else ''

    if form.validate_on_submit():
        other_pinned = AnnouncementFeedService.count_active_pinned(exclude_id=ann.id)
        if bool(form.is_active.data) and bool(form.is_pinned.data) and other_pinned >= max_pinned:
            flash(
                f'En fazla {max_pinned} aktif duyuru sabitlenebilir. Yeni bir duyuruyu sabitlemek için mevcut sabit duyurulardan birini kaldırın.',
                'danger'
            )
            return render_template('admin/edit_announcement.html', form=form, ann=ann, pinned_count=pinned_count, max_pinned=max_pinned)

        try:
            starts_at = _parse_announcement_date(form.starts_at.data)
            expires_at = _parse_announcement_date(form.expires_at.data)
            if expires_at:
                expires_at = expires_at.replace(hour=23, minute=59, second=59)
        except ValueError:
            flash('Tarih formatı YYYY-AA-GG şeklinde olmalıdır.', 'danger')
            return render_template('admin/edit_announcement.html', form=form, ann=ann, pinned_count=pinned_count, max_pinned=max_pinned)

        ann.title = form.title.data.strip()
        ann.summary = (form.summary.data or '').strip() or None
        ann.category = form.category.data
        ann.target_scope = form.target_scope.data
        ann.cta_text = (form.cta_text.data or '').strip() or None
        ann.cta_url = (form.cta_url.data or '').strip() or None
        ann.show_banner = bool(form.show_banner.data)
        ann.is_pinned = bool(form.is_pinned.data)
        ann.is_active = bool(form.is_active.data)
        ann.starts_at = starts_at
        ann.expires_at = expires_at
        db.session.commit()
        flash('Duyuru güncellendi!', 'success')
        return redirect(url_for('list_announcements'))

    return render_template('admin/edit_announcement.html', form=form, ann=ann, pinned_count=pinned_count, max_pinned=max_pinned)


@app.route(f'{app.config["ADMIN_URL_PREFIX"]}/announcement/<int:ann_id>/toggle', methods=['POST'])
@admin_required
def toggle_announcement(ann_id):
    ann = Announcement.query.get_or_404(ann_id)
    will_activate = not bool(ann.is_active)
    ann.is_active = will_activate
    if will_activate and ann.is_pinned and AnnouncementFeedService.count_active_pinned(exclude_id=ann.id) >= AnnouncementFeedService.MAX_PINNED:
        ann.is_pinned = False
        db.session.commit()
        flash('3 sabit duyuru sınırına ulaşıldığı için bu duyurunun sabitlemesi kaldırılarak aktif edildi.', 'warning')
        return redirect(url_for('list_announcements'))
    db.session.commit()
    flash(f"Duyuru {'aktif' if ann.is_active else 'pasif'} hale getirildi.", 'success')
    return redirect(url_for('list_announcements'))


@app.route(f'{app.config["ADMIN_URL_PREFIX"]}/announcement/<int:ann_id>/delete', methods=['POST'])
@admin_required
def delete_announcement(ann_id):
    ann = Announcement.query.get_or_404(ann_id)
    db.session.delete(ann)
    db.session.commit()
    flash('Duyuru silindi!', 'success')
    return redirect(url_for('list_announcements'))   


    
FOOTER_SHORTCUTS = {
    "5. Sınıf": [
        {"ad": "Matematik", "url": "/sinif/5/matematik"},
        {"ad": "Türkçe", "url": "/sinif/5/turkce"},
        {"ad": "Fen Bilimleri", "url": "/sinif/5/fen-bilimleri"},
    ],
    "6. Sınıf": [
        {"ad": "Matematik", "url": "/sinif/6/matematik"},
        {"ad": "Türkçe", "url": "/sinif/6/turkce"},
        {"ad": "Fen Bilimleri", "url": "/sinif/6/fen-bilimleri"},
    ],
    # ... diğer sınıflar ...
}

    
    
@app.errorhandler(CSRFError)
def handle_csrf_error(e):
    app.logger.warning(f"CSRF error on {request.path}: {e.description}")
    if request.is_json or request.headers.get('X-Requested-With') == 'XMLHttpRequest':
        return jsonify({'success': False, 'error': 'Güvenlik doğrulaması başarısız. Lütfen sayfayı yenileyin.'}), 400
    flash('Güvenlik oturumu süresi doldu. Lütfen sayfayı yenileyip tekrar deneyin.', 'warning')
    target = request.referrer
    if target and _is_safe_redirect_url(urlparse(target).path):
        return redirect(urlparse(target).path)
    return redirect(url_for('home'))


@app.errorhandler(404)
def page_not_found(e): 
    return render_template("404.html"), 404

#Internal Server Error
@app.errorhandler(500)
def internal_server_error(e):
    try:
        db.session.rollback()
    except Exception:
        pass
    return render_template("500.html"), 500

@app.errorhandler(403)
def forbidden_error(error):
    return render_template("403.html"), 403

# Duplicate 429 handler removed to keep the earlier JSON-aware handler.
