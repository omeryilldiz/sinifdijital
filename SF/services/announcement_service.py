from datetime import datetime, timedelta, timezone
from flask import url_for
from sqlalchemy import func

from SF import db
from SF.announcement_models import Announcement, AnnouncementSeen
from SF.models import Sinif, Ders, Unite, Icerik, Soru, DersNotu, VideoIcerik


def _to_naive_utc(dt):
    """Timezone-aware veya naive datetime değerini güvenle naive UTC'ye çevirir."""
    if dt is None:
        return datetime.min
    if getattr(dt, 'tzinfo', None) is not None:
        return dt.astimezone(timezone.utc).replace(tzinfo=None)
    return dt


def _format_tr_date(dt):
    if not dt or dt == datetime.min:
        return ''
    return dt.strftime('%d.%m.%Y')


def _normalize_class_key(class_no):
    s = str(class_no or '').strip().upper()
    if s in ('5', '6', '7', '8', '9', '10', '11', '12', 'LGS', 'TYT', 'AYT', 'MEZUN'):
        return s
    for prefix in ('5', '6', '7', '8', '9', '10', '11', '12'):
        if s.startswith(prefix):
            return prefix
    if 'LGS' in s:
        return 'LGS'
    if 'TYT' in s:
        return 'TYT'
    if 'AYT' in s:
        return 'AYT'
    if 'MEZUN' in s:
        return 'MEZUN'
    return s


class AnnouncementFeedService:
    """Editöryel duyurular ile gruplanmış yeni içerikleri birleştiren fan-out-on-read servisi."""

    MAX_PINNED = 3

    CATEGORY_META = {
        'duyuru': {'label': 'Duyuru', 'badge_class': 'sd-badge-navy', 'icon': 'bi-megaphone'},
        'sinav': {'label': 'Sınav', 'badge_class': 'sd-badge-amber', 'icon': 'bi-calendar-event'},
        'kamp': {'label': 'Kamp', 'badge_class': 'sd-badge-teal', 'icon': 'bi-lightning-charge'},
        'yenilik': {'label': 'Yenilik', 'badge_class': 'sd-badge-emerald', 'icon': 'bi-stars'},
    }

    @staticmethod
    def resolve_sinif_ids_for_user(user):
        """Öğrencinin class_no değerine göre takip edeceği Sinif.id listesini döndürür."""
        if not user or not getattr(user, 'class_no', None):
            return []
        key = _normalize_class_key(user.class_no)
        all_siniflar = Sinif.query.all()
        matched_ids = []

        for s in all_siniflar:
            s_key = _normalize_class_key(s.sinif)
            if key in ('5', '6', '7'):
                if s_key == key or s_key == 'LGS':
                    matched_ids.append(s.id)
            elif key in ('8', 'LGS'):
                if s_key in ('8', 'LGS'):
                    matched_ids.append(s.id)
            elif key in ('9', '10', '11', '12'):
                if s_key in (key, 'TYT', 'AYT'):
                    matched_ids.append(s.id)
            elif key == 'MEZUN':
                if s_key in ('TYT', 'AYT', '12'):
                    matched_ids.append(s.id)
            elif s_key == key:
                matched_ids.append(s.id)

        return matched_ids

    @staticmethod
    def matches_announcement_scope(announcement, user=None, sinif_id=None, sinif_ids=None):
        """Manuel duyurunun hedef kitlesini kullanıcı/sınıf filtresiyle eşleştirir."""
        scope = (announcement.target_scope or 'all').strip()
        if scope == 'all':
            return True

        if scope.startswith('sinif:'):
            try:
                target_sid = int(scope.split(':', 1)[1])
            except (ValueError, IndexError):
                return False
            if sinif_id is not None:
                return int(sinif_id) == target_sid
            if sinif_ids:
                return target_sid in sinif_ids
            if user and getattr(user, 'class_no', None):
                return target_sid in AnnouncementFeedService.resolve_sinif_ids_for_user(user)
            return False

        # Kapsam grupları: ortaokul, lise, lgs, yks
        target_keys = set()
        if sinif_id is not None:
            s_obj = db.session.get(Sinif, sinif_id)
            if s_obj:
                target_keys.add(_normalize_class_key(s_obj.sinif))
        elif user and getattr(user, 'class_no', None):
            target_keys.add(_normalize_class_key(user.class_no))
        elif sinif_ids:
            for s_obj in Sinif.query.filter(Sinif.id.in_(sinif_ids)).all():
                target_keys.add(_normalize_class_key(s_obj.sinif))
        else:
            # Filtre seçilmemiş genel herkese açık akışta tüm kapsam duyurularını göster
            return True

        if scope == 'ortaokul':
            return bool(target_keys & {'5', '6', '7', '8', 'LGS'})
        if scope == 'lise':
            return bool(target_keys & {'9', '10', '11', '12', 'TYT', 'AYT', 'MEZUN'})
        if scope == 'lgs':
            return bool(target_keys & {'5', '6', '7', '8', 'LGS'})
        if scope == 'yks':
            return bool(target_keys & {'9', '10', '11', '12', 'TYT', 'AYT', 'MEZUN'})
        return True

    @staticmethod
    def _scope_label(target_scope):
        mapping = {
            'all': 'Tüm Öğrenciler',
            'ortaokul': 'Ortaokul',
            'lise': 'Lise',
            'lgs': 'LGS',
            'yks': 'YKS (TYT-AYT)',
        }
        if target_scope in mapping:
            return mapping[target_scope]
        if target_scope and target_scope.startswith('sinif:'):
            try:
                sid = int(target_scope.split(':', 1)[1])
                s_obj = db.session.get(Sinif, sid)
                if s_obj:
                    return s_obj.sinif
            except (ValueError, IndexError):
                pass
        return 'Genel'

    @staticmethod
    def _is_within_schedule(ann, now):
        if not ann.is_active:
            return False
        if ann.starts_at and _to_naive_utc(ann.starts_at) > now:
            return False
        if ann.expires_at and _to_naive_utc(ann.expires_at) < now:
            return False
        return True

    @staticmethod
    def count_active_pinned(exclude_id=None):
        """Aktif ve sabitlenmiş duyuru sayısını döndürür."""
        q = Announcement.query.filter(Announcement.is_active.is_(True), Announcement.is_pinned.is_(True))
        if exclude_id is not None:
            q = q.filter(Announcement.id != int(exclude_id))
        return q.count()

    @classmethod
    def get_active_banners(cls, user=None, limit=3):
        """Aktif, banner işaretli ve kullanıcı kapsamına uyan en güncel duyuruları (maks 3) döndürür."""
        now = datetime.utcnow()
        candidates = (
            Announcement.query
            .filter(Announcement.is_active.is_(True), Announcement.show_banner.is_(True))
            .order_by(Announcement.is_pinned.desc(), Announcement.created_at.desc())
            .limit(12)
            .all()
        )
        matched = []
        for ann in candidates:
            if not cls._is_within_schedule(ann, now):
                continue
            if user and getattr(user, 'is_authenticated', False):
                if cls.matches_announcement_scope(ann, user=user):
                    matched.append(ann)
            else:
                if (ann.target_scope or 'all') == 'all':
                    matched.append(ann)
            if len(matched) >= limit:
                break
        return matched

    @classmethod
    def get_active_banner(cls, user=None):
        """Geriye dönük uyumluluk için en güncel tek aktif banner duyurusunu döndürür."""
        banners = cls.get_active_banners(user=user, limit=1)
        return banners[0] if banners else None

    @classmethod
    def get_feed(cls, sinif_id=None, sinif_ids=None, item_type=None, limit=30, days=60, user=None):
        """Editöryel duyurular + gruplanmış yeni içerikleri tek kronolojik akışta döndürür."""
        now = datetime.utcnow()
        cutoff = now - timedelta(days=days)
        new_cutoff = now - timedelta(days=3)

        target_sinif_ids = None
        if sinif_id is not None:
            target_sinif_ids = [int(sinif_id)]
        elif sinif_ids:
            target_sinif_ids = [int(x) for x in sinif_ids]

        items = []

        # 1) Manuel Editöryel Duyurular
        if item_type in (None, '', 'all', 'duyuru'):
            anns = (
                Announcement.query
                .filter(Announcement.is_active.is_(True))
                .order_by(Announcement.is_pinned.desc(), Announcement.created_at.desc())
                .limit(30)
                .all()
            )
            for ann in anns:
                if not cls._is_within_schedule(ann, now):
                    continue
                if not cls.matches_announcement_scope(ann, user=user, sinif_id=sinif_id, sinif_ids=target_sinif_ids):
                    continue
                cat = cls.CATEGORY_META.get(ann.category, cls.CATEGORY_META['duyuru'])
                dt = _to_naive_utc(ann.created_at)
                items.append({
                    'id': f'ann-{ann.id}',
                    'item_type': 'duyuru',
                    'badge_label': cat['label'],
                    'badge_class': cat['badge_class'],
                    'icon': cat['icon'],
                    'title': ann.title,
                    'subtitle': ann.summary or '',
                    'meta_sinif': cls._scope_label(ann.target_scope),
                    'url': ann.cta_url or url_for('yeni_eklenenler'),
                    'cta_text': ann.cta_text or 'İncele',
                    'created_at': dt,
                    'date_str': _format_tr_date(dt),
                    'is_pinned': bool(ann.is_pinned),
                    'is_new': dt >= new_cutoff,
                })

        # 2) Yeni Konu Anlatımları (Icerik)
        if item_type in (None, '', 'all', 'konu'):
            q = (
                db.session.query(Icerik, Unite, Ders, Sinif)
                .join(Unite, Icerik.unite_id == Unite.id)
                .join(Ders, Unite.ders_id == Ders.id)
                .join(Sinif, Ders.sinif_id == Sinif.id)
                .filter(Icerik.created_at >= cutoff)
            )
            if target_sinif_ids:
                q = q.filter(Sinif.id.in_(target_sinif_ids))
            for ic, un, dr, sn in q.order_by(Icerik.created_at.desc()).limit(30).all():
                dt = _to_naive_utc(ic.created_at)
                items.append({
                    'id': f'konu-{ic.id}',
                    'item_type': 'konu',
                    'badge_label': 'Yeni Konu',
                    'badge_class': 'sd-badge-blue',
                    'icon': 'bi-book',
                    'title': ic.baslik,
                    'subtitle': f'{dr.ders_adi} · {un.unite}',
                    'meta_sinif': sn.sinif,
                    'url': url_for('icerik', sinif_slug=sn.slug, ders_slug=dr.slug, unite_slug=un.slug, icerik_slug=ic.slug),
                    'cta_text': 'Konuyu Oku',
                    'created_at': dt,
                    'date_str': _format_tr_date(dt),
                    'is_pinned': False,
                    'is_new': dt >= new_cutoff,
                })

        # 3) Gruplanmış Soru Eklemeleri (Gün + Ünite bazlı)
        if item_type in (None, '', 'all', 'test'):
            day_col = func.date(Soru.created_at)
            q = (
                db.session.query(
                    day_col.label('gun'),
                    func.max(Soru.created_at).label('son_tarih'),
                    func.count(Soru.id).label('adet'),
                    Unite.id.label('unite_id'),
                    Unite.unite.label('unite_adi'),
                    Ders.ders_adi.label('ders_adi'),
                    Ders.slug.label('ders_slug'),
                    Sinif.slug.label('sinif_slug'),
                    Sinif.sinif.label('sinif_adi'),
                )
                .join(Unite, Soru.unite_id == Unite.id)
                .join(Ders, Unite.ders_id == Ders.id)
                .join(Sinif, Ders.sinif_id == Sinif.id)
                .filter(Soru.created_at >= cutoff)
            )
            if target_sinif_ids:
                q = q.filter(Sinif.id.in_(target_sinif_ids))
            rows = (
                q.group_by(day_col, Unite.id, Unite.unite, Ders.ders_adi, Ders.slug, Sinif.slug, Sinif.sinif)
                .order_by(func.max(Soru.created_at).desc())
                .limit(25)
                .all()
            )
            for r in rows:
                dt = _to_naive_utc(r.son_tarih)
                items.append({
                    'id': f'test-{r.unite_id}-{r.gun}',
                    'item_type': 'test',
                    'badge_label': 'Yeni Test',
                    'badge_class': 'sd-badge-teal',
                    'icon': 'bi-patch-question',
                    'title': f'{r.unite_adi} — {r.adet} yeni soru eklendi',
                    'subtitle': f'{r.ders_adi} · Çözümlü test pratikleri',
                    'meta_sinif': r.sinif_adi,
                    'url': url_for('soru_filtre', sinif_slug=r.sinif_slug, ders_slug=r.ders_slug, unite_id=r.unite_id),
                    'cta_text': 'Test Çöz',
                    'created_at': dt,
                    'date_str': _format_tr_date(dt),
                    'is_pinned': False,
                    'is_new': dt >= new_cutoff,
                })

        # 4) Gruplanmış PDF Ders Notları (Gün + İçerik bazlı)
        if item_type in (None, '', 'all', 'pdf'):
            day_col = func.date(DersNotu.eklenme_tarihi)
            q = (
                db.session.query(
                    day_col.label('gun'),
                    func.max(DersNotu.eklenme_tarihi).label('son_tarih'),
                    func.count(DersNotu.id).label('adet'),
                    func.max(DersNotu.baslik).label('ornek_baslik'),
                    Icerik.id.label('icerik_id'),
                    Icerik.baslik.label('icerik_baslik'),
                    Icerik.slug.label('icerik_slug'),
                    Unite.slug.label('unite_slug'),
                    Ders.ders_adi.label('ders_adi'),
                    Ders.slug.label('ders_slug'),
                    Sinif.slug.label('sinif_slug'),
                    Sinif.sinif.label('sinif_adi'),
                )
                .join(Icerik, DersNotu.icerik_id == Icerik.id)
                .join(Unite, DersNotu.unite_id == Unite.id)
                .join(Ders, DersNotu.ders_id == Ders.id)
                .join(Sinif, DersNotu.sinif_id == Sinif.id)
                .filter(DersNotu.eklenme_tarihi >= cutoff)
            )
            if target_sinif_ids:
                q = q.filter(Sinif.id.in_(target_sinif_ids))
            rows = (
                q.group_by(
                    day_col, Icerik.id, Icerik.baslik, Icerik.slug,
                    Unite.slug, Ders.ders_adi, Ders.slug, Sinif.slug, Sinif.sinif
                )
                .order_by(func.max(DersNotu.eklenme_tarihi).desc())
                .limit(25)
                .all()
            )
            for r in rows:
                dt = _to_naive_utc(r.son_tarih)
                title = r.ornek_baslik if r.adet == 1 else f'{r.icerik_baslik} — {r.adet} yeni PDF ders notu'
                items.append({
                    'id': f'pdf-{r.icerik_id}-{r.gun}',
                    'item_type': 'pdf',
                    'badge_label': 'PDF Not',
                    'badge_class': 'sd-badge-rose',
                    'icon': 'bi-file-earmark-pdf',
                    'title': title,
                    'subtitle': f'{r.ders_adi} · {r.icerik_baslik}',
                    'meta_sinif': r.sinif_adi,
                    'url': url_for(
                        'icerik',
                        sinif_slug=r.sinif_slug,
                        ders_slug=r.ders_slug,
                        unite_slug=r.unite_slug,
                        icerik_slug=r.icerik_slug,
                    ) + '#dokumanlar-bolumu',
                    'cta_text': 'Notları Gör',
                    'created_at': dt,
                    'date_str': _format_tr_date(dt),
                    'is_pinned': False,
                    'is_new': dt >= new_cutoff,
                })

        # 5) Gruplanmış Video İçerikler (Gün + İçerik bazlı)
        if item_type in (None, '', 'all', 'video'):
            day_col = func.date(VideoIcerik.eklenme_tarihi)
            q = (
                db.session.query(
                    day_col.label('gun'),
                    func.max(VideoIcerik.eklenme_tarihi).label('son_tarih'),
                    func.count(VideoIcerik.id).label('adet'),
                    func.max(VideoIcerik.video_title).label('ornek_baslik'),
                    Icerik.id.label('icerik_id'),
                    Icerik.baslik.label('icerik_baslik'),
                    Icerik.slug.label('icerik_slug'),
                    Unite.slug.label('unite_slug'),
                    Ders.ders_adi.label('ders_adi'),
                    Ders.slug.label('ders_slug'),
                    Sinif.slug.label('sinif_slug'),
                    Sinif.sinif.label('sinif_adi'),
                )
                .join(Icerik, VideoIcerik.icerik_id == Icerik.id)
                .join(Unite, Icerik.unite_id == Unite.id)
                .join(Ders, Unite.ders_id == Ders.id)
                .join(Sinif, Ders.sinif_id == Sinif.id)
                .filter(VideoIcerik.aktif.is_(True), VideoIcerik.eklenme_tarihi >= cutoff)
            )
            if target_sinif_ids:
                q = q.filter(Sinif.id.in_(target_sinif_ids))
            rows = (
                q.group_by(
                    day_col, Icerik.id, Icerik.baslik, Icerik.slug,
                    Unite.slug, Ders.ders_adi, Ders.slug, Sinif.slug, Sinif.sinif
                )
                .order_by(func.max(VideoIcerik.eklenme_tarihi).desc())
                .limit(20)
                .all()
            )
            for r in rows:
                dt = _to_naive_utc(r.son_tarih)
                if r.adet == 1 and r.ornek_baslik:
                    title = r.ornek_baslik
                elif r.adet == 1:
                    title = f'{r.icerik_baslik} — Yeni ders videosu'
                else:
                    title = f'{r.icerik_baslik} — {r.adet} yeni ders videosu'
                items.append({
                    'id': f'video-{r.icerik_id}-{r.gun}',
                    'item_type': 'video',
                    'badge_label': 'Video',
                    'badge_class': 'sd-badge-indigo',
                    'icon': 'bi-play-circle',
                    'title': title,
                    'subtitle': f'{r.ders_adi} · {r.icerik_baslik}',
                    'meta_sinif': r.sinif_adi,
                    'url': url_for(
                        'icerik',
                        sinif_slug=r.sinif_slug,
                        ders_slug=r.ders_slug,
                        unite_slug=r.unite_slug,
                        icerik_slug=r.icerik_slug,
                    ),
                    'cta_text': 'İzle',
                    'created_at': dt,
                    'date_str': _format_tr_date(dt),
                    'is_pinned': False,
                    'is_new': dt >= new_cutoff,
                })

        items.sort(key=lambda x: (1 if x['is_pinned'] else 0, x['created_at']), reverse=True)
        pinned_count = 0
        for item in items:
            if item['is_pinned']:
                if pinned_count < cls.MAX_PINNED:
                    pinned_count += 1
                else:
                    item['is_pinned'] = False
        items.sort(key=lambda x: (1 if x['is_pinned'] else 0, x['created_at']), reverse=True)
        return items[:limit]

    @classmethod
    def get_unread_count(cls, user):
        """Kullanıcının last_seen_at tarihinden yeni kaç bildirim/paylaşım olduğunu hesaplar."""
        if not user or not getattr(user, 'is_authenticated', False):
            return 0
        seen = db.session.get(AnnouncementSeen, user.id)
        baseline = _to_naive_utc(seen.last_seen_at) if seen else (datetime.utcnow() - timedelta(days=7))
        sinif_ids = cls.resolve_sinif_ids_for_user(user)
        feed = cls.get_feed(sinif_ids=sinif_ids, limit=20, days=30, user=user)
        return sum(1 for item in feed if item['created_at'] > baseline)

    @staticmethod
    def mark_seen(user_id):
        """Kullanıcının son duyuru görüntüleme zamanını günceller."""
        now = datetime.utcnow()
        seen = db.session.get(AnnouncementSeen, user_id)
        if seen:
            seen.last_seen_at = now
        else:
            seen = AnnouncementSeen(user_id=user_id, last_seen_at=now)
            db.session.add(seen)
        db.session.commit()
        return now
