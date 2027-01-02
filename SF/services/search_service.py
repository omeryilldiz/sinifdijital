import html as html_module
import re
from flask import url_for
from unidecode import unidecode

from SF import cache, db
from SF.models import Ders, DersNotu, Icerik, Sinif, Unite, VideoIcerik


def _normalize_tr(text):
    """Türkçe karakterleri ASCII'ye indirger ve arama için normalize eder."""
    if not text:
        return ''
    s = str(text).strip()
    s = s.replace('İ', 'i').replace('I', 'ı')
    s = unidecode(s).lower()
    s = re.sub(r'[^a-z0-9\s]+', ' ', s)
    return ' '.join(s.split())


class SiteSearchService:
    """Konu anlatımları, PDF ders notları ve videolar için önbellekli site içi arama servisi."""

    CACHE_KEY = 'site_search_index_v2'
    CACHE_TTL = 300

    @classmethod
    def invalidate_cache(cls):
        if cache:
            try:
                cache.delete(cls.CACHE_KEY)
            except Exception:
                pass

    @classmethod
    def _build_index(cls):
        lessons = []
        lesson_rows = (
            db.session.query(
                Icerik.id,
                Icerik.baslik,
                Icerik.slug,
                Unite.unite,
                Unite.slug,
                Ders.ders_adi,
                Ders.slug,
                Sinif.id,
                Sinif.sinif,
                Sinif.slug,
            )
            .join(Unite, Icerik.unite_id == Unite.id)
            .join(Ders, Unite.ders_id == Ders.id)
            .join(Sinif, Ders.sinif_id == Sinif.id)
            .order_by(Sinif.id.asc(), Ders.id.asc(), Unite.id.asc(), Icerik.id.asc())
            .all()
        )
        for ic_id, baslik, ic_slug, u_ad, u_slug, d_ad, d_slug, s_id, s_ad, s_slug in lesson_rows:
            baslik = html_module.unescape(baslik or '')
            u_ad = html_module.unescape(u_ad or '')
            norm_title = _normalize_tr(baslik)
            norm_full = _normalize_tr(f'{s_ad} {d_ad} {u_ad} {baslik}')
            lessons.append({
                'id': ic_id,
                'title': baslik,
                'sinif_id': s_id,
                'sinif_adi': s_ad,
                'ders_adi': d_ad,
                'unite_adi': u_ad,
                'url': f'/{s_slug}/{d_slug}/{u_slug}/{ic_slug}',
                'norm_title': norm_title,
                'norm_full': norm_full,
            })

        pdfs = []
        pdf_rows = (
            db.session.query(
                DersNotu.id,
                DersNotu.baslik,
                DersNotu.dosya_adi,
                Icerik.baslik,
                Icerik.slug,
                Unite.unite,
                Unite.slug,
                Ders.ders_adi,
                Ders.slug,
                Sinif.id,
                Sinif.sinif,
                Sinif.slug,
            )
            .join(Icerik, DersNotu.icerik_id == Icerik.id)
            .join(Unite, Icerik.unite_id == Unite.id)
            .join(Ders, Unite.ders_id == Ders.id)
            .join(Sinif, Ders.sinif_id == Sinif.id)
            .order_by(DersNotu.id.desc())
            .all()
        )
        for p_id, p_title, dosya_adi, ic_title, ic_slug, u_ad, u_slug, d_ad, d_slug, s_id, s_ad, s_slug in pdf_rows:
            p_title = html_module.unescape(p_title or '')
            ic_title = html_module.unescape(ic_title or '')
            u_ad = html_module.unescape(u_ad or '')
            norm_title = _normalize_tr(p_title)
            norm_full = _normalize_tr(f'{s_ad} {d_ad} {u_ad} {ic_title} {p_title} pdf')
            pdfs.append({
                'id': p_id,
                'title': p_title,
                'sinif_id': s_id,
                'sinif_adi': s_ad,
                'ders_adi': d_ad,
                'unite_adi': u_ad,
                'icerik_baslik': ic_title,
                'url': f'/{s_slug}/{d_slug}/{u_slug}/{ic_slug}',
                'pdf_url': f'/static/pdf_uploads/{dosya_adi}',
                'norm_title': norm_title,
                'norm_full': norm_full,
            })

        videos = []
        video_rows = (
            db.session.query(
                VideoIcerik.id,
                VideoIcerik.video_title,
                VideoIcerik.video_url,
                Icerik.baslik,
                Icerik.slug,
                Unite.unite,
                Unite.slug,
                Ders.ders_adi,
                Ders.slug,
                Sinif.id,
                Sinif.sinif,
                Sinif.slug,
            )
            .join(Icerik, VideoIcerik.icerik_id == Icerik.id)
            .join(Unite, Icerik.unite_id == Unite.id)
            .join(Ders, Unite.ders_id == Ders.id)
            .join(Sinif, Ders.sinif_id == Sinif.id)
            .filter(VideoIcerik.aktif.is_(True))
            .order_by(VideoIcerik.id.desc())
            .all()
        )
        for v_id, v_title, v_url, ic_title, ic_slug, u_ad, u_slug, d_ad, d_slug, s_id, s_ad, s_slug in video_rows:
            ic_title = html_module.unescape(ic_title or '')
            u_ad = html_module.unescape(u_ad or '')
            display_title = html_module.unescape((v_title or '').strip()) or ic_title
            is_short = '/shorts/' in (v_url or '').lower()
            norm_title = _normalize_tr(display_title)
            norm_full = _normalize_tr(
                f"{s_ad} {d_ad} {u_ad} {ic_title} {display_title} {'shorts' if is_short else 'video'}"
            )
            videos.append({
                'id': v_id,
                'title': display_title,
                'is_short': is_short,
                'sinif_id': s_id,
                'sinif_adi': s_ad,
                'ders_adi': d_ad,
                'unite_adi': u_ad,
                'icerik_baslik': ic_title,
                'url': f'/{s_slug}/{d_slug}/{u_slug}/{ic_slug}',
                'norm_title': norm_title,
                'norm_full': norm_full,
            })

        return {'lessons': lessons, 'pdfs': pdfs, 'videos': videos}

    @classmethod
    def _get_index(cls):
        if cache:
            try:
                cached = cache.get(cls.CACHE_KEY)
                if cached is not None:
                    return cached
            except Exception:
                pass
        data = cls._build_index()
        if cache:
            try:
                cache.set(cls.CACHE_KEY, data, timeout=cls.CACHE_TTL)
            except Exception:
                pass
        return data

    @staticmethod
    def _score_item(item, norm_q, tokens):
        norm_full = item['norm_full']
        if not all(tok in norm_full for tok in tokens):
            return 0

        norm_title = item['norm_title']
        score = 45
        if norm_q in norm_title:
            score += 120
            if norm_title.startswith(norm_q):
                score += 40
        elif all(tok in norm_title for tok in tokens):
            score += 80

        title_words = norm_title.split()
        for tok in tokens:
            if any(w.startswith(tok) for w in title_words):
                score += 15

        return score

    @classmethod
    def _public_item(cls, item, kind):
        out = {
            'id': item['id'],
            'title': item['title'],
            'sinif_id': item['sinif_id'],
            'sinif_adi': item['sinif_adi'],
            'ders_adi': item['ders_adi'],
            'unite_adi': item['unite_adi'],
            'url': item['url'],
        }
        if kind == 'pdf':
            out['icerik_baslik'] = item['icerik_baslik']
            out['pdf_url'] = item['pdf_url']
        elif kind == 'video':
            out['icerik_baslik'] = item['icerik_baslik']
            out['is_short'] = item['is_short']
        return out

    @classmethod
    def search(cls, query, sinif_id=None, lesson_limit=50, pdf_limit=30, video_limit=30):
        clean_q = (query or '').strip()[:100]
        norm_q = _normalize_tr(clean_q)
        if len(norm_q) < 2:
            return {
                'query': clean_q,
                'lessons': [],
                'pdfs': [],
                'videos': [],
                'counts': {'lessons': 0, 'pdfs': 0, 'videos': 0, 'total': 0},
            }

        tokens = list(dict.fromkeys(norm_q.split()))
        index = cls._get_index()

        def _filter_and_sort(items, kind, limit):
            scored = []
            for item in items:
                if sinif_id and item['sinif_id'] != sinif_id:
                    continue
                sc = cls._score_item(item, norm_q, tokens)
                if sc > 0:
                    scored.append((sc, item))
            scored.sort(key=lambda pair: (-pair[0], pair[1]['title']))
            total_matched = len(scored)
            return [cls._public_item(it, kind) for _, it in scored[:limit]], total_matched

        lessons, lesson_total = _filter_and_sort(index['lessons'], 'lesson', lesson_limit)
        pdfs, pdf_total = _filter_and_sort(index['pdfs'], 'pdf', pdf_limit)
        videos, video_total = _filter_and_sort(index['videos'], 'video', video_limit)

        return {
            'query': clean_q,
            'lessons': lessons,
            'pdfs': pdfs,
            'videos': videos,
            'counts': {
                'lessons': lesson_total,
                'pdfs': pdf_total,
                'videos': video_total,
                'total': lesson_total + pdf_total + video_total,
            },
        }
