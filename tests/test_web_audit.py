import os
import re
import xml.etree.ElementTree as ET
import pytest

from SF import app, db
from SF.config import Config
from SF.models import Sinif, User, Icerik, Unite, Ders, VideoIcerik
from SF.routes import _is_safe_redirect_url


@pytest.fixture(scope="module")
def client():
    app.config["TESTING"] = True
    app.config["WTF_CSRF_ENABLED"] = True
    with app.test_client() as c:
        yield c


def test_config_security_and_pool():
    assert Config.REMEMBER_COOKIE_HTTPONLY is True
    assert "image/webp" in Config.ALLOWED_IMAGE_MIMES
    opts = Config.get_database_engine_options()
    if (Config.SQLALCHEMY_DATABASE_URI or "").startswith("postgresql"):
        assert opts.get("pool_reset_on_return") == "rollback"


def test_user_8_sinif_competition_group():
    u = User(username="test8", email="t8@example.com", password="x", class_no="8")
    assert u.get_competition_group() == "lgs_grubu"


def test_safe_redirect_url_helper():
    assert _is_safe_redirect_url("/dashboard") is True
    assert _is_safe_redirect_url("/9-sinif?a=1") is True
    assert _is_safe_redirect_url("https://evil.com") is False
    assert _is_safe_redirect_url("//evil.com") is False
    assert _is_safe_redirect_url("/\\evil.com") is False
    assert _is_safe_redirect_url("javascript:alert(1)") is False
    assert _is_safe_redirect_url("/foo\r\nSet-Cookie: a=b") is False
    assert _is_safe_redirect_url("") is False


def test_public_pages_status_and_clean_icons(client):
    for path in ("/", "/hakkimizda", "/nasil-calisir", "/iletisim", "/yeni-eklenenler",
                 "/lgs-puan-hesaplama", "/yks-puan-hesaplama", "/kvkk", "/gizlilik", "/kullanim-kosullari"):
        r = client.get(path)
        assert r.status_code == 200, f"{path} returned {r.status_code}"
        html = r.get_data(as_text=True)
        assert not re.search(r"\bfa[srb]?\s+fa-", html), f"Broken FontAwesome icon on {path}"

    home_html = client.get("/").get_data(as_text=True)
    assert "EducationalOrganization" in home_html
    assert "MathJax" not in home_html  # MathJax scoped to icerik.html only

    how_html = client.get("/nasil-calisir").get_data(as_text=True)
    assert len(re.findall(r"<h1\b", how_html, re.I)) == 1


def test_admin_auth_boundaries(client):
    prefix = app.config["ADMIN_URL_PREFIX"]
    r = client.get(prefix, follow_redirects=False)
    assert r.status_code == 302
    assert f"{prefix}/login" in (r.headers.get("Location") or "")

    r_login = client.get(f"{prefix}/login")
    assert r_login.status_code == 200


def test_auth_pages_noindex(client):
    for path in ("/login", "/register", "/reset_password"):
        html = client.get(path).get_data(as_text=True)
        assert 'content="noindex, nofollow"' in html


def test_seo_sitemaps_robots_and_icons(client):
    sm_xml = client.get("/sitemap.xml").get_data(as_text=True)
    assert "sitemap-courses.xml" not in sm_xml
    assert "sitemap-legal.xml" not in sm_xml
    assert "sitemap-classes.xml" in sm_xml
    assert "sitemap-content.xml" in sm_xml

    robots = client.get("/robots.txt").get_data(as_text=True)
    assert "Disallow: /dashboard\n" in robots or "Disallow: /dashboard\r\n" in robots

    r_icon = client.get("/static/apple-touch-icon.png")
    assert r_icon.status_code == 200
    assert len(r_icon.data) > 100


def test_sinif_title_no_double_sinif_and_thin_noindex(client):
    with app.app_context():
        sinif_rows = []
        for s in Sinif.query.all():
            if s.slug.isdigit():
                continue
            cnt = (
                db.session.query(db.func.count(Icerik.id))
                .join(Unite, Icerik.unite_id == Unite.id)
                .join(Ders, Unite.ders_id == Ders.id)
                .filter(Ders.sinif_id == s.id)
                .scalar() or 0
            )
            sinif_rows.append((s.slug, cnt))

    for slug, cnt in sinif_rows:
        r = client.get(f"/{slug}")
        assert r.status_code == 200
        html = r.get_data(as_text=True)
        assert ". Sınıf. Sınıf" not in html
        if cnt < 5:
            assert 'content="noindex, follow"' in html
        else:
            assert "noindex" not in html


def test_icerik_has_mathjax(client):
    with app.app_context():
        row = (
            db.session.query(Sinif.slug, Ders.slug, Unite.slug, Icerik.slug)
            .join(Ders, Ders.sinif_id == Sinif.id)
            .join(Unite, Unite.ders_id == Ders.id)
            .join(Icerik, Icerik.unite_id == Unite.id)
            .first()
        )
    if row:
        r = client.get(f"/{row[0]}/{row[1]}/{row[2]}/{row[3]}")
        assert r.status_code == 200
        assert "MathJax" in r.get_data(as_text=True)


def test_ckeditor_gpl_and_dead_templates_removed():
    main_js = open("/root/SF/SF/static/main.js", encoding="utf-8").read()
    assert "const LICENSE_KEY = 'GPL';" in main_js

    for dead in (
        "SF/templates/admin_base.html",
        "SF/templates/admin_messages.html",
        "SF/templates/legal/kosullar.html",
        "SF/templates/legal/privacy.html",
        "SF/templates/legal/terms.html",
        "SF/templates/sidebar_test.html",
    ):
        assert not os.path.exists(f"/root/SF/{dead}"), f"Dead template still exists: {dead}"


def test_shorts_routes_require_admin(client):
    assert client.get("/shorts", follow_redirects=False).status_code == 302
    assert client.post("/shorts_bulk_delete", follow_redirects=False).status_code == 302
    assert client.post("/shorts_delete_all", follow_redirects=False).status_code == 302


def test_shorts_list_bulk_delete_and_delete_all():
    with app.app_context():
        ic = Icerik.query.first()
        if not ic:
            pytest.skip("Local DB has no Icerik row")
        admin_user = User.query.filter_by(role="admin").first()
        created_admin = False
        if not admin_user:
            admin_user = User(
                username="__test_shorts_admin__",
                email="__test_shorts_admin__@example.com",
                password="x",
                role="admin",
                is_active=True,
            )
            db.session.add(admin_user)
            db.session.commit()
            created_admin = True

        s1 = VideoIcerik(icerik_id=ic.id, video_url="https://youtube.com/shorts/TESTSHORT01", video_title="__TEST_SH_1__", sira=1, aktif=True)
        s2 = VideoIcerik(icerik_id=ic.id, video_url="https://youtube.com/shorts/TESTSHORT02", video_title="__TEST_SH_2__", sira=2, aktif=True)
        s3 = VideoIcerik(icerik_id=ic.id, video_url="https://youtube.com/shorts/TESTSHORT03", video_title="__TEST_SH_3__", sira=3, aktif=False)
        reg = VideoIcerik(icerik_id=ic.id, video_url="https://www.youtube.com/watch?v=TESTREG0001", video_title="__TEST_SH_REG__", sira=1, aktif=True)
        db.session.add_all([s1, s2, s3, reg])
        db.session.commit()
        ids = {"s1": s1.id, "s2": s2.id, "s3": s3.id, "reg": reg.id, "ic_id": ic.id, "admin_id": admin_user.id}

    prev_csrf = app.config.get("WTF_CSRF_ENABLED", True)
    app.config["WTF_CSRF_ENABLED"] = False
    try:
        with app.test_client() as c:
            with c.session_transaction() as sess:
                sess["_user_id"] = str(ids["admin_id"])
                sess["_fresh"] = True

            # 1. Search & Sort
            r = c.get("/shorts?q=__TEST_SH_&sort=newest")
            assert r.status_code == 200
            html = r.get_data(as_text=True)
            assert "__TEST_SH_1__" in html
            assert "__TEST_SH_3__" in html
            assert "__TEST_SH_REG__" not in html
            assert "Tümünü Sil" in html

            # 2. Bulk delete s1 + attempt to pass regular video ID (must NOT delete regular video)
            r_bulk = c.post(
                "/shorts_bulk_delete",
                data={"selected_short_ids": [str(ids["s1"]), str(ids["reg"])], "q": "__TEST_SH_"},
                follow_redirects=False,
            )
            assert r_bulk.status_code == 302
            assert "q=__TEST_SH_" in (r_bulk.headers.get("Location") or "")

            with app.app_context():
                assert db.session.get(VideoIcerik, ids["s1"]) is None
                assert db.session.get(VideoIcerik, ids["reg"]) is not None
                rem_s2 = db.session.get(VideoIcerik, ids["s2"])
                rem_s3 = db.session.get(VideoIcerik, ids["s3"])
                assert rem_s2 is not None and rem_s3 is not None
                assert rem_s2.sira < rem_s3.sira

            # 3. Delete all with wrong confirm_text must abort
            r_bad = c.post(
                "/shorts_delete_all",
                data={"confirm_text": "sil", "q": "__TEST_SH_"},
                follow_redirects=False,
            )
            assert r_bad.status_code == 302
            with app.app_context():
                assert db.session.get(VideoIcerik, ids["s2"]) is not None

            # 4. Delete all with exact "SİL" and search filter deletes s2 & s3, keeps reg untouched
            r_all = c.post(
                "/shorts_delete_all",
                data={"confirm_text": "SİL", "q": "__TEST_SH_"},
                follow_redirects=False,
            )
            assert r_all.status_code == 302
            with app.app_context():
                assert db.session.get(VideoIcerik, ids["s2"]) is None
                assert db.session.get(VideoIcerik, ids["s3"]) is None
                assert db.session.get(VideoIcerik, ids["reg"]) is not None
    finally:
        app.config["WTF_CSRF_ENABLED"] = prev_csrf
        with app.app_context():
            for vid_id in (ids["s1"], ids["s2"], ids["s3"], ids["reg"]):
                obj = db.session.get(VideoIcerik, vid_id)
                if obj:
                    db.session.delete(obj)
            if created_admin:
                adm = db.session.get(User, ids["admin_id"])
                if adm:
                    db.session.delete(adm)
            db.session.commit()


def test_homepage_search_band_and_search_page(client):
    home_html = client.get("/").get_data(as_text=True)
    assert "sdHomeSearchInput" in home_html
    assert 'action="/ara"' in home_html

    r_ara = client.get("/ara?q=matematik")
    assert r_ara.status_code == 200
    ara_html = r_ara.get_data(as_text=True)
    assert 'content="noindex, follow"' in ara_html
    assert '<ins class="adsbygoogle"' not in ara_html

    robots = client.get("/robots.txt").get_data(as_text=True)
    assert "Disallow: /ara" in robots


def test_api_site_search_and_turkish_folding(client):
    r_short = client.get("/api/search?q=a")
    assert r_short.status_code == 200
    assert r_short.get_json()["counts"]["total"] == 0

    from SF.services.search_service import _normalize_tr
    assert _normalize_tr("İstatistiksel Olasılık Üslü Sayılar") == "istatistiksel olasilik uslu sayilar"

    with app.app_context():
        ic = Icerik.query.first()
        baslik = ic.baslik if ic else None

    if baslik:
        folded_word = _normalize_tr(baslik).split()[0]
        if len(folded_word) >= 2:
            r = client.get(f"/api/search?q={folded_word}")
            assert r.status_code == 200
            data = r.get_json()
            assert data["counts"]["lessons"] >= 1
            assert any(item["title"] == baslik for item in data["lessons"])

    # Verify HTML entity unescaping in video search results
    with app.app_context():
        ic = Icerik.query.first()
        if ic:
            v = VideoIcerik(
                icerik_id=ic.id,
                video_url="https://youtube.com/shorts/TESTENT0001",
                video_title="&quot;Test&quot; 2&#x27;ye Böl",
                sira=1,
                aktif=True,
            )
            db.session.add(v)
            db.session.commit()
            vid = v.id
        else:
            vid = None

    if vid:
        from SF.services.search_service import SiteSearchService
        try:
            SiteSearchService.invalidate_cache()
            res = SiteSearchService.search("Test 2")
            titles = [item["title"] for item in res["videos"]]
            assert '"Test" 2\'ye Böl' in titles
            assert not any("&quot;" in t or "&#x27;" in t for t in titles)
        finally:
            with app.app_context():
                obj = db.session.get(VideoIcerik, vid)
                if obj:
                    db.session.delete(obj)
                    db.session.commit()
            SiteSearchService.invalidate_cache()
