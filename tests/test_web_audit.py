import os
import re
import xml.etree.ElementTree as ET
import pytest

from SF import app, db
from SF.config import Config
from SF.models import Sinif, User, Icerik, Unite, Ders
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
