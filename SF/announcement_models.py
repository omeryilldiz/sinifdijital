from datetime import datetime
from SF import db


class Announcement(db.Model):
    __tablename__ = 'announcement'

    id = db.Column(db.Integer, primary_key=True)
    title = db.Column(db.String(200), nullable=False)
    summary = db.Column(db.Text, nullable=True)
    category = db.Column(db.String(30), nullable=False, default='duyuru')  # duyuru, sinav, kamp, yenilik
    target_scope = db.Column(db.String(40), nullable=False, default='all')  # all, ortaokul, lise, lgs, yks, sinif:<id>
    cta_text = db.Column(db.String(80), nullable=True)
    cta_url = db.Column(db.String(255), nullable=True)
    show_banner = db.Column(db.Boolean, nullable=False, default=False)
    is_pinned = db.Column(db.Boolean, nullable=False, default=False)
    is_active = db.Column(db.Boolean, nullable=False, default=True)
    starts_at = db.Column(db.DateTime, nullable=True)
    expires_at = db.Column(db.DateTime, nullable=True)
    created_at = db.Column(db.DateTime, nullable=False, default=datetime.utcnow, index=True)

    def __repr__(self):
        return f"<Announcement {self.id}: {self.title}>"


class AnnouncementSeen(db.Model):
    __tablename__ = 'announcement_seen'

    user_id = db.Column(db.Integer, db.ForeignKey('user.id', ondelete='CASCADE'), primary_key=True)
    last_seen_at = db.Column(db.DateTime, nullable=False, default=datetime.utcnow)

    def __repr__(self):
        return f"<AnnouncementSeen user_id={self.user_id} last_seen_at={self.last_seen_at}>"
