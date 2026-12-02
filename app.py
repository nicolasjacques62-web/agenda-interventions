import os, re, uuid, io, csv, json, threading, time, base64, urllib.request, urllib.error, urllib.parse, secrets
from collections import OrderedDict
from datetime import datetime, timedelta
from functools import wraps

from dotenv import load_dotenv
load_dotenv()  # charge le fichier .env en local, ignoré en production

from flask import (Flask, render_template, request, redirect, url_for,
                   flash, jsonify, send_file, abort, session as flask_session, Response, g)
from flask_sqlalchemy import SQLAlchemy
from sqlalchemy.orm import joinedload, contains_eager
from flask_login import (LoginManager, UserMixin, login_user, logout_user,
                         login_required, current_user)
from werkzeug.security import generate_password_hash, check_password_hash
from werkzeug.middleware.proxy_fix import ProxyFix
from flask_wtf.csrf import CSRFProtect, CSRFError
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address

try:
    from reportlab.lib.pagesizes import A4
    from reportlab.lib import colors
    from reportlab.lib.units import cm
    from reportlab.platypus import (SimpleDocTemplate, Table, TableStyle,
                                    Paragraph, Spacer, Image as RLImage)
    from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
    from reportlab.lib.enums import TA_CENTER, TA_LEFT, TA_RIGHT
    from reportlab.graphics.shapes import Drawing
    from reportlab.graphics.charts.piecharts import Pie
    from reportlab.graphics.charts.barcharts import VerticalBarChart
    PDF_OK = True
except ImportError:
    PDF_OK = False

try:
    from pypdf import PdfReader, PdfWriter
    PDF_MERGE_OK = True
except ImportError:
    PDF_MERGE_OK = False

try:
    from PIL import Image as PILImage, ExifTags
    PILLOW_OK = True
except ImportError:
    PILLOW_OK = False

try:
    import msal
    import requests as http_requests
    OUTLOOK_OK = True
except ImportError:
    OUTLOOK_OK = False

app = Flask(__name__)
# Render / Gunicorn tournent derrière un reverse-proxy HTTPS.
app.wsgi_app = ProxyFix(app.wsgi_app, x_proto=1, x_host=1)

# ── SECRET_KEY : génère une clé aléatoire si absente ou identique à la valeur par défaut ──
_secret = os.environ.get('SECRET_KEY', '').strip()
if not _secret or _secret == 'changez-cette-cle-en-production':
    _secret = secrets.token_hex(32)
    print("⚠️  SECRET_KEY non définie sur le serveur — clé temporaire utilisée.")
    print("   → Ajoutez SECRET_KEY dans les variables d'environnement Render !")

# Base de données : PostgreSQL en production, SQLite en local
# On supprime TOUS les espaces/newlines autour de l'URL (copie Render parfois pollue)
_db_url = ''.join((os.environ.get('DATABASE_URL') or '').split()) or 'sqlite:///agenda.db'
# Normalise le préfixe pour psycopg3 (driver Python 3.14 compatible)
if _db_url.startswith('postgres://'):
    _db_url = _db_url.replace('postgres://', 'postgresql+psycopg://', 1)
elif _db_url.startswith('postgresql://'):
    _db_url = _db_url.replace('postgresql://', 'postgresql+psycopg://', 1)

# SQLite : désactive les vérifications de thread pour compatibilité Gunicorn
if _db_url.startswith('sqlite'):
    _connect_args = {'check_same_thread': False}
else:
    _connect_args = {'prepare_threshold': None}

# Cookies sécurisés en production (HTTPS Render) — désactivés en local (SQLite, souvent http://localhost)
_is_production = not _db_url.startswith('sqlite')

app.config.update(
    SECRET_KEY=_secret,
    SQLALCHEMY_DATABASE_URI=_db_url,
    SQLALCHEMY_TRACK_MODIFICATIONS=False,
  SQLALCHEMY_ENGINE_OPTIONS={
        "pool_pre_ping": True,
        "connect_args": _connect_args
    },
    MAX_CONTENT_LENGTH=16 * 1024 * 1024,   # 16 Mo max par upload (rejeté par Flask avant traitement)
    WTF_CSRF_TIME_LIMIT=3600,               # Token CSRF valide 1 heure
    WTF_CSRF_SSL_STRICT=False,              # Render proxy : ne pas vérifier Referer strict
    # ── Cookies de session ──
    SESSION_COOKIE_HTTPONLY=True,           # inaccessible en JS (anti-vol via XSS)
    SESSION_COOKIE_SAMESITE='Lax',          # anti-CSRF de base
    SESSION_COOKIE_SECURE=_is_production,   # transmis en HTTPS uniquement en prod
    PERMANENT_SESSION_LIFETIME=timedelta(hours=12),
    # ── Cookie "Rester connecté" (Flask-Login) ──
    REMEMBER_COOKIE_HTTPONLY=True,
    REMEMBER_COOKIE_SAMESITE='Lax',
    REMEMBER_COOKIE_SECURE=_is_production,
    REMEMBER_COOKIE_DURATION=timedelta(days=14),
)
db = SQLAlchemy(app)
login_manager = LoginManager(app)
login_manager.login_view = 'login'
login_manager.login_message = 'Veuillez vous connecter.'
login_manager.login_message_category = 'warning'

# ── Protection CSRF sur tous les formulaires POST ──
csrf = CSRFProtect(app)

# ── Rate limiting (anti brute-force) ──
limiter = Limiter(
    get_remote_address,
    app=app,
    default_limits=[],           # pas de limite globale, uniquement sur les routes sensibles
    storage_uri="memory://",     # mémoire partagée (convient pour 1 worker Gunicorn)
    strategy="fixed-window"
)

# ── En-têtes de sécurité HTTP sur toutes les réponses ──
_CSP = (
    "default-src 'self'; "
    "script-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net https://unpkg.com; "
    "style-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net https://unpkg.com; "
    "img-src 'self' data: blob: https://*.tile.openstreetmap.org https://www.waze.com; "
    "font-src 'self' https://cdn.jsdelivr.net data:; "
    "connect-src 'self'; "
    "worker-src 'self' blob:; "
    "frame-ancestors 'self'; "
    "base-uri 'self'; "
    "form-action 'self'"
)

@app.after_request
def set_security_headers(response):
    response.headers['X-Frame-Options']        = 'SAMEORIGIN'
    response.headers['X-Content-Type-Options'] = 'nosniff'
    response.headers['X-XSS-Protection']       = '1; mode=block'
    response.headers['Referrer-Policy']        = 'strict-origin-when-cross-origin'
    response.headers['Permissions-Policy']     = 'geolocation=(), microphone=()'
    response.headers['Content-Security-Policy'] = _CSP
    if _is_production:
        response.headers['Strict-Transport-Security'] = 'max-age=31536000; includeSubDomains'
    return response

# ── Protection anti open-redirect : n'autorise que les URLs relatives internes ──
def _is_safe_redirect_url(target):
    if not target:
        return False
    ref_url = urllib.parse.urlparse(request.host_url)
    test_url = urllib.parse.urlparse(urllib.parse.urljoin(request.host_url, target))
    return test_url.scheme in ('http', 'https') and ref_url.netloc == test_url.netloc

# ── Gestionnaire d'erreur CSRF ──
@app.errorhandler(CSRFError)
def handle_csrf_error(e):
    flash('Session expirée. Rechargez la page et réessayez.', 'warning')
    # Si l'utilisateur n'est pas connecté → rediriger vers login
    if not current_user.is_authenticated:
        return redirect(url_for('login'))
    ref = request.referrer
    return redirect(ref if ref and _is_safe_redirect_url(ref) else url_for('dashboard'))

# ─── MODÈLES ──────────────────────────────────────────────────────────────────

class User(UserMixin, db.Model):
    __tablename__ = 'users'
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(80), unique=True, nullable=False)
    password_hash = db.Column(db.String(256), nullable=False)
    nom = db.Column(db.String(100))
    email = db.Column(db.String(120))
    is_admin = db.Column(db.Boolean, default=True)
    reset_token = db.Column(db.String(64))                 # token réinitialisation MDP admin
    reset_token_expiry = db.Column(db.DateTime)            # expiration du token (1h)

    def set_password(self, p): self.password_hash = generate_password_hash(p)
    def check_password(self, p): return check_password_hash(self.password_hash, p)


class Parametre(db.Model):
    __tablename__ = 'parametres'
    id = db.Column(db.Integer, primary_key=True)
    cle = db.Column(db.String(100), unique=True, nullable=False)
    valeur = db.Column(db.Text)


class Client(db.Model):
    __tablename__ = 'clients'
    id = db.Column(db.Integer, primary_key=True)
    reference = db.Column(db.String(20), unique=True)
    nom = db.Column(db.String(100), nullable=False)
    prenom = db.Column(db.String(100))
    email = db.Column(db.String(120))
    telephone = db.Column(db.String(20))
    telephone2 = db.Column(db.String(20))
    adresse = db.Column(db.Text)
    ville = db.Column(db.String(100))
    code_postal = db.Column(db.String(10))
    type_client = db.Column(db.String(20), default='particulier')
    societe = db.Column(db.String(150))
    siret_client = db.Column(db.String(20))
    notes = db.Column(db.Text)
    actif = db.Column(db.Boolean, default=True)
    latitude = db.Column(db.Float)   # coordonnées GPS (géocodage automatique)
    longitude = db.Column(db.Float)
    access_token = db.Column(db.String(36), unique=True, default=lambda: str(uuid.uuid4()))
    portal_password_hash = db.Column(db.String(256))
    portal_actif = db.Column(db.Boolean, default=False)
    notifs_actives = db.Column(db.Boolean, default=True)  # alertes email portail
    sms_actif = db.Column(db.Boolean, default=False)       # alertes SMS portail
    reset_token = db.Column(db.String(64))                 # token réinitialisation MDP portail
    reset_token_expiry = db.Column(db.DateTime)            # expiration du token (1h)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    interventions = db.relationship('Intervention', backref='client', lazy=True,
                                    cascade='all, delete-orphan')

    @property
    def nom_complet(self):
        return f"{self.prenom} {self.nom}".strip() if self.prenom else self.nom

    @property
    def nom_affichage(self):
        if self.type_client == 'professionnel' and self.societe:
            return self.societe
        return self.nom_complet

    def set_portal_password(self, p): self.portal_password_hash = generate_password_hash(p)
    def check_portal_password(self, p):
        return check_password_hash(self.portal_password_hash, p) if self.portal_password_hash else False


class PortalContact(db.Model):
    """Interlocuteur supplémentaire d'un client — son propre lien + mot de
    passe pour accéder au même espace portail que le client principal."""
    __tablename__ = 'portal_contacts'
    id = db.Column(db.Integer, primary_key=True)
    client_id = db.Column(db.Integer, db.ForeignKey('clients.id'), nullable=False)
    nom = db.Column(db.String(100), nullable=False)
    email = db.Column(db.String(120))
    access_token = db.Column(db.String(36), unique=True, default=lambda: str(uuid.uuid4()))
    portal_password_hash = db.Column(db.String(256))
    actif = db.Column(db.Boolean, default=True)
    reset_token = db.Column(db.String(64))
    reset_token_expiry = db.Column(db.DateTime)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    derniere_connexion = db.Column(db.DateTime)
    # Permet à cet interlocuteur de voir, en plus des siennes, les demandes
    # d'un autre interlocuteur du même client (ex: Mugnier voit comme Lavallard)
    visible_comme_id = db.Column(db.Integer, db.ForeignKey('portal_contacts.id'))
    # Accès complet : voit toutes les interventions/bons du client (comme le
    # lien principal du client), au lieu d'être limité à celles qui lui sont
    # explicitement assignées — utile pour un interlocuteur interne (ex :
    # comptabilité) qui doit pouvoir consulter tous les bons d'intervention.
    voit_tout = db.Column(db.Boolean, default=False)
    client = db.relationship('Client', backref=db.backref('portal_contacts', cascade='all, delete-orphan'))
    visible_comme = db.relationship('PortalContact', remote_side=[id])

    def set_portal_password(self, p): self.portal_password_hash = generate_password_hash(p)
    def check_portal_password(self, p):
        return check_password_hash(self.portal_password_hash, p) if self.portal_password_hash else False


def _teinte_passage(hex_base, numero_passage, max_passages=5):
    """Assombrit progressivement une couleur de base selon le numéro de passage
    (1 = couleur d'origine inchangée, chaque passage suivant un peu plus foncé),
    pour distinguer d'un coup d'œil les passages successifs d'un même type
    d'intervention sur l'agenda, tout en gardant la teinte du type reconnaissable.
    Le numéro est plafonné à max_passages (au-delà, on réutilise la nuance la
    plus foncée plutôt que de continuer à assombrir indéfiniment)."""
    n = min(max(numero_passage or 1, 1), max_passages)
    if n <= 1:
        return hex_base
    h = hex_base.lstrip('#')
    r, g, b = int(h[0:2], 16), int(h[2:4], 16), int(h[4:6], 16)
    facteur = max(1 - 0.15 * (n - 1), 0.35)
    r, g, b = int(r * facteur), int(g * facteur), int(b * facteur)
    return f'#{r:02x}{g:02x}{b:02x}'

class Intervention(db.Model):
    __tablename__ = 'interventions'
    id = db.Column(db.Integer, primary_key=True)
    reference = db.Column(db.String(20), unique=True)
    client_id = db.Column(db.Integer, db.ForeignKey('clients.id'), nullable=False)
    titre = db.Column(db.String(200), nullable=False)
    description = db.Column(db.Text)
    type_intervention = db.Column(db.String(100))
    priorite = db.Column(db.String(20), default='normale')
    statut = db.Column(db.String(20), default='planifiee')
    date_planifiee = db.Column(db.DateTime, nullable=False)
    duree_estimee = db.Column(db.Integer, default=60)
    technicien = db.Column(db.String(100))
    notes = db.Column(db.Text)
    adresse = db.Column(db.Text)                       # adresse du site d'intervention (si différente de celle du client)
    numero_bon_commande = db.Column(db.String(50))      # n° de bon de commande client
    portal_contact_id = db.Column(db.Integer, db.ForeignKey('portal_contacts.id'))  # sous-portail destinataire (optionnel)
    outlook_event_id = db.Column(db.String(300))        # id de l'événement Outlook correspondant (si synchronisé)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    # Demande de report par le client depuis son portail
    demande_report_date    = db.Column(db.DateTime)       # date souhaitée par le client
    demande_report_statut  = db.Column(db.String(20))     # en_attente / approuvee / refusee
    demande_report_message = db.Column(db.Text)           # message libre du client
    demande_report_at      = db.Column(db.DateTime)       # horodatage de la demande
    # Numéro de passage (1 = intervention initiale, 2/3/... = suivi programmé
    # depuis le bon ou l'audit d'origine) + lien vers l'intervention d'origine,
    # pour affichage d'un badge "2e passage" / "3e passage" dans les listes.
    numero_passage = db.Column(db.Integer, default=1)
    intervention_origine_id = db.Column(db.Integer, db.ForeignKey('interventions.id'))
    bon = db.relationship('BonIntervention', backref='intervention', uselist=False,
                          cascade='all, delete-orphan')
    portal_contact = db.relationship('PortalContact', backref='interventions')
    intervention_origine = db.relationship('Intervention', remote_side=[id])

    @property
    def passage_label(self):
        n = self.numero_passage or 1
        if n <= 1:
            return None
        ordinaux = {2: '2e', 3: '3e', 4: '4e', 5: '5e', 6: '6e'}
        return f"{ordinaux.get(n, str(n) + 'e')} passage"

    @property
    def passage_couleur(self):
        palette = {2: '#e67e22', 3: '#8e44ad', 4: '#16a085', 5: '#2c3e50'}
        return palette.get(self.numero_passage or 1, '#34495e')

    @property
    def couleur(self):
        if self.priorite == 'urgente': return '#e74c3c'
        t = (self.type_intervention or '').lower()
        if 'dératisation' in t:    return _teinte_passage('#e67e22', self.numero_passage)   # orange, assombri à chaque passage
        if 'désinsectisation' in t: return _teinte_passage('#1aabe3', self.numero_passage)  # bleu HPS, assombri à chaque passage
        if 'désinfection' in t:    return '#27ae60'   # vert
        if 'dépigeonnage' in t:    return '#9b59b6'   # violet
        if 'taupe' in t:           return '#795548'   # marron
        if 'frelon' in t:          return '#e74c3c'   # rouge
        if 'guêpe' in t or 'guepe' in t: return '#f39c12'  # jaune-orange
        if 'abeille' in t:         return '#f1c40f'   # jaune
        return {'planifiee': '#3788d8', 'en_cours': '#f39c12',
                'terminee': '#95a5a6', 'annulee': '#bdc3c7'}.get(self.statut, '#3788d8')

    @property
    def statut_label(self):
        return {'planifiee': 'Planifiée', 'en_cours': 'En cours',
                'terminee': 'Terminée', 'annulee': 'Annulée'}.get(self.statut, self.statut)

    @property
    def type_traitement_curatif(self):
        """True si ce type d'intervention est concerné par le décompte de 35 jours
        du traitement curatif (dératisation / lutte contre les rongeurs, ou désinfection)."""
        t = (self.type_intervention or '').lower()
        return 'dératisation' in t or 'désinfection' in t

    @property
    def intervention_premiere(self):
        """Remonte la chaîne des passages (intervention_origine) jusqu'à la toute
        première intervention du dossier (passage n°1), point de référence du
        décompte de 35 jours du traitement curatif."""
        i = self
        seen = set()
        while i.intervention_origine is not None and i.id not in seen:
            seen.add(i.id)
            i = i.intervention_origine
        return i

    @property
    def jours_depuis_premiere(self):
        """Nombre de jours entre la 1ère intervention du dossier et celle-ci
        (0 pour la 1ère intervention elle-même)."""
        premiere = self.intervention_premiere
        if not premiere or not premiere.date_planifiee or not self.date_planifiee:
            return None
        return (self.date_planifiee.date() - premiere.date_planifiee.date()).days

    @property
    def decompte_curatif(self):
        """Jours restants avant la fin du délai de 35 jours du traitement curatif,
        calculé par rapport à la 1ère intervention du dossier (négatif si dépassé).
        None si ce type d'intervention n'est pas concerné, ou si le calcul est
        impossible (dossier incomplet)."""
        if not self.type_traitement_curatif:
            return None
        j = self.jours_depuis_premiere
        if j is None:
            return None
        return 35 - j


class NoteRapide(db.Model):
    """Note rapide prise sur le terrain — fonctionne même sans réseau.
    Volontairement minimale (pas de lien vers un client ou une intervention
    qui n'existerait pas encore) : le technicien note juste le client, une
    description et une priorité en quelques secondes. Une fois de retour en
    ligne, la note apparaît dans la liste d'attente et le gérant la
    transforme en véritable intervention planifiée en choisissant le bon
    client."""
    __tablename__ = 'notes_rapides'
    id = db.Column(db.Integer, primary_key=True)
    client_texte = db.Column(db.String(200), nullable=False)
    description = db.Column(db.Text)
    adresse = db.Column(db.Text)
    priorite = db.Column(db.String(20), default='normale')
    statut = db.Column(db.String(20), default='nouvelle')  # nouvelle / traitee
    intervention_id = db.Column(db.Integer, db.ForeignKey('interventions.id'))
    intervention = db.relationship('Intervention')
    created_at = db.Column(db.DateTime, default=datetime.utcnow)

    @property
    def priorite_label(self):
        return {'urgente': '🔴 Urgente', 'faible': 'Faible'}.get(self.priorite, 'Normale')


class OutlookEvent(db.Model):
    """Cache local des événements du calendrier Outlook personnel (autres que
    ceux créés par l'appli elle-même) — alimenté par une synchronisation
    périodique, affiché en lecture seule dans l'agenda pour voir les
    disponibilités réelles."""
    __tablename__ = 'outlook_events'
    id = db.Column(db.Integer, primary_key=True)
    outlook_id = db.Column(db.String(300), unique=True, nullable=False)
    sujet = db.Column(db.String(300))
    lieu = db.Column(db.String(300))
    debut = db.Column(db.DateTime, nullable=False)
    fin = db.Column(db.DateTime, nullable=False)
    synced_at = db.Column(db.DateTime, default=datetime.utcnow)


class BonIntervention(db.Model):
    __tablename__ = 'bons_intervention'
    id = db.Column(db.Integer, primary_key=True)
    numero = db.Column(db.String(20), unique=True, nullable=False)
    intervention_id = db.Column(db.Integer, db.ForeignKey('interventions.id'), nullable=False)
    travaux_effectues = db.Column(db.Text)
    materiaux_utilises = db.Column(db.Text)
    temps_passe = db.Column(db.Integer)
    observations = db.Column(db.Text)
    recommandations = db.Column(db.Text)
    statut = db.Column(db.String(20), default='brouillon')
    date_creation = db.Column(db.DateTime, default=datetime.utcnow)
    date_finalisation = db.Column(db.DateTime)
    date_envoi = db.Column(db.DateTime)
    signature_client = db.Column(db.Boolean, default=False)
    date_signature = db.Column(db.DateTime)
    signature_image = db.Column(db.Text)        # base64 PNG de la signature
    signature_technicien = db.Column(db.Text)   # base64 PNG signature technicien
    niveau_risque = db.Column(db.String(20))
    risque_frequence = db.Column(db.String(30))   # clé GRILLE_FREQUENCES
    risque_gravite = db.Column(db.String(20))      # clé GRILLE_GRAVITES
    # Résultat de la visite (NF EN 16636 § 5.10 à 5.12)
    type_visite = db.Column(db.String(30))
    efficacite = db.Column(db.String(20))
    efficacite_commentaire = db.Column(db.Text)
    delai_rentree = db.Column(db.String(20))
    delai_rentree_detail = db.Column(db.String(150))
    prochaine_visite = db.Column(db.Date)
    postes_json = db.Column(db.Text)              # [{num, emplacement, etat, action, remarque}]

    @property
    def postes(self):
        try:
            v = json.loads(self.postes_json or '[]')
            return v if isinstance(v, list) else []
        except (ValueError, TypeError):
            return []

    @property
    def postes_resume(self):
        """Compteurs par état, pour le PDF et le portail."""
        ps = self.postes
        if not ps:
            return ''
        c = {}
        for x in ps:
            c[x.get('etat')] = c.get(x.get('etat'), 0) + 1
        conso = c.get('partiel', 0) + c.get('total', 0)
        parts = [f"{len(ps)} poste(s) contrôlé(s)", f"{conso} avec consommation"]
        if c.get('capture'):
            parts.append(f"{c['capture']} capture(s)")
        if c.get('disparu') or c.get('abime'):
            parts.append(f"{c.get('disparu', 0) + c.get('abime', 0)} disparu(s) / abîmé(s)")
        return ' · '.join(parts)

    def _lib(self, liste, val):
        return dict(liste).get(val, val or '')

    @property
    def type_visite_label(self): return self._lib(BON_TYPES_VISITE, self.type_visite)
    @property
    def efficacite_label(self): return self._lib(BON_EFFICACITES, self.efficacite)
    @property
    def efficacite_couleur(self):
        return {'atteinte': 'success', 'partielle': 'warning', 'non_atteinte': 'danger'}.get(self.efficacite, 'secondary')
    @property
    def delai_rentree_label(self):
        if self.delai_rentree == 'autre':
            return self.delai_rentree_detail or 'Voir consignes'
        lib = self._lib(BON_DELAIS_RENTREE, self.delai_rentree)
        return lib + (f" — {self.delai_rentree_detail}" if self.delai_rentree_detail and lib else '')
    @property
    def a_resultat(self):
        return bool(self.type_visite or self.efficacite or self.delai_rentree or self.prochaine_visite or self.postes)

    @property
    def statut_label(self):
        return {'brouillon': 'Brouillon', 'finalise': 'Finalisé',
                'envoye': 'Envoyé', 'signe': 'Signé'}.get(self.statut, self.statut)

    @property
    def statut_couleur(self):
        return {'brouillon': 'secondary', 'finalise': 'primary',
                'envoye': 'info', 'signe': 'success'}.get(self.statut, 'secondary')

    @property
    def niveau_label(self):
        return GRILLE_NIVEAUX.get(self.niveau_risque or '', {}).get('label', '—')

    @property
    def niveau_hex(self):
        return GRILLE_NIVEAUX.get(self.niveau_risque or '', {}).get('hex', '#95a5a6')

    @property
    def risque_frequence_label(self):
        return _label_grille(self.risque_frequence, GRILLE_FREQUENCES)

    @property
    def risque_gravite_label(self):
        return _label_grille(self.risque_gravite, GRILLE_GRAVITES)


BON_TYPES_VISITE = [('mise_en_place', 'Mise en place du dispositif'), ('surveillance', 'Visite de surveillance / contrôle'),
                    ('traitement', 'Traitement curatif'), ('inspection', 'Inspection / diagnostic'),
                    ('controle_efficacite', "Contrôle d'efficacité"), ('ponctuelle', 'Intervention ponctuelle')]
BON_EFFICACITES = [('atteinte', 'Objectif atteint'), ('partielle', 'Objectif partiellement atteint'),
                   ('non_atteinte', 'Objectif non atteint'), ('a_evaluer', 'À évaluer au prochain passage')]
BON_DELAIS_RENTREE = [('aucun', 'Aucun (pas de restriction)'), ('1h', '1 heure'), ('2h', '2 heures'),
                      ('4h', '4 heures'), ('12h', '12 heures'), ('24h', '24 heures'), ('autre', 'Autre (préciser)')]
POSTE_ETATS = [('intact', 'Intact'), ('partiel', 'Consommation partielle'),
               ('total', 'Consommation totale'), ('capture', 'Capture (piège)'), ('disparu', 'Disparu'),
               ('abime', 'Abîmé'), ('inaccessible', 'Inaccessible')]
POSTE_ACTIONS = [('rien', 'Aucune'), ('reappate', 'Réappâté'), ('remplace', 'Poste remplacé'),
                 ('nettoye', 'Nettoyé'), ('ajoute', 'Poste ajouté'), ('retire', 'Poste retiré')]

NUISIBLES_TYPES = [
    ('rongeurs',   'Rongeurs (rats / souris)'),
    ('blattes',    'Blattes / Cafards'),
    ('mouches',    'Mouches / Moucherons'),
    ('moustiques', 'Moustiques'),
    ('punaises',   'Punaises de lit'),
    ('fourmis',    'Fourmis'),
    ('guepes',     'Guêpes / Frelons'),
    ('abeilles',   'Abeilles'),
    ('pigeons',    'Pigeons / Oiseaux'),
    ('taupes',     'Taupes'),
    ('autres',     'Autres nuisibles'),
]

# ─── Grille AMDEC de classification du risque (Fréquence × Gravité) ───────────
# Grille qualitative à 2 axes utilisée pour le "niveau de risque global" d'un
# audit ou d'un bon d'intervention. Distincte des fiches AMDEC détaillées
# (S × O × D → NPR) qui restent utilisées ligne par ligne.
GRILLE_FREQUENCES = [
    ('frequent',        'Fréquent'),
    ('probable',        'Probable'),
    ('occasionnel',     'Occasionnel'),
    ('rare',             'Rare'),
    ('improbable',       'Improbable'),
    ('invraisemblable',  'Invraisemblable'),
]
GRILLE_GRAVITES = [
    ('insignifiant', 'Insignifiant'),
    ('marginal',      'Marginal'),
    ('critique',      'Critique'),
]
GRILLE_NIVEAUX = {
    'negligeable':  {'label': 'Négligeable',  'hex': '#27ae60'},
    'acceptable':   {'label': 'Acceptable',   'hex': '#f1c40f'},
    'indesirable':  {'label': 'Indésirable',  'hex': '#e67e22'},
    'inacceptable': {'label': 'Inacceptable', 'hex': '#e74c3c'},
    # anciennes valeurs de l'audit (compatibilité descendante des fiches déjà en base) :
    'faible':  {'label': 'Faible',  'hex': '#27ae60'},
    'moyen':   {'label': 'Moyen',   'hex': '#f1c40f'},
    'eleve':   {'label': 'Élevé',   'hex': '#e67e22'},
}
GRILLE_MATRIX = {
    ('frequent', 'insignifiant'): 'acceptable',    ('frequent', 'marginal'): 'inacceptable',    ('frequent', 'critique'): 'inacceptable',
    ('probable', 'insignifiant'): 'acceptable',    ('probable', 'marginal'): 'indesirable',     ('probable', 'critique'): 'inacceptable',
    ('occasionnel', 'insignifiant'): 'acceptable', ('occasionnel', 'marginal'): 'indesirable',  ('occasionnel', 'critique'): 'inacceptable',
    ('rare', 'insignifiant'): 'negligeable',       ('rare', 'marginal'): 'acceptable',          ('rare', 'critique'): 'indesirable',
    ('improbable', 'insignifiant'): 'negligeable', ('improbable', 'marginal'): 'negligeable',   ('improbable', 'critique'): 'acceptable',
    ('invraisemblable', 'insignifiant'): 'negligeable', ('invraisemblable', 'marginal'): 'negligeable', ('invraisemblable', 'critique'): 'negligeable',
}

def calculer_niveau_risque(frequence, gravite):
    """Fréquence + Gravité (clés GRILLE_FREQUENCES / GRILLE_GRAVITES) → niveau (clé GRILLE_NIVEAUX)."""
    return GRILLE_MATRIX.get((frequence, gravite))

def _label_grille(cle, source):
    return dict(source).get(cle, cle or '—')

class AuditClient(db.Model):
    __tablename__ = 'audits_clients'
    id = db.Column(db.Integer, primary_key=True)
    reference = db.Column(db.String(20), unique=True)
    client_id = db.Column(db.Integer, db.ForeignKey('clients.id'), nullable=False)
    date_audit = db.Column(db.Date, nullable=False)
    technicien = db.Column(db.String(100))
    type_site = db.Column(db.String(100))
    batiment = db.Column(db.String(100))
    # §5.3 Diagnostic d'infestation
    checklist_json = db.Column(db.Text, default='{}')
    nuisibles_json = db.Column(db.Text, default='[]')
    causes_profondes = db.Column(db.Text)
    evaluation_prestations = db.Column(db.Text)
    niveau_risque = db.Column(db.String(20))
    risque_frequence = db.Column(db.String(30))   # clé GRILLE_FREQUENCES
    risque_gravite = db.Column(db.String(20))      # clé GRILLE_GRAVITES
    communication_client = db.Column(db.String(50))
    # §5.4 Analyse de la situation
    situation_site = db.Column(db.String(30))
    points_entree = db.Column(db.Text)
    facteurs_favorisants = db.Column(db.Text)
    observations = db.Column(db.Text)
    conformite_haccp = db.Column(db.String(20), default='na')
    non_conformites = db.Column(db.Text)
    # §5.5/5.6 Plan de gestion
    mesures_immediates = db.Column(db.Text)
    traitements_json = db.Column(db.Text, default='[]')
    mesures_json = db.Column(db.Text, default='[]')
    mesures_preventives = db.Column(db.Text)
    frequence = db.Column(db.String(50))
    prochaine_visite = db.Column(db.Date)
    recommandations = db.Column(db.Text)
    # Statut
    statut = db.Column(db.String(20), default='brouillon')
    date_finalisation = db.Column(db.DateTime)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    client = db.relationship('Client', backref='audits')

    @property
    def checklist(self):
        try: return json.loads(self.checklist_json or '{}')
        except: return {}

    @property
    def nuisibles(self):
        try: return json.loads(self.nuisibles_json or '[]')
        except: return []

    @property
    def traitements(self):
        try: return json.loads(self.traitements_json or '[]')
        except: return []

    @property
    def mesures(self):
        try: return json.loads(self.mesures_json or '[]')
        except: return []

    @property
    def statut_label(self):
        return {'brouillon': 'Brouillon', 'finalise': 'Finalisé'}.get(self.statut, self.statut)

    @property
    def statut_couleur(self):
        return {'brouillon': 'secondary', 'finalise': 'success'}.get(self.statut, 'secondary')

    @property
    def niveau_label(self):
        return GRILLE_NIVEAUX.get(self.niveau_risque or '', {}).get('label', '—')

    @property
    def niveau_hex(self):
        return GRILLE_NIVEAUX.get(self.niveau_risque or '', {}).get('hex', '#95a5a6')

    @property
    def niveau_couleur(self):
        # Conservé pour compatibilité (classes Bootstrap approximatives) — préférer niveau_hex.
        return {'negligeable': 'success', 'acceptable': 'warning', 'indesirable': 'warning', 'inacceptable': 'danger',
                'faible': 'success', 'moyen': 'warning', 'eleve': 'danger'}.get(self.niveau_risque or '', 'secondary')

    @property
    def risque_frequence_label(self):
        return _label_grille(self.risque_frequence, GRILLE_FREQUENCES)

    @property
    def risque_gravite_label(self):
        return _label_grille(self.risque_gravite, GRILLE_GRAVITES)

    @property
    def situation_site_label(self):
        return {
            'infestation_active':  'Infestation active détectée',
            'risque_significatif': 'Pas d\'infestation — risque significatif → Appâtage permanent préconisé',
            'risque_faible':       'Pas d\'infestation — risque faible → Surveillance régulière',
        }.get(self.situation_site or '', '')

    @property
    def communication_labels(self):
        labels = {'oral': 'Réalisée oralement', 'document': 'Document remis au client'}
        return [labels[v] for v in (self.communication_client or '').split(',') if v.strip() in labels]


class AmdecFiche(db.Model):
    """AMDEC / FMEA — analyse des modes de défaillance, de leurs effets et de leur criticité."""
    __tablename__ = 'amdec_fiches'
    id = db.Column(db.Integer, primary_key=True)
    reference = db.Column(db.String(20), unique=True)
    categorie = db.Column(db.String(20), default='metier')   # metier / technique
    client_id = db.Column(db.Integer, db.ForeignKey('clients.id'), nullable=True)
    audit_id = db.Column(db.Integer, db.ForeignKey('audits_clients.id'), nullable=True)
    bon_id = db.Column(db.Integer, db.ForeignKey('bons_intervention.id'), nullable=True)
    processus = db.Column(db.String(200))
    mode_defaillance = db.Column(db.Text, nullable=False)
    effet = db.Column(db.Text)
    cause = db.Column(db.Text)
    gravite = db.Column(db.Integer, default=1)         # 1-5
    frequence = db.Column(db.Integer, default=1)       # 1-5
    detectabilite = db.Column(db.Integer, default=1)   # 1-5
    actions_correctives = db.Column(db.Text)
    statut = db.Column(db.String(20), default='ouvert')  # ouvert / en_cours / cloture
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    client = db.relationship('Client', backref='amdec_fiches')
    audit = db.relationship('AuditClient', backref='amdec_fiches')
    bon = db.relationship('BonIntervention', backref='amdec_fiches')

    @property
    def criticite(self):
        return (self.gravite or 0) * (self.frequence or 0) * (self.detectabilite or 0)

    @property
    def niveau(self):
        c = self.criticite
        if c >= 60:  return ('Critique', 'danger')
        if c >= 30:  return ('Élevé',    'warning')
        if c >= 12:  return ('Modéré',   'info')
        return ('Faible', 'secondary')

    @property
    def categorie_label(self):
        return {'metier': 'Métier (nuisibles/HACCP)', 'technique': 'Technique (site)'}.get(self.categorie, self.categorie)

    @property
    def statut_label(self):
        return {'ouvert': 'Ouvert', 'en_cours': 'En cours', 'cloture': 'Clôturé'}.get(self.statut, self.statut)

    @property
    def statut_couleur(self):
        return {'ouvert': 'danger', 'en_cours': 'warning', 'cloture': 'success'}.get(self.statut, 'secondary')


class DocumentTechnique(db.Model):
    __tablename__ = 'documents_techniques'
    id              = db.Column(db.Integer, primary_key=True)
    nom             = db.Column(db.String(200), nullable=False)
    type_doc        = db.Column(db.String(10), default='ft')   # 'ft' | 'fds'
    type_prestation = db.Column(db.String(100))
    produit         = db.Column(db.String(100))
    description     = db.Column(db.Text)
    filename_orig   = db.Column(db.String(200))
    data            = db.Column(db.Text, nullable=False)        # base64
    mimetype        = db.Column(db.String(80), default='application/pdf')
    taille          = db.Column(db.Integer)
    created_at      = db.Column(db.DateTime, default=datetime.utcnow)

    @property
    def type_doc_label(self):
        return {'ft': 'Fiche Technique', 'fds': 'Fiche de Données Sécurité'}.get(self.type_doc or 'ft', self.type_doc)

    @property
    def type_doc_couleur(self):
        return {'ft': 'primary', 'fds': 'warning'}.get(self.type_doc or 'ft', 'secondary')

    @property
    def taille_str(self):
        if not self.taille: return ''
        if self.taille < 1024: return f"{self.taille} o"
        if self.taille < 1024*1024: return f"{self.taille//1024} Ko"
        return f"{round(self.taille/(1024*1024),1)} Mo"

    @property
    def icone(self):
        if self.mimetype and 'pdf' in self.mimetype: return 'bi-filetype-pdf'
        if self.mimetype and 'image' in self.mimetype: return 'bi-file-image'
        if self.mimetype and 'word' in self.mimetype: return 'bi-file-word'
        return 'bi-file-earmark'


class ClientDocument(db.Model):
    """Liaison many-to-many entre un client et ses documents FT/FDS."""
    __tablename__ = 'client_documents'
    id          = db.Column(db.Integer, primary_key=True)
    client_id   = db.Column(db.Integer, db.ForeignKey('clients.id'), nullable=False)
    document_id = db.Column(db.Integer, db.ForeignKey('documents_techniques.id'), nullable=False)
    created_at  = db.Column(db.DateTime, default=datetime.utcnow)
    client      = db.relationship('Client',           backref='doc_associations')
    document    = db.relationship('DocumentTechnique', backref='client_associations')
    __table_args__ = (db.UniqueConstraint('client_id', 'document_id'),)


class BonPhoto(db.Model):
    __tablename__ = 'bon_photos'
    id = db.Column(db.Integer, primary_key=True)
    bon_id = db.Column(db.Integer, db.ForeignKey('bons_intervention.id'), nullable=False)
    nom = db.Column(db.String(200), default='photo')
    data = db.Column(db.Text, nullable=False)   # image encodée en base64
    mimetype = db.Column(db.String(50), default='image/jpeg')
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    bon = db.relationship('BonIntervention', backref='photos')


class PhotoLinkedin(db.Model):
    """Sélection des photos de chantier pour les posts LinkedIn (Photothèque).
    Table séparée : créée automatiquement par db.create_all(), sans toucher à bon_photos."""
    __tablename__ = 'photos_linkedin'
    id = db.Column(db.Integer, primary_key=True)
    photo_id = db.Column(db.Integer, db.ForeignKey('bon_photos.id', ondelete='CASCADE'), unique=True, nullable=False)
    statut = db.Column(db.String(20), nullable=False, default='validee')   # validee | refusee | publiee
    note = db.Column(db.String(300))                                       # idée de post / légende
    updated_at = db.Column(db.DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)
    photo = db.relationship('BonPhoto', backref=db.backref('linkedin', uselist=False, cascade='all, delete-orphan'))


class PlanAppatage(db.Model):
    __tablename__ = 'plans_appatage'
    id = db.Column(db.Integer, primary_key=True)
    client_id = db.Column(db.Integer, db.ForeignKey('clients.id'), nullable=False)
    nom = db.Column(db.String(200), default='Plan')   # nom/étiquette
    notes = db.Column(db.Text)                         # remarques libres
    data = db.Column(db.Text, nullable=False)          # contenu encodé en base64
    mimetype = db.Column(db.String(80), default='image/jpeg')
    # 'plan' (plan d'appâtage) | 'conduite' (conduite à tenir) | 'certibiocide'
    categorie = db.Column(db.String(30), default='plan', nullable=False, server_default='plan')
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    client = db.relationship('Client', backref='plans_appatage')


class ContratClient(db.Model):
    __tablename__ = 'contrats_clients'
    id = db.Column(db.Integer, primary_key=True)
    client_id = db.Column(db.Integer, db.ForeignKey('clients.id'), nullable=False)
    type_prestation = db.Column(db.String(100), nullable=False)
    passages_annuels = db.Column(db.Integer, default=1)
    date_debut = db.Column(db.Date)
    date_fin = db.Column(db.Date)
    actif = db.Column(db.Boolean, default=True)
    notes = db.Column(db.Text)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    client = db.relationship('Client', backref='contrats')

    def passages_realises(self, annee=None):
        annee = annee or datetime.now().year
        return Intervention.query.filter(
            Intervention.client_id == self.client_id,
            Intervention.type_intervention.ilike(f'%{self.type_prestation}%'),
            db.func.extract('year', Intervention.date_planifiee) == annee,
            Intervention.statut == 'terminee'
        ).count()

    def passages_restants(self, annee=None):
        return max(0, self.passages_annuels - self.passages_realises(annee))

    def pct_realises(self, annee=None):
        if not self.passages_annuels: return 0
        return min(100, int(self.passages_realises(annee) * 100 / self.passages_annuels))


class PatrimoineLogement(db.Model):
    """Un logement/bâtiment du patrimoine d'un client bailleur (ex: AMSOM Habitat).
    Alimenté par import CSV — voir scripts/import_patrimoine.py"""
    __tablename__ = 'patrimoine_logements'
    id = db.Column(db.Integer, primary_key=True)
    client_id = db.Column(db.Integer, db.ForeignKey('clients.id'), nullable=False)
    secteur = db.Column(db.String(100))
    programme = db.Column(db.String(50))
    tranche = db.Column(db.String(50))
    code_batiment = db.Column(db.String(50))
    batiment = db.Column(db.String(150))
    code_escalier = db.Column(db.String(20))
    numero_voirie = db.Column(db.String(20))
    voirie = db.Column(db.String(200))
    module = db.Column(db.String(50))
    numero_logement = db.Column(db.String(50))
    etage = db.Column(db.String(10))
    commune = db.Column(db.String(100))
    type_logement = db.Column(db.String(20))
    nature_batiment = db.Column(db.String(50))
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    client = db.relationship('Client', backref='patrimoine_logements')

    @property
    def adresse_complete(self):
        parts = [p for p in [self.numero_voirie, self.voirie, self.commune] if p]
        return ' '.join(parts)

    @property
    def libelle(self):
        return f"{self.batiment or ''} — Log. {self.numero_logement or '?'} (ét. {self.etage or '?'}) — {self.commune or ''}".strip(' —')

    @property
    def batiment_est_adresse(self):
        """Heuristique : le champ Bâtiment répète en fait l'adresse (numéro
        de voirie identique en tête) plutôt qu'un nom de bâtiment court —
        certains secteurs d'AMSOM saisissent l'adresse complète ici."""
        if not self.batiment or not self.numero_voirie:
            return False
        return self.batiment.strip().upper().startswith(self.numero_voirie.strip().upper())


# ─── DEMANDES CLIENTS (fiche de contact — CEPA / NF EN 16636 § 5.1) ─────────
DEMANDE_MODES = [('telephone', 'Téléphone'), ('email', 'E-mail'), ('internet', 'Site internet / formulaire'),
                 ('visite', 'Visite / sur place'), ('recommandation', 'Recommandation'), ('autre', 'Autre')]
DEMANDE_TYPES_CLIENT = [('particulier', 'Particulier'), ('bailleur', 'Bailleur / syndic / copropriété'),
                        ('restauration', 'Restauration / métiers de bouche'), ('agro', 'Industrie agroalimentaire'),
                        ('public', 'Collectivité / établissement public'), ('sante', 'Santé / EHPAD'),
                        ('enseignement', 'Enseignement / petite enfance'), ('industrie', 'Industrie / logistique'),
                        ('commerce', 'Commerce / bureaux'), ('autre', 'Autre')]
DEMANDE_CONTRATS = [('ponctuel', 'Intervention ponctuelle'), ('annuel', 'Contrat annuel'),
                    ('a_definir', 'À définir après diagnostic')]
DEMANDE_URGENCES = [('normale', 'Normale'), ('rapide', 'Sous 48 h'), ('urgente', 'Urgente (jour même)')]
DEMANDE_STATUTS = [('a_traiter', 'À traiter', 'warning'), ('audit', 'Diagnostic programmé / fait', 'info'),
                   ('intervention', 'Intervention programmée', 'primary'), ('devis', 'Devis envoyé', 'secondary'),
                   ('sans_suite', 'Sans suite', 'dark')]
DEMANDE_NIVEAUX = [('', '—'), ('faible', 'Faible'), ('moyen', 'Moyen'), ('eleve', 'Élevé'), ('critique', 'Critique')]
# Type de site proposé dans l'audit à partir du type de client de la demande
_DEMANDE_TYPE_SITE = {'particulier': 'Habitation', 'bailleur': 'Habitat collectif', 'restauration': 'Restaurant',
                      'agro': 'Industrie agroalimentaire', 'public': 'Établissement public', 'sante': 'EHPAD / santé',
                      'enseignement': 'Établissement scolaire', 'industrie': 'Entrepôt / industrie',
                      'commerce': 'Commerce'}


class DemandeClient(db.Model):
    """Fiche de contact : trace de la demande initiale du client avant toute
    intervention (exigence 5.1 de la NF EN 16636 / référentiel CEPA)."""
    __tablename__ = 'demandes_clients'
    id = db.Column(db.Integer, primary_key=True)
    reference = db.Column(db.String(20), unique=True)
    date_contact = db.Column(db.DateTime, default=datetime.now)
    mode_contact = db.Column(db.String(20), default='telephone')
    recu_par = db.Column(db.String(100))
    client_id = db.Column(db.Integer, db.ForeignKey('clients.id'), index=True)
    # Coordonnées du demandeur (prospect, ou copie de la fiche client)
    contact_nom = db.Column(db.String(150))
    contact_fonction = db.Column(db.String(100))
    societe = db.Column(db.String(150))
    telephone = db.Column(db.String(30))
    email = db.Column(db.String(120))
    adresse = db.Column(db.Text)
    code_postal = db.Column(db.String(10))
    ville = db.Column(db.String(100))
    adresse_site = db.Column(db.Text)            # lieu(x) d'intervention si différent
    # Contexte du site
    type_client = db.Column(db.String(30))
    activite = db.Column(db.String(150))
    exigences = db.Column(db.Text)               # HACCP, cahier des charges, audits clients…
    nuisibles_json = db.Column(db.Text, default='[]')  # [{type, niveau, zones}]
    description = db.Column(db.Text)             # demande exprimée par le client
    specificites_site = db.Column(db.Text)       # accès, horaires, animaux, enfants, denrées…
    risques = db.Column(db.Text)                 # risques pour le client, les tiers, l'environnement
    contrat_envisage = db.Column(db.String(20), default='a_definir')
    urgence = db.Column(db.String(20), default='normale')
    # Suite donnée
    statut = db.Column(db.String(20), default='a_traiter')
    audit_id = db.Column(db.Integer, db.ForeignKey('audits_clients.id'))
    intervention_id = db.Column(db.Integer, db.ForeignKey('interventions.id'))
    commentaires = db.Column(db.Text)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    client = db.relationship('Client', backref=db.backref('demandes', lazy=True))
    audit = db.relationship('AuditClient')
    intervention = db.relationship('Intervention')

    @property
    def nuisibles(self):
        try:
            v = json.loads(self.nuisibles_json or '[]')
            return v if isinstance(v, list) else []
        except (ValueError, TypeError):
            return []

    @property
    def nuisibles_libelles(self):
        lib = dict(NUISIBLES_TYPES)
        return [lib.get(n.get('type'), n.get('type')) for n in self.nuisibles]

    @property
    def demandeur(self):
        if self.client:
            return self.client.nom_affichage
        return self.societe or self.contact_nom or '—'

    @property
    def adresse_complete(self):
        cp_ville = ' '.join(p for p in [self.code_postal, self.ville] if p)
        return ', '.join(p for p in [(self.adresse or '').strip(), cp_ville] if p)

    @property
    def adresse_intervention(self):
        return (self.adresse_site or '').strip() or self.adresse_complete

    def _lib(self, liste, val):
        return dict((x[0], x[1]) for x in liste).get(val, val or '—')

    @property
    def mode_label(self): return self._lib(DEMANDE_MODES, self.mode_contact)
    @property
    def type_client_label(self): return self._lib(DEMANDE_TYPES_CLIENT, self.type_client)
    @property
    def contrat_label(self): return self._lib(DEMANDE_CONTRATS, self.contrat_envisage)
    @property
    def urgence_label(self): return self._lib(DEMANDE_URGENCES, self.urgence)
    @property
    def statut_label(self): return self._lib(DEMANDE_STATUTS, self.statut)
    @property
    def statut_couleur(self):
        return next((s[2] for s in DEMANDE_STATUTS if s[0] == self.statut), 'secondary')


# ─── PROPOSITION TECHNIQUE (CEPA / NF EN 16636 § 5.7) ───────────────────────
# Informations remises au client sur chaque nuisible (points c et e du § 5.7)
NUISIBLES_INFOS = {
    'rongeurs': ("Rats et souris : rongeurs commensaux qui se reproduisent très vite (une femelle peut avoir plusieurs "
                 "portées par an) et s'installent près de la nourriture, de l'eau et des abris (caves, faux plafonds, gaines).",
                 "Contamination des denrées et des surfaces par l'urine et les déjections, transmission de maladies "
                 "(leptospirose, salmonellose), dégâts sur les câbles, isolants et canalisations (risque d'incendie)."),
    'blattes': ("Blattes (cafards) : insectes nocturnes qui se cachent dans les zones chaudes et humides (cuisines, "
                "moteurs d'appareils, gaines) ; une infestation visible de jour indique une population importante.",
                "Contamination des denrées et des ustensiles, transport de bactéries, allergies et asthme ; "
                "non-conformité en restauration et en industrie alimentaire."),
    'mouches': ("Mouches et moucherons : se développent dans les matières organiques en décomposition (déchets, siphons, "
                "zones humides) ; cycle court, surtout par temps chaud.",
                "Contamination des aliments et des surfaces, gêne pour le public et le personnel."),
    'moustiques': ("Moustiques : larves dans les eaux stagnantes (soucoupes, gouttières, regards) ; le moustique tigre "
                   "pique le jour.", "Nuisance par piqûres ; certaines espèces peuvent transmettre des virus."),
    'punaises': ("Punaises de lit : insectes hématophages qui vivent dans la literie, les meubles et les plinthes ; "
                 "elles se propagent par les bagages, les meubles et les vêtements.",
                 "Piqûres, réactions cutanées, troubles du sommeil et stress ; propagation aux logements voisins."),
    'fourmis': ("Fourmis : colonies organisées autour d'un ou plusieurs nids, souvent à l'extérieur, qui exploitent "
                "les sources de sucre et de protéines.", "Contamination des denrées, gêne ; certaines espèces abîment les matériaux."),
    'guepes': ("Guêpes et frelons (dont le frelon asiatique) : nids aériens ou enterrés, actifs du printemps à l'automne ; "
               "les colonies deviennent agressives près du nid.",
               "Piqûres, réactions allergiques graves possibles ; danger accru en hauteur et près des lieux de passage ; "
               "le frelon asiatique s'attaque aussi aux ruchers."),
    'abeilles': ("Abeilles : insectes pollinisateurs utiles ; un essaim est en général récupérable par un apiculteur.",
                 "Piqûres en cas de dérangement de l'essaim."),
    'pigeons': ("Pigeons et oiseaux : s'installent sur les rebords, toitures et cavités ; fientes acides et nids.",
                "Salissures et dégradation des façades, obstruction des gouttières, risques sanitaires liés aux fientes "
                "et aux parasites (acariens, punaises)."),
    'taupes': ("Taupes : galeries souterraines et taupinières dans les pelouses et terrains.",
               "Dégâts sur les pelouses, les terrains de sport et les cultures."),
    'autres': ("Autres nuisibles : voir le diagnostic.", "Voir le diagnostic."),
}

PROPOSITION_STATUTS = [('brouillon', 'Brouillon', 'secondary'), ('envoyee', 'Envoyée au client', 'info'),
                       ('signee', 'Signée', 'success'), ('refusee', 'Refusée', 'dark')]


def _maintenant_fr():
    """Heure de Paris (le serveur tourne en UTC)."""
    try:
        from zoneinfo import ZoneInfo
        return datetime.now(ZoneInfo('Europe/Paris')).replace(tzinfo=None)
    except Exception:
        return datetime.utcnow()


class PropositionTechnique(db.Model):
    """Proposition formelle au client (§ 5.7), générée depuis un audit et
    jointe au devis Isanet ; signée sur papier ou sur l'écran."""
    __tablename__ = 'propositions_techniques'
    id = db.Column(db.Integer, primary_key=True)
    reference = db.Column(db.String(20), unique=True)
    audit_id = db.Column(db.Integer, db.ForeignKey('audits_clients.id'), nullable=False, index=True)
    client_id = db.Column(db.Integer, db.ForeignKey('clients.id'), nullable=False, index=True)
    date_proposition = db.Column(db.Date, default=lambda: _maintenant_fr().date())
    site = db.Column(db.Text)                      # site à traiter
    type_contrat = db.Column(db.String(20), default='annuel')   # ponctuel / annuel
    duree = db.Column(db.String(100))              # durée du contrat / nombre de passages
    devis_numero = db.Column(db.String(50))        # devis Isanet joint
    devis_montant_ht = db.Column(db.Numeric(10, 2))
    strategie = db.Column(db.Text)                 # g
    prevention_client = db.Column(db.Text)         # h
    assistance_exterieure = db.Column(db.Text)     # i
    risques_traitement = db.Column(db.Text)        # j
    autres_infos = db.Column(db.Text)              # k
    statut = db.Column(db.String(20), default='brouillon')
    signataire_nom = db.Column(db.String(150))
    signature_image = db.Column(db.Text)           # base64 PNG (signature sur écran)
    date_signature = db.Column(db.DateTime)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    audit = db.relationship('AuditClient', backref=db.backref('propositions', lazy=True,
                                                               order_by='PropositionTechnique.id'))
    client = db.relationship('Client')

    @property
    def statut_label(self):
        return next((s[1] for s in PROPOSITION_STATUTS if s[0] == self.statut), self.statut)

    @property
    def statut_couleur(self):
        return next((s[2] for s in PROPOSITION_STATUTS if s[0] == self.statut), 'secondary')

    @property
    def type_contrat_label(self):
        return {'ponctuel': 'Intervention ponctuelle', 'annuel': 'Contrat annuel'}.get(self.type_contrat, self.type_contrat or '—')

    @property
    def montant_fr(self):
        if self.devis_montant_ht is None:
            return ''
        return f"{self.devis_montant_ht:,.2f}".replace(',', ' ').replace('.', ',') + ' € HT'

# ─── HELPERS ──────────────────────────────────────────────────────────────────

# Noms français des jours et mois (indépendant de la locale système)
_JOURS_FR  = ['Lundi','Mardi','Mercredi','Jeudi','Vendredi','Samedi','Dimanche']
_MOIS_FR   = ['janvier','février','mars','avril','mai','juin',
               'juillet','août','septembre','octobre','novembre','décembre']

@app.template_filter('date_fr')
def date_fr_filter(dt, fmt='%d/%m/%Y'):
    """Formate une date en remplaçant %A/%a (jour) et %B/%b (mois) par leur équivalent français."""
    if not dt:
        return ''
    fmt = fmt.replace('%A', _JOURS_FR[dt.weekday()])
    fmt = fmt.replace('%a', _JOURS_FR[dt.weekday()][:3])
    fmt = fmt.replace('%B', _MOIS_FR[dt.month - 1])
    fmt = fmt.replace('%b', _MOIS_FR[dt.month - 1][:3])
    return dt.strftime(fmt)

@login_manager.user_loader
def load_user(uid): return User.query.get(int(uid))

@app.context_processor
def inject_notes_rapides_count():
    """Nombre de notes rapides pas encore transformées en intervention —
    affiché en badge dans le menu pour ne pas en oublier une."""
    try:
        n = NoteRapide.query.filter_by(statut='nouvelle').count()
    except Exception:
        n = 0
    try:
        d = DemandeClient.query.filter_by(statut='a_traiter').count() if current_user.is_authenticated else 0
    except Exception:
        db.session.rollback()
        d = 0
    return dict(notes_rapides_a_traiter=n, demandes_a_traiter=d)

def get_param(cle, defaut=''):
    # Priorité : variable d'environnement > base de données (mise en cache le
    # temps de la requête, pour éviter de répéter la même requête SQL des
    # dizaines de fois lors d'une génération PDF groupée sur plusieurs bons)
    # > valeur par défaut.
    env_key = 'APP_' + cle.upper()
    env_val = os.environ.get(env_key)
    if env_val:
        return env_val
    cache = getattr(g, '_param_cache', None)
    if cache is None:
        cache = {}
        g._param_cache = cache
    if cle not in cache:
        p = Parametre.query.filter_by(cle=cle).first()
        cache[cle] = p.valeur if p else None
    val = cache[cle]
    return val if val is not None else defaut

def set_param(cle, valeur):
    p = Parametre.query.filter_by(cle=cle).first()
    if p: p.valeur = valeur
    else: db.session.add(Parametre(cle=cle, valeur=valeur))
    db.session.commit()

def next_ref(model, prefix, pad=5):
    last = model.query.order_by(model.id.desc()).first()
    return f"{prefix}{((last.id if last else 0) + 1):0{pad}d}"

def next_bon_num():
    last = BonIntervention.query.order_by(BonIntervention.id.desc()).first()
    n = (last.id if last else 0) + 1
    return f"BI{datetime.now().year}{n:04d}"

def next_audit_ref():
    last = AuditClient.query.order_by(AuditClient.id.desc()).first()
    n = (last.id if last else 0) + 1
    return f"AUD{datetime.now().year}{n:04d}"

def _parse_audit_form(form):
    """Extrait et structure les données du formulaire d'audit (§5.3–5.6)."""
    # ── Nuisibles (§5.3 + §5.4) ──
    nuisibles = []
    for key, label in NUISIBLES_TYPES:
        if form.get(f'nuis_{key}_present'):
            nuisibles.append({
                'type':         key,
                'label':        label,
                'niveau':       form.get(f'nuis_{key}_niveau', 'faible'),
                'zones':        form.get(f'nuis_{key}_zones',       '').strip(),
                'preuves':      form.get(f'nuis_{key}_preuves',     '').strip(),
                'facteurs':     form.get(f'nuis_{key}_facteurs',    '').strip(),
                'actions_prec': form.get(f'nuis_{key}_actions_prec','').strip(),
            })
    # ── Traitements préconisés ──
    traitements = []
    for t, z, f2, p in zip(
        form.getlist('tr_type[]'), form.getlist('tr_zones[]'),
        form.getlist('tr_frequence[]'), form.getlist('tr_produit[]')
    ):
        if t.strip():
            traitements.append({'type': t.strip(), 'zones': z.strip(),
                                 'frequence': f2.strip(), 'produit': p.strip()})
    # ── Mesures préventives PCO / CLIENT ──
    mesures = []
    mp_mesures = form.getlist('mp_mesure[]')
    mp_pcos    = form.getlist('mp_pco[]')
    mp_clients = form.getlist('mp_client[]')
    for m, pco, cli in zip(mp_mesures, mp_pcos, mp_clients):
        if m.strip():
            mesures.append({'mesure': m.strip(), 'pco': pco == '1', 'client': cli == '1'})
    # ── Checklist §5.3 ──
    checklist = {
        'especes_identifiees':    bool(form.get('ck_especes')),
        'localisation_niveau':    bool(form.get('ck_localisation')),
        'facteurs_favorisants':   bool(form.get('ck_facteurs')),
        'mesures_preventives':    bool(form.get('ck_preventives')),
        'causes_profondes':       bool(form.get('ck_causes')),
        'evaluation_prestations': bool(form.get('ck_evaluation')),
    }
    # ── Dates ──
    try:
        date_audit = datetime.strptime(form.get('date_audit', ''), '%Y-%m-%d').date()
    except ValueError:
        date_audit = datetime.now().date()
    prochaine_str = form.get('prochaine_visite', '').strip()
    try:
        prochaine_visite = datetime.strptime(prochaine_str, '%Y-%m-%d').date() if prochaine_str else None
    except ValueError:
        prochaine_visite = None
    return dict(
        date_audit=date_audit,
        technicien=form.get('technicien', '').strip(),
        type_site=form.get('type_site', '').strip(),
        batiment=form.get('batiment', '').strip(),
        checklist_json=json.dumps(checklist, ensure_ascii=False),
        nuisibles_json=json.dumps(nuisibles, ensure_ascii=False),
        causes_profondes=form.get('causes_profondes', '').strip(),
        evaluation_prestations=form.get('evaluation_prestations', '').strip(),
        niveau_risque=form.get('niveau_risque', '').strip(),
        risque_frequence=form.get('risque_frequence', '').strip() or None,
        risque_gravite=form.get('risque_gravite', '').strip() or None,
        communication_client=','.join(v for v in form.getlist('communication_client') if v),
        situation_site=form.get('situation_site', '').strip(),
        points_entree=form.get('points_entree', '').strip(),
        facteurs_favorisants=form.get('facteurs_favorisants', '').strip(),
        observations=form.get('observations', '').strip(),
        conformite_haccp=form.get('conformite_haccp', 'na'),
        non_conformites=form.get('non_conformites', '').strip(),
        mesures_immediates=form.get('mesures_immediates', '').strip(),
        traitements_json=json.dumps(traitements, ensure_ascii=False),
        mesures_json=json.dumps(mesures, ensure_ascii=False),
        frequence=form.get('frequence', '').strip(),
        prochaine_visite=prochaine_visite,
        recommandations=form.get('recommandations', '').strip(),
    )

TAILLE_MAX_PHOTO = 1600  # px, plus grand côté — largement suffisant pour le PDF (8 cm) et le portail

def _corriger_orientation(image_bytes):
    """Lit les données EXIF d'une photo mobile, la remet dans le bon sens et la
    redimensionne si besoin avant stockage (les photos de téléphone arrivent
    souvent à 3000-4000 px de large, très au-delà de ce qui est jamais affiché
    — un bon d'intervention n'en a pas besoin, et ça alourdit la base pour rien).
    Retourne les bytes corrigés (JPEG), ou les bytes originaux si Pillow absent."""
    if not PILLOW_OK:
        return image_bytes
    try:
        img = PILImage.open(io.BytesIO(image_bytes))
        # Cherche le tag EXIF d'orientation
        exif = img._getexif() if hasattr(img, '_getexif') else None
        if exif:
            orient_tag = next(
                (k for k, v in ExifTags.TAGS.items() if v == 'Orientation'), None
            )
            orientation = exif.get(orient_tag) if orient_tag else None
            # Rotation selon la valeur EXIF
            rotations = {
                3: 180,
                6: 270,
                8: 90,
            }
            flips = {
                2: (True, False),
                4: (False, True),
                5: (True, 90),
                7: (True, 270),
            }
            if orientation in rotations:
                img = img.rotate(rotations[orientation], expand=True)
            elif orientation in flips:
                h, angle = flips[orientation] if isinstance(flips[orientation][1], int) else (flips[orientation][0], 0)
                if flips[orientation][0]:
                    img = img.transpose(PILImage.FLIP_LEFT_RIGHT)
                if angle:
                    img = img.rotate(angle, expand=True)
        # Convertit en RGB si nécessaire (ex : PNG RGBA → JPEG)
        if img.mode in ('RGBA', 'P', 'LA'):
            img = img.convert('RGB')
        # Redimensionne si la photo dépasse largement ce qui sera jamais affiché
        # (garde le ratio, ne touche pas aux photos déjà petites)
        if max(img.size) > TAILLE_MAX_PHOTO:
            img.thumbnail((TAILLE_MAX_PHOTO, TAILLE_MAX_PHOTO), PILImage.LANCZOS)
        # Ré-encode en JPEG en supprimant l'EXIF pour éviter double rotation
        out = io.BytesIO()
        img.save(out, format='JPEG', quality=82, optimize=True, exif=b'')
        return out.getvalue()
    except Exception:
        return image_bytes


def _compresser_photos_existantes_async():
    """Recompresse en arrière-plan toutes les photos déjà enregistrées en base
    (celles envoyées avant l'activation du redimensionnement automatique à
    l'upload). Traite par petits lots pour ne jamais garder beaucoup de photos
    non compressées en mémoire en même temps (photos d'origine potentiellement
    volumineuses), et ne remplace une photo que si le gain est réel — sûr à
    relancer plusieurs fois, les photos déjà compressées sont simplement
    ignorées au passage suivant."""
    with app.app_context():
        LOT = 15
        dernier_id = 0
        total = modifiees = erreurs = 0
        octets_avant = octets_apres = 0
        try:
            while True:
                lot = (BonPhoto.query.filter(BonPhoto.id > dernier_id)
                       .order_by(BonPhoto.id).limit(LOT).all())
                if not lot:
                    break
                for photo in lot:
                    dernier_id = photo.id
                    total += 1
                    try:
                        raw = base64.b64decode(photo.data)
                        taille_avant = len(raw)
                        out = _corriger_orientation(raw)
                        taille_apres = len(out)
                        # Ne réécrit que si le gain est net (évite de ré-encoder
                        # inutilement une photo déjà petite ou déjà compressée)
                        if taille_apres < taille_avant * 0.9:
                            photo.data = base64.b64encode(out).decode('utf-8')
                            photo.mimetype = 'image/jpeg'
                            modifiees += 1
                            octets_avant += taille_avant
                            octets_apres += taille_apres
                    except Exception:
                        erreurs += 1
                db.session.commit()
        except Exception:
            db.session.rollback()

        gain_mo = (octets_avant - octets_apres) / (1024 * 1024)
        set_param('photos_compression_retro_derniere', datetime.utcnow().isoformat())
        ligne_erreurs = (f"<p style=\"color:#e67e22\">{erreurs} photo(s) n'ont pas pu être traitées "
                         f"(fichier corrompu ou illisible) — laissées inchangées.</p>") if erreurs else ''
        envoyer_email_admin(
            "✅ Compression des photos existantes terminée",
            f"""<div style="font-family:Arial,sans-serif;max-width:560px;margin:auto">
                  <p>{modifiees} photo(s) compressée(s) sur {total} passée(s) en revue.</p>
                  <p>Espace gagné en base de données : environ <strong>{gain_mo:.1f} Mo</strong>.</p>
                  {ligne_erreurs}
                </div>""")


def _sig_to_image(b64_data, max_w=7*cm, max_h=3*cm):
    """Convertit une signature base64 (data URL ou raw) en objet RLImage, ou '' si invalide."""
    if not b64_data:
        return ''
    try:
        data = b64_data
        if ',' in data:
            data = data.split(',', 1)[1]
        raw = base64.b64decode(data)
        buf = io.BytesIO(raw)
        img = RLImage(buf, width=max_w, height=max_h, kind='proportional')
        return img
    except Exception:
        return ''

def _pdf_bloc_grille_risque(styles, frequence, gravite, niveau):
    """Retourne les flowables ReportLab affichant la grille AMDEC Fréquence x
    Gravité complète, avec la cellule correspondant au risque évalué mise en
    évidence (bordure épaisse). Retourne [] si aucune notation n'a été saisie."""
    if not frequence or not gravite:
        return []
    s_h2 = ParagraphStyle('gh2', parent=styles['Normal'], fontSize=9, fontName='Helvetica-Bold', spaceAfter=3, spaceBefore=6)
    s_cell = ParagraphStyle('gc', parent=styles['Normal'], fontSize=7.5, alignment=TA_CENTER)
    s_cell_b = ParagraphStyle('gcb', parent=styles['Normal'], fontSize=7.5, alignment=TA_CENTER, fontName='Helvetica-Bold')

    freq_keys = [k for k, _ in GRILLE_FREQUENCES]
    grav_keys = [k for k, _ in GRILLE_GRAVITES]

    header = [Paragraph('<b>Fréquence \\ Gravité</b>', s_cell_b)] + \
             [Paragraph(f"<b>{l}</b>", s_cell_b) for _, l in GRILLE_GRAVITES]
    data = [header]
    row_idx_select = col_idx_select = None
    for ri, (fk, fl) in enumerate(GRILLE_FREQUENCES, start=1):
        row = [Paragraph(fl, s_cell_b)]
        for ci, (gk, gl) in enumerate(GRILLE_GRAVITES, start=1):
            niv = GRILLE_MATRIX.get((fk, gk))
            label = GRILLE_NIVEAUX.get(niv, {}).get('label', '')
            is_selected = (fk == frequence and gk == gravite)
            if is_selected:
                row_idx_select, col_idx_select = ri, ci
                row.append(Paragraph(f"<b>{label}</b>", s_cell_b))
            else:
                row.append(Paragraph(label, s_cell))
        data.append(row)

    t = Table(data, colWidths=[3.3*cm] + [3.5*cm]*3)
    style_cmds = [
        ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor('#1e293b')),
        ('TEXTCOLOR', (0, 0), (-1, 0), colors.white),
        ('BACKGROUND', (0, 1), (0, -1), colors.HexColor('#f0f6fa')),
        ('GRID', (0, 0), (-1, -1), 0.4, colors.grey),
        ('VALIGN', (0, 0), (-1, -1), 'MIDDLE'),
        ('PADDING', (0, 0), (-1, -1), 5),
    ]
    for ri, (fk, _) in enumerate(GRILLE_FREQUENCES, start=1):
        for ci, (gk, _) in enumerate(GRILLE_GRAVITES, start=1):
            niv = GRILLE_MATRIX.get((fk, gk))
            hexcol = GRILLE_NIVEAUX.get(niv, {}).get('hex', '#ffffff')
            style_cmds.append(('BACKGROUND', (ci, ri), (ci, ri), colors.HexColor(hexcol)))
    if row_idx_select is not None:
        style_cmds.append(('BOX', (col_idx_select, row_idx_select), (col_idx_select, row_idx_select), 2.2, colors.HexColor('#000000')))
    t.setStyle(TableStyle(style_cmds))

    niv_info = GRILLE_NIVEAUX.get(niveau or '', {})
    resultat = Paragraph(
        f"Risque évalué : <b><font color='{niv_info.get('hex', '#000')}'>{niv_info.get('label', '—')}</font></b> "
        f"(Fréquence : {_label_grille(frequence, GRILLE_FREQUENCES)} — Gravité : {_label_grille(gravite, GRILLE_GRAVITES)})",
        ParagraphStyle('gres', parent=styles['Normal'], fontSize=8.5, spaceBefore=4))

    return [Paragraph("NIVEAU DE RISQUE GLOBAL — GRILLE AMDEC", s_h2), t, resultat, Spacer(1, 0.4*cm)]

def _txt_client(v):
    """Nettoie une valeur de champ client pour l'affichage (PDF, etc.) :
    ne renvoie jamais None ni la chaîne littérale 'None' — certaines fiches
    (ex : import de patrimoine) ont pu enregistrer 'None' comme texte au lieu
    de laisser le champ vide."""
    if v is None:
        return ''
    s = str(v).strip()
    return '' if s.lower() == 'none' else s

def generer_pdf(bon, inclure_photos=True, inclure_logos=True):
    if not PDF_OK:
        raise RuntimeError("ReportLab non installé.")
    buf = io.BytesIO()
    doc = SimpleDocTemplate(buf, pagesize=A4,
                            rightMargin=2*cm, leftMargin=2*cm,
                            topMargin=2*cm, bottomMargin=2*cm)
    styles = getSampleStyleSheet()
    s_titre = ParagraphStyle('t', parent=styles['Title'], fontSize=15,
                             alignment=TA_CENTER, spaceAfter=6)
    s_h = ParagraphStyle('h', parent=styles['Normal'], fontSize=10,
                         fontName='Helvetica-Bold', spaceAfter=4)
    s_n = ParagraphStyle('n', parent=styles['Normal'], fontSize=9, spaceAfter=3)
    s_sm = ParagraphStyle('sm', parent=styles['Normal'], fontSize=8,
                          alignment=TA_CENTER, textColor=colors.grey)

    soc = get_param('societe', 'Ma Société')
    inter = bon.intervention
    cli = inter.client
    elems = []

    # ── En-tête : logo HPS à gauche, infos société à droite (+ logo AMSOM en haut à droite si client AMSOM Habitat) ──
    static_dir = os.path.join(os.path.dirname(__file__), 'static')
    logo_hps_path = os.path.join(static_dir, 'logo.png')
    logo_amsom_path = os.path.join(static_dir, 'logo_amsom.png')
    show_amsom = _est_client_amsom(cli) and os.path.exists(logo_amsom_path)

    s_soc_name = ParagraphStyle('sn', parent=styles['Normal'], fontSize=13,
                                fontName='Helvetica-Bold', alignment=TA_RIGHT)
    s_soc_info = ParagraphStyle('si', parent=styles['Normal'], fontSize=8,
                                alignment=TA_RIGHT, spaceAfter=2)

    info_soc = '\n'.join(filter(None, [
        get_param('adresse'),
        get_param('telephone'),
        get_param('email'),
        f"SIRET : {get_param('siret')}" if get_param('siret') else None,
    ]))

    # Pour les clients AMSOM Habitat, seuls les logos apparaissent en en-tête —
    # les coordonnées de la société (adresse, téléphone, SIRET...) ne doivent
    # pas figurer sur les documents qui leur sont destinés.
    if inclure_logos and os.path.exists(logo_hps_path):
        try:
            logo_hps = RLImage(logo_hps_path, width=4.5*cm, height=2*cm, kind='proportional')
            if show_amsom:
                logo_amsom = RLImage(logo_amsom_path, width=3*cm, height=1.4*cm, kind='proportional')
                header_data = [[logo_hps, '', logo_amsom]]
                header_table = Table(header_data, colWidths=[6*cm, 8.5*cm, 3*cm])
            else:
                info_cell = Paragraph(f"<b>{soc}</b><br/><font size='8'>{info_soc.replace(chr(10), '<br/>')}</font>",
                                      ParagraphStyle('sh', parent=styles['Normal'], fontSize=9, alignment=TA_RIGHT))
                header_data = [[logo_hps, info_cell]]
                header_table = Table(header_data, colWidths=[6*cm, 11.5*cm])
            header_table.setStyle(TableStyle([
                ('VALIGN', (0, 0), (-1, -1), 'MIDDLE'),
                ('LINEBELOW', (0, 0), (-1, 0), 1, colors.HexColor('#1aabe3')),
                ('BOTTOMPADDING', (0, 0), (-1, 0), 8),
            ]))
            elems.append(header_table)
        except Exception:
            elems.append(Paragraph(soc, s_titre))
            if info_soc and not show_amsom:
                elems.append(Paragraph(info_soc.replace('\n', ' | '), ParagraphStyle(
                    'si_fb', parent=styles['Normal'], fontSize=8, alignment=TA_CENTER, spaceAfter=4)))
    else:
        elems.append(Paragraph(soc, s_titre))
        if info_soc and not show_amsom:
            elems.append(Paragraph(info_soc.replace('\n', ' | '), ParagraphStyle(
                'si_fb2', parent=styles['Normal'], fontSize=8, alignment=TA_CENTER, spaceAfter=4)))

    elems.append(Spacer(1, 0.4*cm))
    elems.append(Paragraph(f"BON D'INTERVENTION N° {bon.numero}", s_titre))
    elems.append(Spacer(1, 0.4*cm))

    data_h = [
        ['INTERVENTION', '', '', 'CLIENT', ''],
        ['Réf.', inter.reference, '', 'Nom', cli.nom_affichage],
        ['Date', inter.date_planifiee.strftime('%d/%m/%Y %H:%M'), '',
         'Email', _txt_client(cli.email)],
        ['Type', inter.type_intervention or '', '', 'Tél', _txt_client(cli.telephone)],
        ['Tech.', inter.technicien or '', '',
         'Adresse', _adresse_client(cli)],
        ['Statut', inter.statut_label, '', '', ''],
    ]
    t = Table(data_h, colWidths=[2*cm, 6*cm, 0.3*cm, 2.5*cm, 6.7*cm])
    t.setStyle(TableStyle([
        ('SPAN', (0, 0), (1, 0)), ('SPAN', (3, 0), (4, 0)),
        ('BACKGROUND', (0, 0), (1, 0), colors.HexColor('#2c3e50')),
        ('BACKGROUND', (3, 0), (4, 0), colors.HexColor('#2c3e50')),
        ('TEXTCOLOR', (0, 0), (4, 0), colors.white),
        ('FONTNAME', (0, 0), (4, 0), 'Helvetica-Bold'),
        ('FONTNAME', (0, 1), (0, -1), 'Helvetica-Bold'),
        ('FONTNAME', (3, 1), (3, -1), 'Helvetica-Bold'),
        ('FONTSIZE', (0, 0), (-1, -1), 9),
        ('GRID', (0, 0), (1, -1), 0.4, colors.grey),
        ('GRID', (3, 0), (4, -1), 0.4, colors.grey),
        ('VALIGN', (0, 0), (-1, -1), 'MIDDLE'),
        ('PADDING', (0, 0), (-1, -1), 4),
        ('ROWBACKGROUNDS', (0, 1), (1, -1), [colors.white, colors.HexColor('#f5f5f5')]),
        ('ROWBACKGROUNDS', (3, 1), (4, -1), [colors.white, colors.HexColor('#f5f5f5')]),
    ]))
    elems.append(t)

    # ── Adresse du site d'intervention (celle de l'intervention, sinon celle du client) ──
    from html import escape as _html_escape
    adresse_site = _txt_client(inter.adresse) or _adresse_client(cli)
    if adresse_site:
        s_site = ParagraphStyle('site', parent=styles['Normal'], fontSize=9, leading=12)
        t_site = Table([
            [Paragraph("<b>SITE D'INTERVENTION</b>", ParagraphStyle(
                'site_h', parent=s_site, textColor=colors.white))],
            [Paragraph(_html_escape(adresse_site).replace('\n', '<br/>'), s_site)],
        ], colWidths=[17.5*cm])
        t_site.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (0, 0), colors.HexColor('#2c3e50')),
            ('GRID', (0, 0), (-1, -1), 0.4, colors.grey),
            ('PADDING', (0, 0), (-1, -1), 4),
        ]))
        elems.append(Spacer(1, 0.3*cm))
        elems.append(t_site)
    elems.append(Spacer(1, 0.5*cm))

    # ── Grille AMDEC Fréquence x Gravité (case surlignée) ──
    elems.extend(_pdf_bloc_grille_risque(styles, bon.risque_frequence, bon.risque_gravite, bon.niveau_risque))

    if inter.description:
        elems.append(Paragraph("Description :", s_h))
        elems.append(Paragraph(inter.description.replace('\n', '<br/>'), s_n))
        elems.append(Spacer(1, 0.3*cm))

    elems.append(Paragraph("Travaux effectués :", s_h))
    elems.append(Paragraph((bon.travaux_effectues or 'À compléter').replace('\n', '<br/>'), s_n))
    elems.append(Spacer(1, 0.3*cm))

    if bon.materiaux_utilises:
        try:
            mats = json.loads(bon.materiaux_utilises)
            if mats:
                elems.append(Paragraph("Matériaux utilisés :", s_h))
                md = [['Désignation', 'Qté', 'Unité']]
                for m in mats:
                    md.append([m.get('designation',''), str(m.get('quantite','')), m.get('unite','')])
                tm = Table(md, colWidths=[10*cm, 2.5*cm, 5*cm])
                tm.setStyle(TableStyle([
                    ('BACKGROUND', (0,0), (-1,0), colors.HexColor('#34495e')),
                    ('TEXTCOLOR', (0,0), (-1,0), colors.white),
                    ('FONTNAME', (0,0), (-1,0), 'Helvetica-Bold'),
                    ('FONTSIZE', (0,0), (-1,-1), 9),
                    ('GRID', (0,0), (-1,-1), 0.4, colors.grey),
                    ('ROWBACKGROUNDS', (0,1), (-1,-1), [colors.white, colors.HexColor('#f5f5f5')]),
                    ('PADDING', (0,0), (-1,-1), 4),
                ]))
                elems.append(tm)
                elems.append(Spacer(1, 0.3*cm))
        except Exception:
            pass

    if bon.temps_passe:
        h, m = divmod(bon.temps_passe, 60)
        elems.append(Paragraph(f"Temps passé : {h}h{m:02d}" if h else f"Temps passé : {m} min", s_n))
        elems.append(Spacer(1, 0.2*cm))

    if bon.observations:
        elems.append(Paragraph("Observations :", s_h))
        elems.append(Paragraph(bon.observations.replace('\n', '<br/>'), s_n))
        elems.append(Spacer(1, 0.3*cm))

    if bon.recommandations:
        elems.append(Paragraph("Recommandations :", s_h))
        elems.append(Paragraph(bon.recommandations.replace('\n', '<br/>'), s_n))
        elems.append(Spacer(1, 0.3*cm))

    # ── Résultat de la visite (NF EN 16636 § 5.10 à 5.12) ──
    if bon.a_resultat:
        elems.append(Paragraph("Résultat de la visite :", s_h))
        s_c8 = ParagraphStyle('rv', parent=styles['Normal'], fontSize=8.5, leading=10.5)
        from xml.sax.saxutils import escape as _esc_rv
        lignes = []
        if bon.type_visite:
            lignes.append(['Type de visite', bon.type_visite_label])
        if bon.efficacite:
            lignes.append(['Efficacité du traitement', bon.efficacite_label +
                           (f" — {bon.efficacite_commentaire}" if bon.efficacite_commentaire else '')])
        if bon.delai_rentree:
            lignes.append(['Délai de rentrée', bon.delai_rentree_label])
        if bon.postes:
            lignes.append(['Postes', bon.postes_resume])
        if bon.prochaine_visite:
            lignes.append(['Prochaine visite recommandée', bon.prochaine_visite.strftime('%d/%m/%Y')])
        if lignes:
            tr = Table([[Paragraph(f'<b>{a}</b>', s_c8), Paragraph(_esc_rv(str(v)).replace('\n', '<br/>'), s_c8)]
                        for a, v in lignes], colWidths=[5*cm, 12.5*cm])
            tr.setStyle(TableStyle([('GRID', (0, 0), (-1, -1), 0.4, colors.grey),
                                    ('BACKGROUND', (0, 0), (0, -1), colors.HexColor('#f0f6fa')),
                                    ('VALIGN', (0, 0), (-1, -1), 'TOP'), ('PADDING', (0, 0), (-1, -1), 4)]))
            elems.append(tr)
        if bon.postes:
            et, ac = dict(POSTE_ETATS), dict(POSTE_ACTIONS)
            fonds = {'partiel': '#fff3cd', 'total': '#f8d7da', 'capture': '#f8d7da', 'disparu': '#e2e3e5', 'abime': '#e2e3e5'}
            rows = [[Paragraph(f'<b>{h}</b>', s_c8) for h in ('N°', 'Emplacement', 'État', 'Action', 'Remarque')]]
            st = [('GRID', (0, 0), (-1, -1), 0.4, colors.grey), ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor('#f0f6fa')),
                  ('VALIGN', (0, 0), (-1, -1), 'TOP'), ('PADDING', (0, 0), (-1, -1), 3)]
            for i, x in enumerate(bon.postes, 1):
                rows.append([Paragraph(_esc_rv(str(x.get('num', ''))), s_c8), Paragraph(_esc_rv(str(x.get('emplacement', ''))), s_c8),
                             Paragraph(et.get(x.get('etat'), ''), s_c8), Paragraph(ac.get(x.get('action'), ''), s_c8),
                             Paragraph(_esc_rv(str(x.get('remarque', ''))), s_c8)])
                if x.get('etat') in fonds:
                    st.append(('BACKGROUND', (2, i), (2, i), colors.HexColor(fonds[x['etat']])))
            tp = Table(rows, colWidths=[1.4*cm, 5*cm, 3.6*cm, 3*cm, 4.5*cm], repeatRows=1)
            tp.setStyle(TableStyle(st))
            elems.append(Spacer(1, 0.15*cm))
            elems.append(tp)
        elems.append(Spacer(1, 0.3*cm))

    # ── Photos du bon d'intervention ──
    if inclure_photos and bon.photos:
        elems.append(Paragraph("Photos :", s_h))
        elems.append(Spacer(1, 0.2*cm))
        photo_row = []
        for photo in bon.photos:
            try:
                data = photo.data
                if ',' in data:
                    data = data.split(',', 1)[1]
                raw = base64.b64decode(data)
                buf_img = io.BytesIO(raw)
                # Réduit la photo avant intégration : les photos prises au téléphone
                # peuvent peser plusieurs Mo en pleine résolution, ce qui ralentit
                # fortement (voire fait échouer/timeout) la génération du PDF sur
                # un serveur aux ressources limitées.
                if PILLOW_OK:
                    pil_img = PILImage.open(buf_img)
                    max_dim = 1000
                    largeur, hauteur = pil_img.size
                    if largeur * hauteur > 40_000_000:
                        # Photo extrêmement haute résolution (~40 mégapixels ou plus) :
                        # la décoder entièrement en mémoire pour la redimensionner
                        # risquerait de saturer la RAM du serveur et de le faire planter
                        # (SIGKILL) — on l'ignore plutôt que de bloquer tout le PDF.
                        raise ValueError('photo trop volumineuse pour être intégrée')
                    try:
                        # Décode directement en basse résolution pour les JPEG :
                        # évite de charger l'image complète en mémoire avant réduction.
                        pil_img.draft('RGB', (max_dim, max_dim))
                    except Exception:
                        pass
                    pil_img = pil_img.convert('RGB')
                    if max(pil_img.size) > max_dim:
                        pil_img.thumbnail((max_dim, max_dim), PILImage.LANCZOS)
                    small_buf = io.BytesIO()
                    pil_img.save(small_buf, format='JPEG', quality=70, optimize=True)
                    small_buf.seek(0)
                    buf_img = small_buf
                img_photo = RLImage(buf_img, width=8*cm, height=6*cm, kind='proportional')
                photo_row.append(img_photo)
            except Exception:
                photo_row.append(Paragraph((photo.nom or 'Photo') + ' (photo non affichée)', s_n))
            if len(photo_row) == 2:
                t_ph = Table([photo_row], colWidths=[8.75*cm, 8.75*cm])
                t_ph.setStyle(TableStyle([
                    ('ALIGN',   (0, 0), (-1, -1), 'CENTER'),
                    ('VALIGN',  (0, 0), (-1, -1), 'MIDDLE'),
                    ('PADDING', (0, 0), (-1, -1), 4),
                    ('BOX',     (0, 0), (0, 0), 0.4, colors.grey),
                    ('BOX',     (1, 0), (1, 0), 0.4, colors.grey),
                ]))
                elems.append(t_ph)
                elems.append(Spacer(1, 0.2*cm))
                photo_row = []
        # Dernière ligne si nombre impair de photos
        if photo_row:
            photo_row.append('')  # cellule vide pour compléter la grille
            t_ph = Table([photo_row], colWidths=[8.75*cm, 8.75*cm])
            t_ph.setStyle(TableStyle([
                ('ALIGN',   (0, 0), (-1, -1), 'CENTER'),
                ('VALIGN',  (0, 0), (-1, -1), 'MIDDLE'),
                ('PADDING', (0, 0), (-1, -1), 4),
                ('BOX',     (0, 0), (0, 0), 0.4, colors.grey),
            ]))
            elems.append(t_ph)
        elems.append(Spacer(1, 0.3*cm))

    # ── AMDEC — analyse des risques ──
    if bon.amdec_fiches:
        elems.append(Paragraph("AMDEC — Analyse des risques :", s_h))
        amdec_data = [['Mode de défaillance', 'G', 'F', 'D', 'Criticité', 'Actions correctives']]
        for f in sorted(bon.amdec_fiches, key=lambda x: x.criticite, reverse=True):
            amdec_data.append([
                Paragraph(f.mode_defaillance or '—', s_n),
                str(f.gravite), str(f.frequence), str(f.detectabilite),
                Paragraph(f"<b>{f.criticite}</b> ({f.niveau[0]})", s_n),
                Paragraph(f.actions_correctives or '—', s_n),
            ])
        tamdec = Table(amdec_data, colWidths=[5*cm, 1*cm, 1*cm, 1*cm, 3*cm, 6.5*cm])
        tamdec.setStyle(TableStyle([
            ('BACKGROUND',(0,0),(-1,0),colors.HexColor('#1e293b')),
            ('TEXTCOLOR',(0,0),(-1,0),colors.white), ('FONTNAME',(0,0),(-1,0),'Helvetica-Bold'),
            ('FONTSIZE',(0,0),(-1,-1),8), ('GRID',(0,0),(-1,-1),0.4,colors.grey),
            ('PADDING',(0,0),(-1,-1),4), ('VALIGN',(0,0),(-1,-1),'MIDDLE'),
            ('ALIGN',(1,0),(3,-1),'CENTER'),
            ('ROWBACKGROUNDS',(0,1),(-1,-1),[colors.white, colors.HexColor('#f9f9f9')]),
        ]))
        elems.append(tamdec)
        elems.append(Spacer(1, 0.3*cm))

    elems.append(Spacer(1, 0.8*cm))

    # Signatures : récupérer les images si elles existent
    img_tech   = _sig_to_image(bon.signature_technicien)
    img_client = _sig_to_image(bon.signature_image)

    # Ligne "Nom & Date" avec date de signature si disponible
    date_sig_str = bon.date_signature.strftime('%d/%m/%Y %H:%M') if bon.date_signature else ''
    nom_date_tech   = f"Nom & Date : {date_sig_str}" if img_tech   else 'Nom & Date :'
    nom_date_client = f"Nom & Date : {date_sig_str}" if img_client else 'Nom & Date :'

    sig = [
        ['Signature du technicien', 'Signature du client'],
        [img_tech, img_client],
        [nom_date_tech, nom_date_client],
    ]
    ts = Table(sig, colWidths=[8.75*cm, 8.75*cm])
    ts.setStyle(TableStyle([
        ('FONTNAME', (0,0), (-1,0), 'Helvetica-Bold'),
        ('FONTSIZE', (0,0), (-1,-1), 9),
        ('ALIGN', (0,0), (-1,-1), 'CENTER'),
        ('VALIGN', (0,0), (-1,-1), 'MIDDLE'),
        ('BOX', (0,0), (0,-1), 1, colors.black),
        ('BOX', (1,0), (1,-1), 1, colors.black),
        ('LINEBELOW', (0,0), (-1,0), 0.5, colors.grey),
        ('LINEBELOW', (0,1), (-1,1), 0.5, colors.grey),
        ('ROWHEIGHT', (0,1), (-1,1), 90),
        ('PADDING', (0,0), (-1,-1), 6),
    ]))
    elems.append(ts)

    elems.append(Spacer(1, 0.4*cm))
    elems.append(Paragraph(
        f"Document établi le {bon.date_creation.strftime('%d/%m/%Y')} — {bon.numero} — {soc}",
        s_sm))

    # ── Pied de page : logos partenaires Prosane + CEPA ──
    logo_prosane_path = os.path.join(static_dir, 'logo_prosane.png')
    logo_cepa_path    = os.path.join(static_dir, 'logo_cepa.png')
    # Essayer aussi les extensions .jpg
    if not os.path.exists(logo_prosane_path):
        logo_prosane_path = os.path.join(static_dir, 'logo_prosane.jpg')
    if not os.path.exists(logo_cepa_path):
        logo_cepa_path = os.path.join(static_dir, 'logo_cepa.jpg')

    has_prosane = inclure_logos and os.path.exists(logo_prosane_path)
    has_cepa    = inclure_logos and os.path.exists(logo_cepa_path)

    if has_prosane or has_cepa:
        elems.append(Spacer(1, 0.5*cm))
        # Ligne séparatrice bleue
        sep = Table([['']], colWidths=[17.5*cm])
        sep.setStyle(TableStyle([('LINEABOVE', (0,0), (-1,0), 0.8, colors.HexColor('#1aabe3'))]))
        elems.append(sep)
        elems.append(Spacer(1, 0.3*cm))

        # Texte centré
        elems.append(Paragraph("Produits homologués et certifications :",
                               ParagraphStyle('lp', parent=styles['Normal'], fontSize=7,
                                              textColor=colors.grey, alignment=TA_CENTER, spaceAfter=6)))

        # Logos centrés
        logo_cells = []
        if has_prosane and has_cepa:
            try:
                img_p = RLImage(logo_prosane_path, width=3.5*cm, height=1.5*cm, kind='proportional')
                img_c = RLImage(logo_cepa_path,    width=3.5*cm, height=1.5*cm, kind='proportional')
                logo_cells = [['', img_p, '', img_c, '']]
                col_w = [3.375*cm, 3.5*cm, 3.75*cm, 3.5*cm, 3.375*cm]
            except Exception:
                logo_cells = [['', 'Prosane', '', 'CEPA', '']]
                col_w = [3.375*cm, 3.5*cm, 3.75*cm, 3.5*cm, 3.375*cm]
        elif has_prosane:
            try:
                img_p = RLImage(logo_prosane_path, width=3.5*cm, height=1.5*cm, kind='proportional')
                logo_cells = [['', img_p, '']]
                col_w = [7*cm, 3.5*cm, 7*cm]
            except Exception:
                logo_cells = [['', 'Prosane', '']]
                col_w = [7*cm, 3.5*cm, 7*cm]
        else:
            try:
                img_c = RLImage(logo_cepa_path, width=3.5*cm, height=1.5*cm, kind='proportional')
                logo_cells = [['', img_c, '']]
                col_w = [7*cm, 3.5*cm, 7*cm]
            except Exception:
                logo_cells = [['', 'CEPA', '']]
                col_w = [7*cm, 3.5*cm, 7*cm]

        ft = Table(logo_cells, colWidths=col_w)
        ft.setStyle(TableStyle([
            ('VALIGN', (0,0), (-1,-1), 'MIDDLE'),
            ('ALIGN',  (0,0), (-1,-1), 'CENTER'),
        ]))
        elems.append(ft)

    doc.build(elems)
    buf.seek(0)
    return buf


def formater_telephone_international(tel):
    """Convertit un numéro français en format international E.164 (+33...)."""
    if not tel:
        return None
    # Nettoyage : supprimer espaces, tirets, points, parenthèses
    t = ''.join(c for c in tel if c.isdigit() or c == '+')
    if t.startswith('+33'):
        pass  # déjà au bon format
    elif t.startswith('33') and len(t) >= 11:
        t = '+' + t
    elif t.startswith('0') and len(t) == 10:
        t = '+33' + t[1:]
    else:
        return None  # format non reconnu
    # Vérification : doit faire 12 caractères (+33XXXXXXXXX)
    if len(t) != 12:
        return None
    return t


def envoyer_sms_client(client, message):
    """Envoie un SMS au client via l'API SMS Brevo (même clé que les emails)."""
    api_key = ''.join(os.environ.get('APP_BREVO_API_KEY', '').split())
    if not api_key:
        return False, "Clé API Brevo manquante."
    tel = formater_telephone_international(client.telephone)
    if not tel:
        # Essayer le second numéro
        tel = formater_telephone_international(client.telephone2) if client.telephone2 else None
    if not tel:
        return False, "Numéro de téléphone invalide ou manquant."
    soc = get_param('societe', 'HPS')
    # Sender : max 11 caractères alphanumériques, pas d'espaces
    sender = ''.join(c for c in soc if c.isalnum())[:11] or 'HPS'
    # Message : max 160 caractères pour un SMS simple
    if len(message) > 160:
        message = message[:157] + '...'
    payload = json.dumps({
        "sender": sender,
        "recipient": tel,
        "content": message,
        "type": "transactional"
    }).encode('utf-8')
    req = urllib.request.Request(
        'https://api.brevo.com/v3/transactionalSMS/sms',
        data=payload,
        headers={'api-key': api_key, 'Content-Type': 'application/json'},
        method='POST'
    )
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            if resp.status in (200, 201, 202):
                return True, f"SMS envoyé à {tel}."
            return False, f"Erreur Brevo SMS : statut {resp.status}"
    except urllib.error.HTTPError as e:
        body = e.read().decode('utf-8', errors='replace')
        return False, f"Erreur Brevo SMS {e.code} : {body}"
    except Exception as e:
        return False, str(e)


def envoyer_notif_client(client, sujet, titre_notif, corps_texte, lien_portail=None):
    """Envoie une notification email au client via Brevo (dans un thread séparé)."""
    api_key = ''.join(os.environ.get('APP_BREVO_API_KEY', '').split())
    if not api_key:
        return False, "Clé API Brevo manquante."
    if not client.email:
        return False, "Pas d'email pour ce client."
    if client.notifs_actives is False:
        return False, "Notifications désactivées pour ce client."
    soc = get_param('societe', 'HPS')
    tel_soc = get_param('telephone', '')
    sender_email = get_param('mail_username') or get_param('email')
    if not sender_email:
        return False, "Email expéditeur manquant dans les Paramètres."
    # Bouton portail
    btn_html = ''
    if lien_portail:
        btn_html = f'''<div style="text-align:center;margin:24px 0">
          <a href="{lien_portail}" style="background:#1aabe3;color:#fff;padding:12px 28px;
             border-radius:6px;text-decoration:none;font-weight:bold;font-size:15px">
            Accéder à mon espace client →
          </a></div>'''
    # Corps HTML
    html = f"""<!DOCTYPE html><html><body style="font-family:Arial,sans-serif;max-width:600px;margin:auto;padding:20px;color:#333">
  <div style="background:#1aabe3;padding:16px 24px;border-radius:8px 8px 0 0">
    <h2 style="color:#fff;margin:0;font-size:18px">{soc}</h2>
  </div>
  <div style="border:1px solid #e0e0e0;border-top:none;padding:24px;border-radius:0 0 8px 8px">
    <p>Bonjour <strong>{client.prenom or client.nom}</strong>,</p>
    <div style="background:#f8f9fa;border-left:4px solid #1aabe3;padding:12px 16px;border-radius:4px;margin:16px 0">
      {corps_texte.replace(chr(10), '<br>')}
    </div>
    {btn_html}
    <hr style="border:none;border-top:1px solid #eee;margin:20px 0">
    <p style="color:#888;font-size:13px;margin:0">
      {soc}{(' — ' + tel_soc) if tel_soc else ''}<br>
      <small>Vous recevez cet email car vous avez un espace client actif.
      Pour désactiver ces notifications, contactez-nous.</small>
    </p>
  </div>
</body></html>"""
    payload = json.dumps({
        "sender": {"name": soc, "email": sender_email},
        "to": [{"email": client.email, "name": client.nom_affichage}],
        "subject": f"[{soc}] {sujet}",
        "htmlContent": html,
    }).encode('utf-8')
    req = urllib.request.Request(
        'https://api.brevo.com/v3/smtp/email',
        data=payload,
        headers={'api-key': api_key, 'Content-Type': 'application/json'},
        method='POST'
    )
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            if resp.status in (200, 201, 202):
                return True, "Notification envoyée."
            return False, f"Erreur Brevo : statut {resp.status}"
    except urllib.error.HTTPError as e:
        body = e.read().decode('utf-8', errors='replace')
        return False, f"Erreur Brevo {e.code} : {body}"
    except Exception as e:
        return False, str(e)


def envoyer_email_reset_admin(user, reset_url):
    """Envoie un email de réinitialisation de mot de passe pour un compte admin."""
    api_key = ''.join(os.environ.get('APP_BREVO_API_KEY', '').split())
    if not api_key:
        return False, "Clé API Brevo manquante."
    if not user.email:
        return False, "Pas d'email pour ce compte."
    soc = get_param('societe', 'HPS')
    email_exp = get_param('email', '')
    html = f"""
    <div style="font-family:Arial,sans-serif;max-width:560px;margin:auto">
      <div style="background:#1e293b;padding:20px 24px;border-radius:10px 10px 0 0">
        <h2 style="color:#fff;margin:0;font-size:18px">{soc}</h2>
        <p style="color:#94a3b8;margin:4px 0 0;font-size:13px">Espace administration</p>
      </div>
      <div style="background:#fff;padding:28px 24px;border:1px solid #e2e8f0;border-top:none">
        <p style="font-size:15px">Bonjour <strong>{user.nom or user.username}</strong>,</p>
        <p style="font-size:14px;color:#475569">
          Vous avez demandé la réinitialisation de votre mot de passe administrateur.<br>
          Cliquez sur le bouton ci-dessous pour choisir un nouveau mot de passe.
          <br><strong>Ce lien est valable 1 heure.</strong>
        </p>
        <div style="text-align:center;margin:28px 0">
          <a href="{reset_url}"
             style="background:#1aabe3;color:#fff;padding:13px 32px;border-radius:8px;
                    text-decoration:none;font-weight:600;font-size:15px;display:inline-block">
            🔑 Réinitialiser mon mot de passe
          </a>
        </div>
        <p style="font-size:12px;color:#94a3b8">
          Si vous n'avez pas fait cette demande, ignorez cet email.<br>
          Lien : <a href="{reset_url}" style="color:#1aabe3">{reset_url}</a>
        </p>
      </div>
      <div style="background:#f8fafc;padding:12px 24px;border-radius:0 0 10px 10px;
                  font-size:11px;color:#94a3b8;text-align:center">
        {soc}{f' — {email_exp}' if email_exp else ''} — Ne pas répondre à cet email
      </div>
    </div>"""
    payload = json.dumps({
        "subject": f"Réinitialisation de votre mot de passe admin — {soc}",
        "htmlContent": html,
        "sender": {"name": soc, "email": email_exp or "no-reply@hps-interventions.fr"},
        "to": [{"email": user.email, "name": user.nom or user.username}],
    }).encode('utf-8')
    try:
        req = urllib.request.Request(
            'https://api.brevo.com/v3/smtp/email', data=payload,
            headers={'api-key': api_key, 'Content-Type': 'application/json'}, method='POST')
        with urllib.request.urlopen(req, timeout=10) as resp:
            if resp.status in (200, 201, 202):
                return True, "Email de réinitialisation envoyé."
            return False, f"Erreur Brevo : statut {resp.status}"
    except urllib.error.HTTPError as e:
        body = e.read().decode('utf-8', errors='replace')
        return False, f"Erreur Brevo {e.code} : {body}"
    except Exception as e:
        return False, str(e)


def envoyer_email_reset_portail(client, reset_url):
    """Envoie un email de réinitialisation de mot de passe portail client."""
    api_key = ''.join(os.environ.get('APP_BREVO_API_KEY', '').split())
    if not api_key:
        return False, "Clé API Brevo manquante."
    if not client.email:
        return False, "Pas d'email pour ce client."
    soc = get_param('societe', 'HPS')
    email_exp = get_param('email', '')
    prenom = getattr(client, 'prenom', None) or client.nom
    html = f"""
    <div style="font-family:Arial,sans-serif;max-width:560px;margin:auto">
      <div style="background:#1e293b;padding:20px 24px;border-radius:10px 10px 0 0">
        <h2 style="color:#fff;margin:0;font-size:18px">{soc}</h2>
        <p style="color:#94a3b8;margin:4px 0 0;font-size:13px">Espace client sécurisé</p>
      </div>
      <div style="background:#fff;padding:28px 24px;border:1px solid #e2e8f0;border-top:none">
        <p style="font-size:15px">Bonjour <strong>{prenom}</strong>,</p>
        <p style="font-size:14px;color:#475569">
          Vous avez demandé la réinitialisation de votre mot de passe.<br>
          Cliquez sur le bouton ci-dessous pour choisir un nouveau mot de passe.
          <br><strong>Ce lien est valable 1 heure.</strong>
        </p>
        <div style="text-align:center;margin:28px 0">
          <a href="{reset_url}"
             style="background:#1aabe3;color:#fff;padding:13px 32px;border-radius:8px;
                    text-decoration:none;font-weight:600;font-size:15px;display:inline-block">
            🔑 Réinitialiser mon mot de passe
          </a>
        </div>
        <p style="font-size:12px;color:#94a3b8">
          Si vous n'avez pas fait cette demande, ignorez cet email.<br>
          Lien : <a href="{reset_url}" style="color:#1aabe3">{reset_url}</a>
        </p>
      </div>
      <div style="background:#f8fafc;padding:12px 24px;border-radius:0 0 10px 10px;
                  font-size:11px;color:#94a3b8;text-align:center">
        {soc}{f' — {email_exp}' if email_exp else ''} — Ne pas répondre à cet email
      </div>
    </div>"""
    payload = json.dumps({
        "subject": f"Réinitialisation de votre mot de passe — {soc}",
        "htmlContent": html,
        "sender": {"name": soc, "email": email_exp or "no-reply@hps-interventions.fr"},
        "to": [{"email": client.email, "name": client.nom_affichage}],
    }).encode('utf-8')
    try:
        req = urllib.request.Request(
            'https://api.brevo.com/v3/smtp/email', data=payload,
            headers={'api-key': api_key, 'Content-Type': 'application/json'}, method='POST')
        with urllib.request.urlopen(req, timeout=10) as resp:
            if resp.status in (200, 201, 202):
                return True, "Email de réinitialisation envoyé."
            return False, f"Erreur Brevo : statut {resp.status}"
    except urllib.error.HTTPError as e:
        body = e.read().decode('utf-8', errors='replace')
        return False, f"Erreur Brevo {e.code} : {body}"
    except Exception as e:
        return False, str(e)


def _notif_async(client_id, sujet, titre, corps, lien=None, sms_court=None):
    """Lance email + SMS dans un thread pour ne pas bloquer la réponse."""
    def _run():
        try:
            with app.app_context():
                c = Client.query.get(client_id)
                if not c or not c.portal_actif:
                    return
                # Email
                if c.notifs_actives and c.email:
                    envoyer_notif_client(c, sujet, titre, corps, lien)
                # SMS
                if c.sms_actif and (c.telephone or c.telephone2):
                    msg = sms_court or f"{get_param('societe','HPS')} : {sujet}"
                    if lien:
                        msg += f" {lien}"
                    envoyer_sms_client(c, msg)
        except Exception:
            pass
    threading.Thread(target=_run, daemon=True).start()


# ─── OUTLOOK (Microsoft Graph) ─────────────────────────────────────────────
# Synchronisation à double sens avec un calendrier Outlook/Microsoft 365
# personnel : les interventions assignées au technicien configuré partent
# vers Outlook, et les événements Outlook (perso ou autres) sont rapatriés
# pour affichage dans l'agenda de l'appli — vision complète des disponibilités.

OUTLOOK_AUTHORITY = 'https://login.microsoftonline.com/consumers'
OUTLOOK_SCOPES = ['https://graph.microsoft.com/Calendars.ReadWrite',
                   'https://graph.microsoft.com/User.Read']
OUTLOOK_GRAPH = 'https://graph.microsoft.com/v1.0'

def _outlook_client_id():
    return os.environ.get('APP_OUTLOOK_CLIENT_ID', '').strip()

def _outlook_client_secret():
    return os.environ.get('APP_OUTLOOK_CLIENT_SECRET', '').strip()

def outlook_configure():
    """L'appli (côté Azure) est-elle déclarée ? (indépendant du fait qu'un
    compte Outlook ait été connecté ou non par l'utilisateur)."""
    return OUTLOOK_OK and bool(_outlook_client_id() and _outlook_client_secret())

def outlook_connecte():
    """Un compte Outlook a-t-il été autorisé et son jeton stocké ?"""
    return outlook_configure() and bool(get_param('outlook_refresh_token'))

def _outlook_msal_app():
    return msal.ConfidentialClientApplication(
        _outlook_client_id(), authority=OUTLOOK_AUTHORITY,
        client_credential=_outlook_client_secret())

def _outlook_access_token():
    """Retourne un access token valide en le régénérant depuis le refresh
    token stocké. Retourne None si non connecté ou en cas d'échec."""
    if not outlook_connecte():
        return None
    refresh_token = get_param('outlook_refresh_token')
    try:
        result = _outlook_msal_app().acquire_token_by_refresh_token(
            refresh_token, scopes=OUTLOOK_SCOPES)
        if 'access_token' not in result:
            return None
        # Microsoft renouvelle parfois le refresh token — on garde le dernier valide
        if result.get('refresh_token'):
            set_param('outlook_refresh_token', result['refresh_token'])
        return result['access_token']
    except Exception:
        return None

def _outlook_headers():
    token = _outlook_access_token()
    if not token:
        return None
    return {'Authorization': f'Bearer {token}', 'Content-Type': 'application/json'}

def _outlook_est_mon_intervention(intervention):
    """L'intervention doit-elle être synchronisée vers Outlook ? — uniquement
    celles assignées au technicien désigné comme 'moi' dans les Paramètres,
    et qui ne sont pas annulées."""
    moi = get_param('outlook_mon_technicien', '').strip().lower()
    tech = (intervention.technicien or '').strip().lower()
    return bool(moi) and moi == tech and intervention.statut != 'annulee'

def _outlook_payload(intervention):
    duree = int(intervention.duree_estimee) if intervention.duree_estimee else 60
    fin = intervention.date_planifiee + timedelta(minutes=duree)
    corps = intervention.description or ''
    if intervention.numero_bon_commande:
        corps += f"\n\nN° bon de commande : {intervention.numero_bon_commande}"
    return {
        'subject': f"[{intervention.client.nom_affichage}] {intervention.titre}",
        'body': {'contentType': 'text', 'content': corps},
        'start': {'dateTime': intervention.date_planifiee.strftime('%Y-%m-%dT%H:%M:%S'), 'timeZone': 'Europe/Paris'},
        'end': {'dateTime': fin.strftime('%Y-%m-%dT%H:%M:%S'), 'timeZone': 'Europe/Paris'},
        'location': {'displayName': intervention.adresse or ''},
    }

def _outlook_sync_intervention(intervention_id):
    """Crée, met à jour ou supprime l'événement Outlook correspondant à une
    intervention, selon qu'elle est assignée à 'mon' technicien ou non.
    Lancé en tâche de fond pour ne jamais bloquer la réponse utilisateur."""
    def _run():
        try:
            with app.app_context():
                i = Intervention.query.get(intervention_id)
                if not i or not outlook_connecte():
                    return
                headers = _outlook_headers()
                if not headers:
                    return
                doit_sync = _outlook_est_mon_intervention(i)
                if doit_sync and not i.outlook_event_id:
                    resp = http_requests.post(f'{OUTLOOK_GRAPH}/me/events',
                        headers=headers, json=_outlook_payload(i), timeout=15)
                    if resp.status_code in (200, 201):
                        i.outlook_event_id = resp.json().get('id')
                        db.session.commit()
                elif doit_sync and i.outlook_event_id:
                    http_requests.patch(f'{OUTLOOK_GRAPH}/me/events/{i.outlook_event_id}',
                        headers=headers, json=_outlook_payload(i), timeout=15)
                elif not doit_sync and i.outlook_event_id:
                    http_requests.delete(f'{OUTLOOK_GRAPH}/me/events/{i.outlook_event_id}',
                        headers=headers, timeout=15)
                    i.outlook_event_id = None
                    db.session.commit()
        except Exception:
            pass
    threading.Thread(target=_run, daemon=True).start()

def _outlook_supprimer_evenement_async(outlook_event_id):
    if not outlook_event_id:
        return
    def _run():
        try:
            with app.app_context():
                headers = _outlook_headers()
                if headers:
                    http_requests.delete(f'{OUTLOOK_GRAPH}/me/events/{outlook_event_id}',
                        headers=headers, timeout=15)
        except Exception:
            pass
    threading.Thread(target=_run, daemon=True).start()

def outlook_synchroniser_pull(horizon_jours=60):
    """Rapatrie les événements du calendrier Outlook des N prochains jours
    dans le cache local (OutlookEvent), pour affichage dans l'agenda. Ignore
    les événements créés par l'appli elle-même (déjà représentés par une
    Intervention) pour éviter les doublons visuels."""
    if not outlook_connecte():
        return False, "Outlook non connecté."
    headers = _outlook_headers()
    if not headers:
        return False, "Impossible d'obtenir un jeton d'accès Outlook — reconnectez le compte."
    now = datetime.utcnow()
    fin = now + timedelta(days=horizon_jours)
    params = {
        'startDateTime': now.strftime('%Y-%m-%dT%H:%M:%S'),
        'endDateTime': fin.strftime('%Y-%m-%dT%H:%M:%S'),
        '$top': '250',
        '$select': 'id,subject,location,start,end,isCancelled',
    }
    try:
        resp = http_requests.get(f'{OUTLOOK_GRAPH}/me/calendarview',
            headers={**headers, 'Prefer': 'outlook.timezone="Europe/Paris"'},
            params=params, timeout=20)
        if resp.status_code != 200:
            return False, f"Erreur Graph API : statut {resp.status_code}"
        data = resp.json().get('value', [])
    except Exception as e:
        return False, str(e)
    nos_ids = {i.outlook_event_id for i in Intervention.query.filter(
        Intervention.outlook_event_id.isnot(None)).all()}
    vus = set()
    for ev in data:
        if ev.get('isCancelled') or ev['id'] in nos_ids:
            continue
        vus.add(ev['id'])
        try:
            debut = datetime.strptime(ev['start']['dateTime'][:19], '%Y-%m-%dT%H:%M:%S')
            fin_ev = datetime.strptime(ev['end']['dateTime'][:19], '%Y-%m-%dT%H:%M:%S')
        except Exception:
            continue
        existant = OutlookEvent.query.filter_by(outlook_id=ev['id']).first()
        if existant:
            existant.sujet = ev.get('subject', '') or '(sans titre)'
            existant.lieu = (ev.get('location') or {}).get('displayName', '')
            existant.debut = debut
            existant.fin = fin_ev
            existant.synced_at = datetime.utcnow()
        else:
            db.session.add(OutlookEvent(
                outlook_id=ev['id'], sujet=ev.get('subject', '') or '(sans titre)',
                lieu=(ev.get('location') or {}).get('displayName', ''),
                debut=debut, fin=fin_ev))
    # Nettoyage : retire du cache les événements qui ont disparu d'Outlook (annulés, supprimés)
    # — seulement si la synchro a bien renvoyé des résultats, pour ne jamais vider
    # le cache sur un éventuel incident temporaire de l'API.
    if vus:
        OutlookEvent.query.filter(
            OutlookEvent.debut >= now, ~OutlookEvent.outlook_id.in_(vus)
        ).delete(synchronize_session=False)
    db.session.commit()
    return True, f"{len(vus)} événement(s) synchronisé(s)."


def envoyer_bon_email(bon):
    api_key = ''.join(os.environ.get('APP_BREVO_API_KEY', '').split())
    if not api_key:
        return False, "Clé API Brevo manquante. Ajoutez APP_BREVO_API_KEY dans les variables d'environnement Render."
    cli = bon.intervention.client
    if not cli.email:
        return False, "Le client n'a pas d'adresse email."
    soc = get_param('societe', 'Ma Société')
    sender_email = get_param('mail_username') or get_param('email')
    if not sender_email:
        return False, "Email expéditeur manquant dans les Paramètres (champ 'Email expéditeur')."
    corps = (f"Bonjour {cli.prenom or cli.nom},\n\n"
             f"Veuillez trouver ci-joint votre bon d'intervention N° {bon.numero} "
             f"du {bon.intervention.date_planifiee.strftime('%d/%m/%Y')}.\n\n"
             f"Cordialement,\n{soc}\n{get_param('telephone')}\n{get_param('email')}")
    try:
        pdf_buf = generer_pdf(bon)
        pdf_b64 = base64.b64encode(pdf_buf.read()).decode('utf-8')
    except Exception as e:
        return False, f"Erreur PDF : {e}"
    payload = json.dumps({
        "sender": {"name": soc, "email": sender_email},
        "to": [{"email": cli.email, "name": cli.nom_affichage}],
        "subject": f"Bon d'intervention N° {bon.numero} — {soc}",
        "textContent": corps,
        "attachment": [{"content": pdf_b64, "name": f"bon_{bon.numero}.pdf"}]
    }).encode('utf-8')
    req = urllib.request.Request(
        'https://api.brevo.com/v3/smtp/email',
        data=payload,
        headers={'api-key': api_key, 'Content-Type': 'application/json'},
        method='POST'
    )
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            if resp.status in (200, 201, 202):
                return True, "Email envoyé avec succès via Brevo."
            return False, f"Erreur Brevo : statut {resp.status}"
    except urllib.error.HTTPError as e:
        detail = e.read().decode('utf-8', errors='ignore')[:300]
        return False, f"Erreur Brevo {e.code} : {detail}"
    except Exception as e:
        return False, f"Erreur envoi : {e}"

def envoyer_email_admin(sujet, html):
    """Envoie un email à l'adresse de contact de l'entreprise (alertes internes).
    Se rabat sur APP_MAIL_USERNAME si la base de données est inaccessible."""
    api_key = ''.join(os.environ.get('APP_BREVO_API_KEY', '').split())
    try:
        email_admin = get_param('email') or os.environ.get('APP_MAIL_USERNAME', '')
    except Exception:
        email_admin = os.environ.get('APP_MAIL_USERNAME', '')
    if not api_key or not email_admin:
        return False, "Clé API Brevo ou email de contact manquant."
    try:
        soc = get_param('societe', 'HPS')
    except Exception:
        soc = 'HPS'
    payload = json.dumps({
        "sender": {"name": soc, "email": email_admin},
        "to": [{"email": email_admin}],
        "subject": sujet,
        "htmlContent": html,
    }).encode('utf-8')
    req = urllib.request.Request(
        'https://api.brevo.com/v3/smtp/email', data=payload,
        headers={'api-key': api_key, 'Content-Type': 'application/json'}, method='POST')
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            if resp.status in (200, 201, 202):
                return True, "Email envoyé."
            return False, f"Erreur Brevo : statut {resp.status}"
    except urllib.error.HTTPError as e:
        return False, f"Erreur Brevo {e.code} : {e.read().decode('utf-8', errors='ignore')[:300]}"
    except Exception as e:
        return False, str(e)


def generer_pdf_audit(audit):
    """Génère le PDF du diagnostic d'infestation et plan de gestion des nuisibles."""
    if not PDF_OK:
        raise RuntimeError("ReportLab non installé.")
    buf = io.BytesIO()
    doc = SimpleDocTemplate(buf, pagesize=A4,
                            rightMargin=2*cm, leftMargin=2*cm,
                            topMargin=2*cm, bottomMargin=2*cm)
    styles = getSampleStyleSheet()
    s_titre  = ParagraphStyle('t',  parent=styles['Title'],  fontSize=14, alignment=TA_CENTER, spaceAfter=4)
    s_h1     = ParagraphStyle('h1', parent=styles['Normal'], fontSize=11, fontName='Helvetica-Bold', spaceAfter=4, spaceBefore=8)
    s_h2     = ParagraphStyle('h2', parent=styles['Normal'], fontSize=9,  fontName='Helvetica-Bold', spaceAfter=3)
    s_n      = ParagraphStyle('n',  parent=styles['Normal'], fontSize=9,  spaceAfter=3)
    s_sm     = ParagraphStyle('sm', parent=styles['Normal'], fontSize=8,  textColor=colors.grey, alignment=TA_CENTER)
    s_right  = ParagraphStyle('r',  parent=styles['Normal'], fontSize=8,  alignment=TA_RIGHT)

    soc = get_param('societe', 'HPS')
    cli = audit.client
    static_dir = os.path.join(os.path.dirname(__file__), 'static')
    logo_path  = os.path.join(static_dir, 'logo.png')
    logo_amsom_path = os.path.join(static_dir, 'logo_amsom.png')
    show_amsom = _est_client_amsom(cli) and os.path.exists(logo_amsom_path)
    elems = []

    # ── En-tête (+ logo AMSOM en haut à droite si client AMSOM Habitat) ──
    # Pour les clients AMSOM Habitat, seuls les logos apparaissent — pas les
    # coordonnées de la société (adresse, téléphone...).
    info_soc = ' | '.join(filter(None, [get_param('adresse'), get_param('telephone'), get_param('email')]))
    if os.path.exists(logo_path):
        try:
            logo = RLImage(logo_path, width=4*cm, height=1.8*cm, kind='proportional')
            if show_amsom:
                logo_amsom = RLImage(logo_amsom_path, width=2.7*cm, height=1.3*cm, kind='proportional')
                ht = Table([[logo, '', logo_amsom]], colWidths=[5*cm, 9.5*cm, 3*cm])
            else:
                info_cell = Paragraph(f"<b>{soc}</b><br/><font size='8'>{info_soc}</font>",
                                      ParagraphStyle('sh', parent=styles['Normal'], fontSize=9, alignment=TA_RIGHT))
                ht = Table([[logo, info_cell]], colWidths=[5*cm, 12.5*cm])
            ht.setStyle(TableStyle([('VALIGN',(0,0),(-1,-1),'MIDDLE'),
                                    ('LINEBELOW',(0,0),(-1,0),1.5,colors.HexColor('#1aabe3')),
                                    ('BOTTOMPADDING',(0,0),(-1,0),8)]))
            elems.append(ht)
        except Exception:
            if not show_amsom:
                elems.append(Paragraph(soc, s_titre))
    else:
        if not show_amsom:
            elems.append(Paragraph(soc, s_titre))
    elems.append(Spacer(1, 0.4*cm))

    # ── Titre ──
    titre_couleur = audit.niveau_hex if audit.niveau_risque else '#1aabe3'
    elems.append(Paragraph("DIAGNOSTIC D'INFESTATION & PLAN DE GESTION DES NUISIBLES", s_titre))
    elems.append(Paragraph(f"Référence : <b>{audit.reference}</b>", ParagraphStyle('ref', parent=styles['Normal'], fontSize=9, alignment=TA_CENTER, spaceAfter=6)))
    elems.append(Spacer(1, 0.3*cm))

    # ── Identification du site ──
    niv_couleur_hex = audit.niveau_hex if audit.niveau_risque else '#1aabe3'
    adresse_cli = _adresse_client(cli)
    info_data = [
        ['SOCIÉTÉ / CLIENT', cli.nom_affichage,           'DATE DIAGNOSTIC', audit.date_audit.strftime('%d/%m/%Y')],
        ['ADRESSE DU SITE',  adresse_cli or '—',          'RÉDACTEUR',        audit.technicien or '—'],
        ['TYPE DE SITE',     audit.type_site or '—',      'BÂTIMENT',         audit.batiment or '—'],
        ['N° CONTRAT',       cli.reference or '—',        'NIVEAU DE RISQUE',
         Paragraph(f"<b>{audit.niveau_label}</b>",
                   ParagraphStyle('nr', parent=styles['Normal'], fontSize=9,
                                  textColor=colors.HexColor(niv_couleur_hex)))],
    ]
    ti = Table(info_data, colWidths=[3.5*cm, 7*cm, 3.5*cm, 3.5*cm])
    ti.setStyle(TableStyle([
        ('FONTNAME',(0,0),(0,-1),'Helvetica-Bold'), ('FONTNAME',(2,0),(2,-1),'Helvetica-Bold'),
        ('FONTSIZE',(0,0),(-1,-1),8), ('BACKGROUND',(0,0),(0,-1),colors.HexColor('#f0f6fa')),
        ('BACKGROUND',(2,0),(2,-1),colors.HexColor('#f0f6fa')),
        ('GRID',(0,0),(-1,-1),0.4,colors.grey), ('PADDING',(0,0),(-1,-1),5),
        ('VALIGN',(0,0),(-1,-1),'MIDDLE'),
    ]))
    elems.append(ti)
    elems.append(Spacer(1, 0.5*cm))

    # ── Grille AMDEC Fréquence x Gravité (case surlignée) ──
    elems.extend(_pdf_bloc_grille_risque(styles, audit.risque_frequence, audit.risque_gravite, audit.niveau_risque))

    # ── VUE D'ENSEMBLE — Avancement de l'audit (miroir de la page web) ──
    ck_pre = audit.checklist
    ck_items_pre = ['especes_identifiees','localisation_niveau','facteurs_favorisants',
                    'mesures_preventives','causes_profondes','evaluation_prestations']
    ck_done_pre = sum(1 for f in ck_items_pre if ck_pre.get(f))
    ck_total_pre = len(ck_items_pre)

    niv_counts = {'faible': 0, 'moyen': 0, 'eleve': 0, 'critique': 0}
    for n in audit.nuisibles:
        if n.get('niveau') in niv_counts:
            niv_counts[n.get('niveau')] += 1

    diag_ok_pdf = ck_done_pre > 0 or len(audit.nuisibles) > 0
    plan_ok_pdf = len(audit.traitements) > 0 or len(audit.mesures) > 0
    reco_ok_pdf = bool(audit.recommandations and audit.recommandations.strip())
    fin_ok_pdf  = audit.statut == 'finalise'
    overall_pct_pdf = round(sum([diag_ok_pdf, plan_ok_pdf, reco_ok_pdf, fin_ok_pdf]) / 4 * 100)

    elems.append(Paragraph("VUE D'ENSEMBLE — AVANCEMENT DE L'AUDIT", s_h1))

    def _statut_cell(ok):
        txt = '✔ Fait' if ok else '— À faire'
        color = '#27ae60' if ok else '#94a3b8'
        return Paragraph(f"<font color='{color}'><b>{txt}</b></font>",
                          ParagraphStyle('st', parent=styles['Normal'], fontSize=8, alignment=TA_CENTER))

    avancement_data = [
        ['Étape', 'Statut'],
        ['Diagnostic (§4)', _statut_cell(diag_ok_pdf)],
        ['Plan de gestion (§5)', _statut_cell(plan_ok_pdf)],
        ['Recommandations', _statut_cell(reco_ok_pdf)],
        ['Finalisation', _statut_cell(fin_ok_pdf)],
        [Paragraph('<b>Avancement global</b>', ParagraphStyle('ag', parent=styles['Normal'], fontSize=8.5)),
         Paragraph(f"<b>{overall_pct_pdf}%</b>", ParagraphStyle('agv', parent=styles['Normal'], fontSize=9, alignment=TA_CENTER,
                                                                  textColor=colors.HexColor('#27ae60' if overall_pct_pdf == 100 else '#1aabe3')))],
    ]
    tav = Table(avancement_data, colWidths=[4*cm, 2.5*cm])
    tav.setStyle(TableStyle([
        ('BACKGROUND',(0,0),(-1,0),colors.HexColor('#1e293b')),
        ('TEXTCOLOR',(0,0),(-1,0),colors.white), ('FONTNAME',(0,0),(-1,0),'Helvetica-Bold'),
        ('FONTSIZE',(0,0),(-1,-1),8), ('GRID',(0,0),(-1,-1),0.4,colors.grey),
        ('PADDING',(0,0),(-1,-1),5), ('VALIGN',(0,0),(-1,-1),'MIDDLE'),
        ('ROWBACKGROUNDS',(0,1),(-1,-2),[colors.white, colors.HexColor('#f9f9f9')]),
        ('BACKGROUND',(0,-1),(-1,-1),colors.HexColor('#eaf6fb')),
        ('LINEABOVE',(0,-1),(-1,-1),0.8,colors.HexColor('#1aabe3')),
    ]))

    # Donut de complétude du diagnostic
    diag_chart = Drawing(4.2*cm, 2.8*cm)
    pie = Pie()
    pie.x = 0.8*cm; pie.y = 0.1*cm
    pie.width = 2.6*cm; pie.height = 2.6*cm
    pie.data = [ck_done_pre, max(ck_total_pre - ck_done_pre, 0.0001)]
    pie.slices[0].fillColor = colors.HexColor('#1aabe3')
    pie.slices[1].fillColor = colors.HexColor('#e9ecef')
    pie.slices.strokeWidth = 0.5
    diag_chart.add(pie)
    diag_stack = Table(
        [[diag_chart],
         [Paragraph(f"<b>{ck_done_pre}/{ck_total_pre}</b> éléments complétés",
                    ParagraphStyle('dc', parent=styles['Normal'], fontSize=7.5, alignment=TA_CENTER))]],
        colWidths=[4.2*cm]
    )
    diag_stack.setStyle(TableStyle([('ALIGN',(0,0),(-1,-1),'CENTER'), ('TOPPADDING',(0,1),(-1,1),2)]))

    # Barres nuisibles par niveau de risque
    nuis_chart = Drawing(6*cm, 2.8*cm)
    bar = VerticalBarChart()
    bar.x = 0.7*cm; bar.y = 0.5*cm
    bar.width = 4.8*cm; bar.height = 2*cm
    bar.data = [[niv_counts['faible'], niv_counts['moyen'], niv_counts['eleve'], niv_counts['critique']]]
    bar.categoryAxis.categoryNames = ['Faible', 'Moyen', 'Élevé', 'Critique']
    bar.categoryAxis.labels.fontSize = 6.5
    bar.valueAxis.labels.fontSize = 6.5
    bar.valueAxis.valueMin = 0
    bar.bars[0].fillColor = colors.HexColor('#1aabe3')
    bar.barWidth = 8
    nuis_chart.add(bar)

    overview_row = Table(
        [[tav, diag_stack, nuis_chart]],
        colWidths=[6.5*cm, 4.2*cm, 6*cm]
    )
    overview_row.setStyle(TableStyle([('VALIGN', (0,0), (-1,-1), 'TOP')]))
    elems.append(overview_row)
    elems.append(Paragraph("Complétude du diagnostic (§4) — au centre &nbsp;|&nbsp; Nuisibles par niveau de risque — à droite",
                            ParagraphStyle('cap', parent=styles['Normal'], fontSize=7, textColor=colors.grey, spaceBefore=2)))
    elems.append(Spacer(1, 0.5*cm))

    # ── §4 — DIAGNOSTIC D'INFESTATION (§5.3) ──
    elems.append(Paragraph("4. DIAGNOSTIC D'INFESTATION — §5.3", s_h1))

    # Checklist des éléments obligatoires
    ck = audit.checklist
    ck_items = [
        ('especes_identifiees',    'Identification des espèces détectées sur site'),
        ('localisation_niveau',    'Localisation et niveau de l\'infestation'),
        ('facteurs_favorisants',   'Facteurs locaux favorisant la prolifération'),
        ('mesures_preventives',    'Mesures préventives pour éviter les proliférations futures'),
        ('causes_profondes',       'Analyse des causes profondes et recommandations client'),
        ('evaluation_prestations', 'Évaluation des prestations précédentes et actions du client'),
    ]
    ck_data = [['✓', 'Élément du diagnostic (§5.3)']]
    for field, label in ck_items:
        checked = ck.get(field, False)
        ck_data.append([
            Paragraph('<b>☑</b>' if checked else '☐',
                      ParagraphStyle('ck', parent=styles['Normal'], fontSize=10, alignment=TA_CENTER)),
            label
        ])
    tck = Table(ck_data, colWidths=[1*cm, 16.5*cm])
    tck.setStyle(TableStyle([
        ('BACKGROUND',(0,0),(-1,0),colors.HexColor('#1e293b')),
        ('TEXTCOLOR',(0,0),(-1,0),colors.white), ('FONTNAME',(0,0),(-1,0),'Helvetica-Bold'),
        ('FONTSIZE',(0,0),(-1,-1),8), ('GRID',(0,0),(-1,-1),0.4,colors.grey),
        ('PADDING',(0,0),(-1,-1),4), ('VALIGN',(0,0),(-1,-1),'MIDDLE'),
        ('ROWBACKGROUNDS',(0,1),(-1,-1),[colors.white, colors.HexColor('#f9f9f9')]),
    ]))
    elems.append(tck)
    elems.append(Spacer(1, 0.3*cm))

    # Nuisibles détectés
    elems.append(Paragraph("Nuisibles détectés sur site :", s_h2))
    if audit.nuisibles:
        niv_couleurs = {'faible':'#27ae60','moyen':'#f39c12','eleve':'#e74c3c','critique':'#c0392b'}
        nuis_data = [['Nuisible', 'Localisation & Niveau', 'Facteurs défav.', 'Risque', 'Actions préc.']]
        for n in audit.nuisibles:
            niv_c = niv_couleurs.get(n.get('niveau',''), '#666')
            loc_niv = f"{n.get('zones','—')}"
            if n.get('preuves'): loc_niv += f"\n({n.get('preuves','')})"
            nuis_data.append([
                n.get('label', ''),
                Paragraph(f"{loc_niv}<br/><b><font color='{niv_c}'>{n.get('niveau','').capitalize()}</font></b>",
                          ParagraphStyle('nv', parent=styles['Normal'], fontSize=7)),
                n.get('facteurs', '—') or '—',
                Paragraph(f"<b><font color='{niv_c}'>{n.get('niveau','').capitalize()}</font></b>",
                          ParagraphStyle('nr2', parent=styles['Normal'], fontSize=8, alignment=TA_CENTER)),
                n.get('actions_prec', '—') or '—',
            ])
        tn = Table(nuis_data, colWidths=[3.5*cm, 4*cm, 3.5*cm, 1.8*cm, 4.7*cm])
        tn.setStyle(TableStyle([
            ('BACKGROUND',(0,0),(-1,0),colors.HexColor('#2c3e50')),
            ('TEXTCOLOR',(0,0),(-1,0),colors.white), ('FONTNAME',(0,0),(-1,0),'Helvetica-Bold'),
            ('FONTSIZE',(0,0),(-1,-1),7.5), ('GRID',(0,0),(-1,-1),0.4,colors.grey),
            ('ROWBACKGROUNDS',(0,1),(-1,-1),[colors.white, colors.HexColor('#f9f9f9')]),
            ('PADDING',(0,0),(-1,-1),4), ('VALIGN',(0,0),(-1,-1),'TOP'),
        ]))
        elems.append(tn)
    else:
        elems.append(Paragraph("Aucun nuisible détecté lors de cet audit.", s_n))
    elems.append(Spacer(1, 0.3*cm))

    # Causes profondes
    if audit.causes_profondes:
        elems.append(Paragraph("<b>Causes profondes identifiées :</b>", s_h2))
        elems.append(Paragraph(audit.causes_profondes.replace('\n','<br/>'), s_n))

    # Évaluation des prestations précédentes
    if audit.evaluation_prestations:
        elems.append(Paragraph("<b>Évaluation des prestations précédentes :</b>", s_h2))
        elems.append(Paragraph(audit.evaluation_prestations.replace('\n','<br/>'), s_n))

    # Communication client
    if audit.communication_labels:
        elems.append(Paragraph(
            f"<b>Communication client (§5.3) :</b> {' — '.join(audit.communication_labels)}", s_n))
    elems.append(Spacer(1, 0.4*cm))

    # ── §5 — PLAN DE GESTION DES NUISIBLES (§5.4, 5.5, 5.6) ──
    elems.append(Paragraph("5. PLAN DE GESTION DES NUISIBLES — §5.4, 5.5, 5.6", s_h1))

    # Situation sur site (§5.4)
    elems.append(Paragraph("<b>Analyse de la situation (§5.4) :</b>", s_h2))
    sit_labels = {
        'infestation_active':  '☑  Infestation active détectée',
        'risque_significatif': '☑  Pas d\'infestation — risque significatif → Appâtage permanent préconisé',
        'risque_faible':       '☑  Pas d\'infestation — risque faible → Surveillance régulière',
    }
    all_sits = [
        ('infestation_active',  'Infestation active détectée'),
        ('risque_significatif', 'Pas d\'infestation — risque significatif → Appâtage permanent préconisé'),
        ('risque_faible',       'Pas d\'infestation — risque faible → Surveillance régulière'),
    ]
    for val, lbl in all_sits:
        checked = (audit.situation_site == val)
        elems.append(Paragraph(
            f"{'<b>☑</b>' if checked else '☐'}  {lbl}",
            ParagraphStyle('sit', parent=styles['Normal'], fontSize=8.5,
                           spaceAfter=2,
                           textColor=colors.black if not checked else colors.HexColor('#1e293b'))
        ))
    elems.append(Spacer(1, 0.25*cm))

    # Points d'entrée / facteurs / observations
    for label, val in [("Points d'entrée identifiés", audit.points_entree),
                        ("Facteurs favorisants",       audit.facteurs_favorisants),
                        ("Observations terrain",       audit.observations)]:
        if val:
            elems.append(Paragraph(f"<b>{label} :</b>", s_h2))
            elems.append(Paragraph(val.replace('\n','<br/>'), s_n))

    # HACCP (§5.5)
    haccp_map = {'conforme': '✔ Conforme', 'non_conforme': '✘ Non conforme', 'na': 'N/A'}
    haccp_lbl = haccp_map.get(audit.conformite_haccp or 'na', 'N/A')
    elems.append(Paragraph(f"<b>Conformité HACCP (§5.5) :</b> {haccp_lbl}", s_n))
    if audit.non_conformites:
        elems.append(Paragraph(f"<i>Non-conformités : {audit.non_conformites}</i>", s_n))

    # Mesures immédiates
    if audit.mesures_immediates:
        elems.append(Paragraph("<b>Mesures immédiates requises :</b>", s_h2))
        elems.append(Paragraph(audit.mesures_immediates.replace('\n','<br/>'), s_n))

    # Traitements préconisés (§5.6)
    if audit.traitements:
        elems.append(Paragraph("<b>Traitements préconisés (§5.6) :</b>", s_h2))
        tr_data = [['Traitement', 'Zones', 'Fréquence', 'Produit / Méthode']]
        for t in audit.traitements:
            tr_data.append([t.get('type',''), t.get('zones',''), t.get('frequence',''), t.get('produit','')])
        tt = Table(tr_data, colWidths=[5*cm, 4.5*cm, 3*cm, 5*cm])
        tt.setStyle(TableStyle([
            ('BACKGROUND',(0,0),(-1,0),colors.HexColor('#34495e')),
            ('TEXTCOLOR',(0,0),(-1,0),colors.white), ('FONTNAME',(0,0),(-1,0),'Helvetica-Bold'),
            ('FONTSIZE',(0,0),(-1,-1),8), ('GRID',(0,0),(-1,-1),0.4,colors.grey),
            ('ROWBACKGROUNDS',(0,1),(-1,-1),[colors.white, colors.HexColor('#f9f9f9')]),
            ('PADDING',(0,0),(-1,-1),5), ('VALIGN',(0,0),(-1,-1),'TOP'),
        ]))
        elems.append(tt)
        elems.append(Spacer(1, 0.2*cm))

    # Mesures préventives PCO / CLIENT
    if audit.mesures:
        elems.append(Paragraph("<b>Mesures préventives et recommandations :</b>", s_h2))
        mp_data = [['Mesure préventive', 'PCO', 'Client']]
        for i, m in enumerate(audit.mesures, 1):
            mp_data.append([
                f"{i}. {m.get('mesure','')}",
                Paragraph('<b>☑</b>' if m.get('pco') else '☐',
                          ParagraphStyle('mpck', parent=styles['Normal'], fontSize=10, alignment=TA_CENTER)),
                Paragraph('<b>☑</b>' if m.get('client') else '☐',
                          ParagraphStyle('mpck2', parent=styles['Normal'], fontSize=10, alignment=TA_CENTER)),
            ])
        tmp = Table(mp_data, colWidths=[14*cm, 1.5*cm, 2*cm])
        tmp.setStyle(TableStyle([
            ('BACKGROUND',(0,0),(-1,0),colors.HexColor('#1e293b')),
            ('TEXTCOLOR',(0,0),(-1,0),colors.white), ('FONTNAME',(0,0),(-1,0),'Helvetica-Bold'),
            ('FONTSIZE',(0,0),(-1,-1),8), ('GRID',(0,0),(-1,-1),0.4,colors.grey),
            ('ROWBACKGROUNDS',(0,1),(-1,-1),[colors.white, colors.HexColor('#f9f9f9')]),
            ('PADDING',(0,0),(-1,-1),5), ('VALIGN',(0,0),(-1,-1),'MIDDLE'),
            ('ALIGN',(1,0),(-1,-1),'CENTER'),
        ]))
        elems.append(tmp)
        elems.append(Spacer(1, 0.2*cm))

    if audit.frequence:
        elems.append(Paragraph(f"<b>Fréquence d'intervention recommandée :</b> {audit.frequence}", s_n))
    if audit.prochaine_visite:
        elems.append(Paragraph(f"<b>Prochaine visite de contrôle prévue :</b> {audit.prochaine_visite.strftime('%d/%m/%Y')}", s_n))
    elems.append(Spacer(1, 0.4*cm))

    # ── Recommandations ──
    if audit.recommandations:
        elems.append(Paragraph("6. RECOMMANDATIONS", s_h1))
        elems.append(Paragraph(audit.recommandations.replace('\n','<br/>'), s_n))
        elems.append(Spacer(1, 0.4*cm))

    # ── AMDEC — analyse des risques ──
    if audit.amdec_fiches:
        elems.append(Paragraph("7. AMDEC — ANALYSE DES MODES DE DÉFAILLANCE", s_h1))
        amdec_data = [['Mode de défaillance', 'G', 'F', 'D', 'Criticité', 'Actions correctives']]
        for f in sorted(audit.amdec_fiches, key=lambda x: x.criticite, reverse=True):
            amdec_data.append([
                Paragraph(f.mode_defaillance or '—', s_n),
                str(f.gravite), str(f.frequence), str(f.detectabilite),
                Paragraph(f"<b>{f.criticite}</b> ({f.niveau[0]})", s_n),
                Paragraph(f.actions_correctives or '—', s_n),
            ])
        tamdec = Table(amdec_data, colWidths=[5*cm, 1*cm, 1*cm, 1*cm, 3*cm, 6.5*cm])
        tamdec.setStyle(TableStyle([
            ('BACKGROUND',(0,0),(-1,0),colors.HexColor('#1e293b')),
            ('TEXTCOLOR',(0,0),(-1,0),colors.white), ('FONTNAME',(0,0),(-1,0),'Helvetica-Bold'),
            ('FONTSIZE',(0,0),(-1,-1),8), ('GRID',(0,0),(-1,-1),0.4,colors.grey),
            ('PADDING',(0,0),(-1,-1),4), ('VALIGN',(0,0),(-1,-1),'MIDDLE'),
            ('ALIGN',(1,0),(3,-1),'CENTER'),
            ('ROWBACKGROUNDS',(0,1),(-1,-1),[colors.white, colors.HexColor('#f9f9f9')]),
        ]))
        elems.append(tamdec)
        elems.append(Spacer(1, 0.4*cm))

    # ── Zone de signature ──
    elems.append(Spacer(1, 0.4*cm))
    sig_data = [
        ['Nom & Date — Rédacteur (PCO)', 'Signature client'],
        ['', ''],
        ['\n\n\n', '\n\n\n'],
    ]
    tsig = Table(sig_data, colWidths=[8.75*cm, 8.75*cm])
    tsig.setStyle(TableStyle([
        ('FONTNAME',(0,0),(-1,0),'Helvetica-Bold'), ('FONTSIZE',(0,0),(-1,-1),8),
        ('GRID',(0,0),(-1,-1),0.4,colors.grey), ('PADDING',(0,0),(-1,-1),6),
        ('BACKGROUND',(0,0),(-1,0),colors.HexColor('#f0f6fa')),
        ('ROWHEIGHT',(0,2),(-1,2),60),
    ]))
    elems.append(tsig)

    # ── Pied de page ──
    elems.append(Spacer(1, 0.6*cm))
    date_doc = audit.date_finalisation or audit.created_at
    elems.append(Paragraph(
        f"Document établi le {date_doc.strftime('%d/%m/%Y')} — {audit.reference} — {soc}",
        s_sm))

    doc.build(elems)
    buf.seek(0)
    return buf

# ─── GÉOCODAGE & OPTIMISATION TOURNÉE ────────────────────────────────────────

def _geocoder_avec_ctx(client_id):
    """Lance le géocodage d'un client dans un app_context (pour les threads)."""
    try:
        with app.app_context():
            c = Client.query.get(client_id)
            if c:
                _geocoder_client(c)
    except Exception:
        pass

def _geocoder_client(client, force=False):
    """Géocode l'adresse d'un client via Nominatim (OpenStreetMap). Met à jour lat/lng.
    force=True : recalcule même si des coordonnées existent déjà (ex. adresse modifiée)."""
    if client.latitude and client.longitude and not force:
        return True  # déjà géocodé
    if not client.adresse and not client.ville:
        return False  # pas d'adresse à géocoder
    adresse = ' '.join(filter(None, [client.adresse, client.code_postal, client.ville, 'France']))
    try:
        req = urllib.request.Request(
            f"https://nominatim.openstreetmap.org/search?q={urllib.request.quote(adresse)}&format=json&limit=1",
            headers={'User-Agent': 'AgendaHPS/1.0'}
        )
        with urllib.request.urlopen(req, timeout=5) as resp:
            data = json.loads(resp.read())
            if data:
                client.latitude = float(data[0]['lat'])
                client.longitude = float(data[0]['lon'])
                db.session.commit()
                return True
    except Exception:
        pass
    return False

def _haversine(lat1, lon1, lat2, lon2):
    """Distance à vol d'oiseau en km entre deux points GPS."""
    import math
    R = 6371
    d = math.radians
    a = (math.sin((d(lat2)-d(lat1))/2)**2 +
         math.cos(d(lat1)) * math.cos(d(lat2)) * math.sin((d(lon2)-d(lon1))/2)**2)
    return R * 2 * math.asin(math.sqrt(a))

def _optimiser_tournee(points, depart_lat=None, depart_lon=None):
    """Algorithme du plus proche voisin (TSP heuristique)."""
    if not points:
        return []
    remaining = list(points)
    route = []
    # Point de départ : adresse fournie ou premier point de la liste
    if depart_lat and depart_lon:
        cur_lat, cur_lon = depart_lat, depart_lon
    else:
        first = remaining.pop(0)
        route.append(first)
        cur_lat, cur_lon = first['lat'], first['lon']
    while remaining:
        nearest = min(remaining, key=lambda p: _haversine(cur_lat, cur_lon, p['lat'], p['lon']))
        route.append(nearest)
        cur_lat, cur_lon = nearest['lat'], nearest['lon']
        remaining.remove(nearest)
    return route

DETOUR_MAX_KM = 30   # seuil de détour maximum pour proposer une date

def _suggerer_dates(client, nb=8, horizon=60):
    """Retourne les meilleures dates (dans les <horizon> prochains jours) où une tournée
    est déjà planifiée ET où le client peut être intégré avec moins de DETOUR_MAX_KM de détour.
    Le détour est estimé par la distance au stop existant le plus proche ce jour-là."""
    if not client.latitude or not client.longitude:
        _geocoder_client(client)

    today = datetime.now().date()
    candidats = []

    for delta in range(1, horizon + 1):
        jour = today + timedelta(days=delta)
        if jour.weekday() == 6:
            continue

        inter_jour = Intervention.query.filter(
            db.func.date(Intervention.date_planifiee) == jour,
            Intervention.statut.in_(['planifiee', 'en_cours'])
        ).all()

        if not inter_jour:
            continue

        nb_inter = len(inter_jour)

        # Sans coordonnées client → règle des 30 km non vérifiable → date non proposée
        if not client.latitude or not client.longitude:
            continue

        # Distance au stop le plus proche (meilleure approximation du détour)
        stops_geocodes = [
            (i.client.latitude, i.client.longitude)
            for i in inter_jour
            if i.client.latitude and i.client.longitude
        ]
        if not stops_geocodes:
            continue   # stops non géocodés → règle des 30 km non vérifiable → ignoré

        detour_km = min(
            _haversine(client.latitude, client.longitude, lat, lon)
            for lat, lon in stops_geocodes
        )

        # Filtrer : détour trop grand → date non proposée
        if detour_km > DETOUR_MAX_KM:
            continue

        # Score : plus le détour est petit, meilleur est le score
        score = max(0, round(100 - detour_km * (100 / DETOUR_MAX_KM)))
        if nb_inter > 6:
            score = max(0, score - (nb_inter - 6) * 5)

        candidats.append({
            'date':      jour,
            'score':     score,
            'nb_inter':  nb_inter,
            'detour_km': round(detour_km, 1),
        })

    candidats.sort(key=lambda x: (-x['score'], x['date']))
    return candidats[:nb]

# ─── ROUTES AUTH ──────────────────────────────────────────────────────────────

@app.route('/')
def index():
    return redirect(url_for('dashboard') if current_user.is_authenticated else url_for('login'))


# ══════════════════════════════════════════════════════════════
#  PWA — Service Worker, Manifest, page offline
# ══════════════════════════════════════════════════════════════

@app.route('/sw.js')
def service_worker():
    """Sert le Service Worker depuis /sw.js avec les bons headers."""
    from flask import make_response, send_from_directory
    resp = make_response(send_from_directory('static', 'sw.js'))
    resp.headers['Content-Type']          = 'application/javascript'
    resp.headers['Service-Worker-Allowed'] = '/'
    resp.headers['Cache-Control']          = 'no-cache'
    return resp


@app.route('/manifest.json')
def manifest():
    """Manifest PWA pour l'installation sur mobile/tablette."""
    from flask import make_response
    data = {
        "name":             "HPS3D — Agenda",
        "short_name":       "HPS3D",
        "description":      "Agenda et bons d'intervention Hygiene Pro Services 3D",
        "start_url":        "/",
        "display":          "standalone",
        "background_color": "#0a1628",
        "theme_color":      "#1AABE3",
        "orientation":      "portrait-primary",
        "icons": [
            {"src": "/static/logo.png", "sizes": "192x192", "type": "image/png"},
            {"src": "/static/logo.png", "sizes": "512x512", "type": "image/png"}
        ]
    }
    resp = make_response(jsonify(data))
    resp.headers['Cache-Control'] = 'no-cache'
    return resp


@app.route('/visionneuse')
def visionneuse():
    """Visionneuse PDF / image pour téléphone (appli installée sur l'écran
    d'accueil) : affiche le document avec une barre « ← Retour », Partager et
    Télécharger, au lieu du lecteur plein écran d'où l'on ne pouvait pas revenir.
    Pas de connexion requise ici : la page ne fait que recharger `src` avec la
    session de l'utilisateur (bon, audit, portail client…), qui garde ses propres
    contrôles d'accès. `src` doit être un chemin interne à l'appli."""
    src = (request.args.get('src') or '').strip()
    if not src.startswith('/') or src.startswith('//') or '\\' in src or '\n' in src:
        abort(400)
    titre = (request.args.get('titre') or '').strip()[:80]
    return render_template('visionneuse.html', src=src, titre=titre)


@app.route('/offline')
def offline_page():
    """Page de fallback quand l'utilisateur est hors-ligne."""
    return render_template('offline.html')


# ══════════════════════════════════════════════════════════════
#  API offline — CSRF token et upload photo JSON
# ══════════════════════════════════════════════════════════════

@app.route('/api/csrf-token')
@login_required
def api_csrf_token():
    """Retourne un token CSRF frais pour la synchronisation offline."""
    from flask_wtf.csrf import generate_csrf
    return jsonify({'csrf_token': generate_csrf()})


@app.route('/api/bons/<int:id>/photos', methods=['POST'])
@login_required
def api_bon_photo_json(id):
    """
    Endpoint JSON pour l'upload de photo (utilisé par le mode offline et le JS online).
    Corps attendu : { "nom": str, "data": str (dataURL base64), "mimetype": str }
    """
    b = BonIntervention.query.get_or_404(id)
    payload = request.get_json(silent=True)
    if not payload:
        return jsonify({'error': 'JSON requis'}), 400

    nom      = payload.get('nom', 'photo.jpg')
    data_raw = payload.get('data', '')
    mimetype = payload.get('mimetype', 'image/jpeg')

    if not data_raw:
        return jsonify({'error': 'Données image manquantes'}), 400

    # Décoder le base64 (accepte "data:image/jpeg;base64,..." et raw base64)
    try:
        raw = base64.b64decode(data_raw.split(',', 1)[1] if ',' in data_raw else data_raw)
    except Exception:
        return jsonify({'error': 'Base64 invalide'}), 400

    # Correction orientation EXIF
    img_bytes = _corriger_orientation(raw)
    data_b64  = base64.b64encode(img_bytes).decode('utf-8')

    photo = BonPhoto(bon_id=id, nom=nom, data=data_b64, mimetype='image/jpeg')
    db.session.add(photo)
    db.session.commit()

    return jsonify({
        'success':    True,
        'photo_id':   photo.id,
        'created_at': photo.created_at.isoformat(),
    })

@app.route('/login', methods=['GET', 'POST'])
@limiter.limit("10 per minute", methods=["POST"], error_message="Trop de tentatives. Réessayez dans 1 minute.")
def login():
    if current_user.is_authenticated:
        return redirect(url_for('dashboard'))
    if request.method == 'POST':
        u = User.query.filter_by(username=request.form.get('username')).first()
        if u and u.check_password(request.form.get('password', '')):
            login_user(u, remember='remember' in request.form)
            flash(f'Bienvenue, {u.nom or u.username} !', 'success')
            next_url = request.args.get('next')
            if next_url and _is_safe_redirect_url(next_url):
                return redirect(next_url)
            return redirect(url_for('dashboard'))
        flash('Identifiant ou mot de passe incorrect.', 'danger')
    return render_template('login.html')

@app.route('/login/mot-de-passe-oublie', methods=['GET', 'POST'])
@limiter.limit("5 per minute", methods=["POST"], error_message="Trop de tentatives. Réessayez dans 1 minute.")
def login_reset_request():
    if request.method == 'POST':
        username = request.form.get('username', '').strip()
        u = User.query.filter_by(username=username).first()
        # Message neutre dans tous les cas (sécurité : ne pas révéler si le compte/email existe)
        if u and u.email:
            reset_tok = secrets.token_urlsafe(48)
            u.reset_token = reset_tok
            u.reset_token_expiry = datetime.utcnow() + timedelta(hours=1)
            db.session.commit()
            reset_url = url_for('login_reset_confirm', reset_token=reset_tok, _external=True)
            threading.Thread(target=lambda: envoyer_email_reset_admin(u, reset_url), daemon=True).start()
        flash("Si ce compte a un email associé, vous recevrez un lien de réinitialisation sous quelques minutes.", 'info')
        return redirect(url_for('login'))
    return render_template('login.html', mode='reset_request')

@app.route('/login/reset/<reset_token>', methods=['GET', 'POST'])
@limiter.limit("10 per minute", methods=["POST"], error_message="Trop de tentatives. Réessayez dans 1 minute.")
def login_reset_confirm(reset_token):
    u = User.query.filter_by(reset_token=reset_token).first()
    if not u or not u.reset_token_expiry or u.reset_token_expiry < datetime.utcnow():
        flash("Ce lien de réinitialisation est invalide ou expiré. Veuillez refaire une demande.", 'danger')
        return redirect(url_for('login_reset_request'))
    if request.method == 'POST':
        pwd  = request.form.get('password', '')
        cpwd = request.form.get('confirm_password', '')
        if len(pwd) < 8:
            flash('Mot de passe trop court (8 caractères minimum).', 'danger')
        elif pwd != cpwd:
            flash('Les mots de passe ne correspondent pas.', 'danger')
        else:
            u.set_password(pwd)
            u.reset_token = None
            u.reset_token_expiry = None
            db.session.commit()
            flash('Mot de passe mis à jour. Vous pouvez maintenant vous connecter.', 'success')
            return redirect(url_for('login'))
    return render_template('login.html', mode='reset_confirm', reset_token=reset_token)

@app.route('/logout')
@login_required
def logout():
    logout_user()
    flash('Déconnexion réussie.', 'info')
    return redirect(url_for('login'))

# ─── DASHBOARD ────────────────────────────────────────────────────────────────

@app.route('/dashboard')
@login_required
def dashboard():
    today = datetime.now().date()
    stats = dict(
        clients=Client.query.filter_by(actif=True).count(),
        auj=Intervention.query.filter(
            db.func.date(Intervention.date_planifiee) == today,
            Intervention.statut.in_(['planifiee', 'en_cours'])).count(),
        semaine=Intervention.query.filter(
            Intervention.date_planifiee.between(datetime.now(),
                                                datetime.now() + timedelta(days=7)),
            Intervention.statut.in_(['planifiee', 'en_cours'])).count(),
        bons_brouillon=BonIntervention.query.filter_by(statut='brouillon').count(),
        urgentes=Intervention.query.filter_by(priorite='urgente', statut='planifiee').count(),
    )
    prochaines = Intervention.query.options(joinedload(Intervention.client)).filter(
        Intervention.date_planifiee >= datetime.now(),
        Intervention.statut.in_(['planifiee', 'en_cours'])
    ).order_by(Intervention.date_planifiee).limit(8).all()

    # Alertes de continuité : suivi laissé au dernier passage pour les
    # clients dont une intervention est prévue demain
    demain = today + timedelta(days=1)
    inter_demain = Intervention.query.filter(
        db.func.date(Intervention.date_planifiee) == demain,
        Intervention.statut.in_(['planifiee', 'en_cours'])
    ).order_by(Intervention.date_planifiee).all()

    alertes_suivi = []
    for i in inter_demain:
        dernier_bon = BonIntervention.query.join(Intervention).filter(
            Intervention.client_id == i.client_id,
            Intervention.id != i.id,
            BonIntervention.statut.in_(['finalise', 'envoye', 'signe']),
        ).order_by(BonIntervention.date_finalisation.desc()).first()
        dernier_audit = AuditClient.query.filter_by(
            client_id=i.client_id, statut='finalise'
        ).order_by(AuditClient.date_audit.desc()).first()

        points = []
        if dernier_bon and (dernier_bon.recommandations or '').strip():
            points.append(('Recommandations du dernier bon', dernier_bon.recommandations.strip()))
        if dernier_audit:
            if (dernier_audit.non_conformites or '').strip():
                points.append(('Non-conformités du dernier audit', dernier_audit.non_conformites.strip()))
            if (dernier_audit.mesures_preventives or '').strip():
                points.append(('Mesures préventives à vérifier', dernier_audit.mesures_preventives.strip()))
            if (dernier_audit.recommandations or '').strip():
                points.append(('Recommandations du dernier audit', dernier_audit.recommandations.strip()))
        if points:
            alertes_suivi.append({'intervention': i, 'points': points})

    return render_template('dashboard.html', stats=stats, prochaines=prochaines,
                           alertes_suivi=alertes_suivi)

# ─── CLIENTS ──────────────────────────────────────────────────────────────────

@app.route('/clients')
@login_required
def clients_liste():
    q = request.args.get('q', '')
    query = Client.query
    if q:
        query = query.filter(db.or_(
            Client.nom.ilike(f'%{q}%'), Client.prenom.ilike(f'%{q}%'),
            Client.email.ilike(f'%{q}%'), Client.telephone.ilike(f'%{q}%'),
            Client.societe.ilike(f'%{q}%'), Client.reference.ilike(f'%{q}%'),
        ))
    clients = query.order_by(Client.nom).all()
    return render_template('clients/index.html', clients=clients, q=q)

@app.route('/clients/nouveau', methods=['GET', 'POST'])
@login_required
def client_nouveau():
    if request.method == 'POST':
        c = Client(
            reference=next_ref(Client, 'CLT'),
            nom=request.form['nom'].strip(),
            prenom=request.form.get('prenom','').strip(),
            email=request.form.get('email','').strip(),
            telephone=request.form.get('telephone','').strip(),
            telephone2=request.form.get('telephone2','').strip(),
            adresse=request.form.get('adresse','').strip(),
            ville=request.form.get('ville','').strip(),
            code_postal=request.form.get('code_postal','').strip(),
            type_client=request.form.get('type_client','particulier'),
            societe=request.form.get('societe','').strip(),
            siret_client=request.form.get('siret_client','').strip(),
            notes=request.form.get('notes','').strip(),
        )
        db.session.add(c)
        db.session.commit()
        # Géocoder l'adresse en arrière-plan dès la création
        if c.adresse or c.ville:
            threading.Thread(target=lambda: _geocoder_avec_ctx(c.id), daemon=True).start()

        if request.form.get('planif_auto') and request.form.get('date_inter'):
            try:
                di = datetime.strptime(request.form['date_inter'], '%Y-%m-%dT%H:%M')
                inter = Intervention(
                    reference=next_ref(Intervention, 'INT'),
                    client_id=c.id,
                    titre=request.form.get('titre_inter', f'Première intervention — {c.nom_affichage}'),
                    description=request.form.get('desc_inter','').strip(),
                    type_intervention=request.form.get('type_inter','').strip(),
                    priorite=request.form.get('priorite_inter','normale'),
                    date_planifiee=di,
                    duree_estimee=int(request.form.get('duree_inter', 60) or 60),
                    technicien=request.form.get('technicien_inter','').strip(),
                )
                db.session.add(inter)
                db.session.commit()
                flash(f'Client {c.nom_affichage} créé + intervention planifiée ({inter.reference}).', 'success')
            except Exception as e:
                flash(f'Client créé, erreur planification : {e}', 'warning')
        else:
            flash(f'Client {c.nom_affichage} créé — Réf. {c.reference}', 'success')
        return redirect(url_for('client_detail', id=c.id))

    techniciens = get_param('techniciens', '')
    types_inter = get_param('types_intervention', '')
    return render_template('clients/create.html', client=None,
                           techniciens=techniciens, types_inter=types_inter)

LIMIT_INTERVENTIONS_FICHE_CLIENT = 100  # au-delà, affichage limité par défaut (fiches volumineuses type AMSOM)

@app.route('/clients/<int:id>', methods=['GET'])
@login_required
def client_detail(id):
    c = Client.query.get_or_404(id)
    total_interventions = Intervention.query.filter_by(client_id=id).count()
    voir_tout_historique = request.args.get('tout') == '1'
    inter_q = (Intervention.query.options(joinedload(Intervention.bon),
                                           joinedload(Intervention.portal_contact))
               .filter_by(client_id=id)
               .order_by(Intervention.date_planifiee.desc()))
    if not voir_tout_historique:
        inter_q = inter_q.limit(LIMIT_INTERVENTIONS_FICHE_CLIENT)
    interventions = inter_q.all()
    lien = url_for('portail_access', token=c.access_token, _external=True)
    annee = datetime.now().year
    # Documents déjà associés à ce client
    assoc_ids = {cd.document_id for cd in c.doc_associations}
    # Documents disponibles (pas encore associés)
    all_docs = DocumentTechnique.query.order_by(
        DocumentTechnique.type_prestation, DocumentTechnique.type_doc, DocumentTechnique.nom
    ).all()
    docs_dispo = [d for d in all_docs if d.id not in assoc_ids]
    patrimoine_count = PatrimoineLogement.query.filter_by(client_id=id).count()
    return render_template('clients/detail.html', client=c,
                           interventions=interventions, lien_portail=lien,
                           types_prestation=TYPES_PRESTATION, annee=annee,
                           docs_dispo=docs_dispo, patrimoine_count=patrimoine_count,
                           total_interventions=total_interventions,
                           voir_tout_historique=voir_tout_historique,
                           limite_interventions=LIMIT_INTERVENTIONS_FICHE_CLIENT)

@app.route('/clients/<int:id>/export-bons')
@login_required
def client_export_bons(id):
    """Export CSV des bons d'intervention de ce client : numéro de BT, type
    d'intervention, date d'intervention, n° de commande client — trié par
    numéro de BT."""
    c = Client.query.get_or_404(id)
    bons = (BonIntervention.query
            .join(Intervention, BonIntervention.intervention_id == Intervention.id)
            .filter(Intervention.client_id == id)
            .order_by(BonIntervention.numero)
            .all())

    buffer = io.StringIO()
    buffer.write('﻿')  # BOM : Excel détecte l'UTF-8 et affiche correctement les accents
    writer = csv.writer(buffer, delimiter=';')
    writer.writerow(['Numéro de BT', "Type d'intervention", "Date d'intervention", 'N° de commande'])
    for b in bons:
        writer.writerow([
            b.numero,
            b.intervention.type_intervention or '',
            b.intervention.date_planifiee.strftime('%d/%m/%Y') if b.intervention.date_planifiee else '',
            b.intervention.numero_bon_commande or '',
        ])

    nom_fichier = ''.join(ch if ch.isalnum() else '_' for ch in c.nom_affichage).strip('_') or 'client'
    resp = Response(buffer.getvalue(), mimetype='text/csv')
    resp.headers['Content-Disposition'] = f'attachment; filename="bons_{nom_fichier}.csv"'
    return resp

MAX_RAPPORTS_PDF_EXPORT = 60  # limite de sécurité pour éviter un export trop long (timeout serveur)

@app.route('/clients/<int:id>/export-rapports-pdf')
@login_required
def client_export_rapports_pdf(id):
    """Regroupe en un seul PDF les rapports d'intervention (bons) des
    interventions réalisées (terminées) de ce client, triés par date.
    Filtrable sur une période via ?debut=YYYY-MM-DD&fin=YYYY-MM-DD
    (l'un ou l'autre, ou les deux, sont optionnels)."""
    c = Client.query.get_or_404(id)
    if not PDF_OK or not PDF_MERGE_OK:
        flash("Export PDF indisponible (bibliothèque manquante sur le serveur).", 'danger')
        return redirect(url_for('client_detail', id=id))

    debut_str = request.args.get('debut', '').strip()
    fin_str = request.args.get('fin', '').strip()

    q = Intervention.query.options(joinedload(Intervention.bon)).filter(
        Intervention.client_id == id, Intervention.statut == 'terminee')
    try:
        if debut_str:
            q = q.filter(Intervention.date_planifiee >= datetime.strptime(debut_str, '%Y-%m-%d'))
        if fin_str:
            fin_dt = datetime.strptime(fin_str, '%Y-%m-%d') + timedelta(days=1)  # fin de journée incluse
            q = q.filter(Intervention.date_planifiee < fin_dt)
    except ValueError:
        flash('Dates invalides.', 'danger')
        return redirect(url_for('client_detail', id=id))

    interventions = q.order_by(Intervention.date_planifiee).all()

    total_avec_bon = sum(1 for i in interventions if i.bon)
    tronque = total_avec_bon > MAX_RAPPORTS_PDF_EXPORT

    try:
        writer = PdfWriter()
        nb_ajoutes = 0
        for i in interventions:
            if not i.bon:
                continue
            if nb_ajoutes >= MAX_RAPPORTS_PDF_EXPORT:
                break
            try:
                buf = generer_pdf(i.bon, inclure_photos=False, inclure_logos=False)
                reader = PdfReader(buf)
                for page in reader.pages:
                    writer.add_page(page)
                nb_ajoutes += 1
            except Exception:
                pass  # on ignore un bon qui ne génère pas correctement, sans bloquer les autres

        if nb_ajoutes == 0:
            flash("Aucun rapport d'intervention terminée à exporter pour cette période.", 'warning')
            return redirect(url_for('client_detail', id=id))

        out = io.BytesIO()
        writer.write(out)
        out.seek(0)
    except Exception as e:
        flash(f"Erreur lors de la génération du PDF regroupé : {e}. "
              f"Essayez avec une période plus courte.", 'danger')
        return redirect(url_for('client_detail', id=id))

    if tronque:
        flash(f"Période trop large : seuls les {MAX_RAPPORTS_PDF_EXPORT} premiers rapports ont été inclus "
              f"(sur {total_avec_bon}). Choisissez une période plus courte pour tout récupérer.", 'warning')

    nom_fichier = ''.join(ch if ch.isalnum() else '_' for ch in c.nom_affichage).strip('_') or 'client'
    suffixe = ''
    if debut_str or fin_str:
        suffixe = '_' + (debut_str or '...') + '_' + (fin_str or '...')
    return send_file(out, download_name=f"rapports_interventions_{nom_fichier}{suffixe}.pdf",
                     mimetype='application/pdf', as_attachment=True)

@app.route('/clients/<int:id>/patrimoine')
@login_required
def client_patrimoine(id):
    client = Client.query.get_or_404(id)

    secteur = request.args.get('secteur', '')
    commune = request.args.get('commune', '')
    type_log = request.args.get('type_log', '')
    nature = request.args.get('nature', '')
    q = request.args.get('q', '').strip()
    page = request.args.get('page', 1, type=int)

    query = PatrimoineLogement.query.filter_by(client_id=id)
    if secteur:
        query = query.filter(PatrimoineLogement.secteur == secteur)
    if commune:
        query = query.filter(PatrimoineLogement.commune == commune)
    if type_log:
        query = query.filter(PatrimoineLogement.type_logement == type_log)
    if nature:
        query = query.filter(PatrimoineLogement.nature_batiment == nature)
    if q:
        query = query.filter(db.or_(
            PatrimoineLogement.batiment.ilike(f'%{q}%'),
            PatrimoineLogement.voirie.ilike(f'%{q}%'),
            PatrimoineLogement.numero_logement.ilike(f'%{q}%'),
            PatrimoineLogement.code_batiment.ilike(f'%{q}%'),
            PatrimoineLogement.module.ilike(f'%{q}%'),
            PatrimoineLogement.programme.ilike(f'%{q}%'),
            PatrimoineLogement.tranche.ilike(f'%{q}%'),
            PatrimoineLogement.code_escalier.ilike(f'%{q}%'),
            PatrimoineLogement.numero_voirie.ilike(f'%{q}%'),
        ))

    pagination = query.order_by(
        PatrimoineLogement.commune, PatrimoineLogement.batiment, PatrimoineLogement.numero_logement
    ).paginate(page=page, per_page=100, error_out=False)

    secteurs = [r[0] for r in db.session.query(PatrimoineLogement.secteur)
                .filter_by(client_id=id).distinct().order_by(PatrimoineLogement.secteur).all() if r[0]]
    communes = [r[0] for r in db.session.query(PatrimoineLogement.commune)
                .filter_by(client_id=id).distinct().order_by(PatrimoineLogement.commune).all() if r[0]]
    types_log = [r[0] for r in db.session.query(PatrimoineLogement.type_logement)
                .filter_by(client_id=id).distinct().order_by(PatrimoineLogement.type_logement).all() if r[0]]
    natures = [r[0] for r in db.session.query(PatrimoineLogement.nature_batiment)
                .filter_by(client_id=id).distinct().order_by(PatrimoineLogement.nature_batiment).all() if r[0]]
    total = PatrimoineLogement.query.filter_by(client_id=id).count()

    return render_template('clients/patrimoine.html', client=client, pagination=pagination,
                           logements=pagination.items, secteurs=secteurs, communes=communes,
                           types_log=types_log, natures=natures,
                           secteur=secteur, commune=commune, type_log=type_log, nature=nature,
                           q=q, total=total)

@app.route('/clients/<int:id>/modifier', methods=['GET', 'POST'])
@login_required
def client_modifier(id):
    c = Client.query.get_or_404(id)
    if request.method == 'POST':
        # Détecter si l'adresse change (pour forcer le recalcul GPS)
        adresse_avant = (c.adresse or '') + (c.ville or '') + (c.code_postal or '')
        c.nom = request.form['nom'].strip()
        c.prenom = request.form.get('prenom','').strip()
        c.email = request.form.get('email','').strip()
        c.telephone = request.form.get('telephone','').strip()
        c.telephone2 = request.form.get('telephone2','').strip()
        c.adresse = request.form.get('adresse','').strip()
        c.ville = request.form.get('ville','').strip()
        c.code_postal = request.form.get('code_postal','').strip()
        c.type_client = request.form.get('type_client','particulier')
        c.societe = request.form.get('societe','').strip()
        c.siret_client = request.form.get('siret_client','').strip()
        c.notes = request.form.get('notes','').strip()
        adresse_apres = (c.adresse or '') + (c.ville or '') + (c.code_postal or '')
        if adresse_avant != adresse_apres:
            # Adresse modifiée → effacer les anciennes coordonnées pour recalcul à la prochaine tournée
            c.latitude = None
            c.longitude = None
        db.session.commit()
        flash('Fiche client mise à jour.', 'success')
        return redirect(url_for('client_detail', id=id))
    techniciens = get_param('techniciens', '')
    types_inter = get_param('types_intervention', '')
    return render_template('clients/create.html', client=c,
                           techniciens=techniciens, types_inter=types_inter)

@app.route('/clients/<int:id>/supprimer', methods=['POST'])
@login_required
def client_supprimer(id):
    c = Client.query.get_or_404(id)
    c.actif = False
    db.session.commit()
    flash(f'Client {c.nom_affichage} désactivé.', 'info')
    return redirect(url_for('clients_liste'))

def _purger_donnees_client(client):
    """Supprime définitivement toutes les données rattachées à un client
    (interventions, bons, photos, audits, fiches AMDEC, documents techniques
    associés, plans d'appâtage, contrats, patrimoine, interlocuteurs du
    portail) puis le client lui-même. Ne fait pas de commit : à appeler dans
    un bloc try/except qui commit ou rollback en cas d'erreur."""
    client_id = client.id

    intervention_ids = [r[0] for r in db.session.query(Intervention.id)
                         .filter(Intervention.client_id == client_id).all()]
    bon_ids = [r[0] for r in db.session.query(BonIntervention.id)
               .filter(BonIntervention.intervention_id.in_(intervention_ids)).all()] \
        if intervention_ids else []
    audit_ids = [r[0] for r in db.session.query(AuditClient.id)
                 .filter(AuditClient.client_id == client_id).all()]
    outlook_event_ids = [r[0] for r in db.session.query(Intervention.outlook_event_id)
                          .filter(Intervention.client_id == client_id,
                                  Intervention.outlook_event_id.isnot(None)).all()] \
        if intervention_ids else []

    # Photos des bons d'intervention
    if bon_ids:
        BonPhoto.query.filter(BonPhoto.bon_id.in_(bon_ids)).delete(synchronize_session=False)

    # Fiches AMDEC liées au client, à l'un de ses audits ou à l'un de ses bons
    amdec_filtre = (AmdecFiche.client_id == client_id)
    if audit_ids:
        amdec_filtre = db.or_(amdec_filtre, AmdecFiche.audit_id.in_(audit_ids))
    if bon_ids:
        amdec_filtre = db.or_(amdec_filtre, AmdecFiche.bon_id.in_(bon_ids))
    AmdecFiche.query.filter(amdec_filtre).delete(synchronize_session=False)

    # Documents techniques associés, plans d'appâtage, contrats, patrimoine
    ClientDocument.query.filter_by(client_id=client_id).delete(synchronize_session=False)
    PlanAppatage.query.filter_by(client_id=client_id).delete(synchronize_session=False)
    ContratClient.query.filter_by(client_id=client_id).delete(synchronize_session=False)
    PatrimoineLogement.query.filter_by(client_id=client_id).delete(synchronize_session=False)

    if intervention_ids:
        # Notes rapides : on détache plutôt que supprimer, pour garder une trace
        NoteRapide.query.filter(NoteRapide.intervention_id.in_(intervention_ids)) \
            .update({NoteRapide.intervention_id: None}, synchronize_session=False)
        # Toute intervention (même d'un autre dossier) qui pointerait encore
        # vers l'une de ces interventions comme origine de passage
        Intervention.query.filter(Intervention.intervention_origine_id.in_(intervention_ids)) \
            .update({Intervention.intervention_origine_id: None}, synchronize_session=False)

    # Demandes clients (fiches de contact) : on garde la trace, détachée du client
    demande_filtre = (DemandeClient.client_id == client_id)
    if intervention_ids:
        demande_filtre = db.or_(demande_filtre, DemandeClient.intervention_id.in_(intervention_ids))
    if audit_ids:
        demande_filtre = db.or_(demande_filtre, DemandeClient.audit_id.in_(audit_ids))
    DemandeClient.query.filter(demande_filtre).update(
        {DemandeClient.client_id: None, DemandeClient.intervention_id: None, DemandeClient.audit_id: None},
        synchronize_session=False)

    # Bons d'intervention puis interventions
    if bon_ids:
        BonIntervention.query.filter(BonIntervention.id.in_(bon_ids)).delete(synchronize_session=False)
    if intervention_ids:
        Intervention.query.filter(Intervention.id.in_(intervention_ids)).delete(synchronize_session=False)

    # Propositions techniques (liées aux audits du client)
    PropositionTechnique.query.filter(PropositionTechnique.client_id == client_id).delete(synchronize_session=False)
    if audit_ids:
        PropositionTechnique.query.filter(PropositionTechnique.audit_id.in_(audit_ids)).delete(synchronize_session=False)

    # Audits du client
    if audit_ids:
        AuditClient.query.filter(AuditClient.id.in_(audit_ids)).delete(synchronize_session=False)

    # Interlocuteurs du portail (et références croisées "visible comme")
    portal_ids = [r[0] for r in db.session.query(PortalContact.id)
                  .filter(PortalContact.client_id == client_id).all()]
    if portal_ids:
        PortalContact.query.filter(PortalContact.visible_comme_id.in_(portal_ids)) \
            .update({PortalContact.visible_comme_id: None}, synchronize_session=False)
        PortalContact.query.filter(PortalContact.id.in_(portal_ids)).delete(synchronize_session=False)

    # Le client lui-même
    db.session.delete(client)

    return outlook_event_ids

@app.route('/clients/<int:id>/supprimer-definitivement', methods=['POST'])
@login_required
def client_supprimer_definitivement(id):
    c = Client.query.get_or_404(id)
    nom = c.nom_affichage
    try:
        outlook_event_ids = _purger_donnees_client(c)
        db.session.commit()
        for oe_id in outlook_event_ids:
            _outlook_supprimer_evenement_async(oe_id)
        flash(f'Client « {nom} » et toutes ses données (interventions, bons, audits…) '
              f'ont été supprimés définitivement.', 'info')
    except Exception:
        db.session.rollback()
        flash(f"Impossible de supprimer « {nom} » : une erreur est survenue, aucune donnée n'a été modifiée.", 'danger')
    return redirect(url_for('clients_liste'))

@app.route('/clients/<int:id>/portail/activer', methods=['POST'])
@login_required
def portail_activer(id):
    c = Client.query.get_or_404(id)
    if not c.email:
        flash('Le client doit avoir une adresse email.', 'warning')
    else:
        c.portal_actif = True
        if not c.access_token:
            c.access_token = str(uuid.uuid4())
        db.session.commit()
        flash('Portail client activé. Partagez le lien avec le client.', 'success')
        # Notification de bienvenue
        lien = url_for('portail_access', token=c.access_token, _external=True)
        _notif_async(c.id,
            "Votre espace client est prêt !",
            "Bienvenue",
            f"Votre espace client personnel vient d'être activé.\n"
            f"Vous pouvez désormais consulter vos interventions, "
            f"télécharger vos bons et signer électroniquement depuis votre espace sécurisé.",
            lien,
            sms_court=f"Bonjour {c.prenom or c.nom}, votre espace client est pret ! Acces : {lien}")
    return redirect(url_for('client_detail', id=id))

@app.route('/clients/<int:id>/portail/desactiver', methods=['POST'])
@login_required
def portail_desactiver(id):
    c = Client.query.get_or_404(id)
    c.portal_actif = False
    db.session.commit()
    flash('Portail client désactivé.', 'info')
    return redirect(url_for('client_detail', id=id))

@app.route('/clients/<int:id>/notifs/toggle', methods=['POST'])
@login_required
def client_notifs_toggle(id):
    c = Client.query.get_or_404(id)
    c.notifs_actives = not bool(c.notifs_actives)
    db.session.commit()
    etat = "activées" if c.notifs_actives else "désactivées"
    flash(f'Notifications email {etat} pour {c.nom_affichage}.', 'success')
    return redirect(url_for('client_detail', id=id))

@app.route('/clients/<int:id>/sms/toggle', methods=['POST'])
@login_required
def client_sms_toggle(id):
    c = Client.query.get_or_404(id)
    if not c.telephone and not c.telephone2:
        flash('Ce client n\'a pas de numéro de téléphone.', 'warning')
        return redirect(url_for('client_detail', id=id))
    c.sms_actif = not bool(c.sms_actif)
    db.session.commit()
    etat = "activées" if c.sms_actif else "désactivées"
    flash(f'Alertes SMS {etat} pour {c.nom_affichage}.', 'success')
    return redirect(url_for('client_detail', id=id))

@app.route('/clients/<int:id>/portail/regenerer', methods=['POST'])
@login_required
def portail_regenerer(id):
    c = Client.query.get_or_404(id)
    c.access_token = str(uuid.uuid4())
    c.portal_password_hash = None
    db.session.commit()
    flash('Lien régénéré. L\'ancien lien est invalidé.', 'success')
    return redirect(url_for('client_detail', id=id))

@app.route('/clients/<int:id>/portail/interlocuteurs/ajouter', methods=['POST'])
@login_required
def portail_contact_ajouter(id):
    c = Client.query.get_or_404(id)
    nom = request.form.get('nom', '').strip()
    email = request.form.get('email', '').strip()
    if not nom:
        flash('Indiquez un nom pour cet interlocuteur.', 'warning')
        return redirect(url_for('client_detail', id=id))
    vc_id = request.form.get('visible_comme_id', '').strip()
    visible_comme_id = int(vc_id) if vc_id else None
    if visible_comme_id:
        cible = PortalContact.query.get(visible_comme_id)
        if not cible or cible.client_id != c.id:
            visible_comme_id = None
    voit_tout = request.form.get('voit_tout') == '1'
    contact = PortalContact(client_id=c.id, nom=nom, email=email or None,
                             visible_comme_id=visible_comme_id, voit_tout=voit_tout)
    db.session.add(contact)
    db.session.commit()
    if voit_tout:
        suffixe = ' (accès à toutes les interventions/bons du client)'
    elif visible_comme_id:
        suffixe = f' (voit aussi les demandes de « {cible.nom} »)'
    else:
        suffixe = ''
    flash(f'Interlocuteur « {nom} » ajouté — un lien de connexion dédié a été créé{suffixe}.', 'success')
    return redirect(url_for('client_detail', id=id))

@app.route('/clients/portail/interlocuteurs/<int:contact_id>/voit-tout', methods=['POST'])
@login_required
def portail_contact_voit_tout(contact_id):
    contact = PortalContact.query.get_or_404(contact_id)
    cid = contact.client_id
    contact.voit_tout = not contact.voit_tout
    db.session.commit()
    if contact.voit_tout:
        flash(f'« {contact.nom} » a maintenant accès à toutes les interventions/bons du client.', 'success')
    else:
        flash(f'« {contact.nom} » ne voit plus que les demandes qui lui sont assignées.', 'success')
    return redirect(url_for('client_detail', id=cid))

@app.route('/clients/portail/interlocuteurs/<int:contact_id>/visibilite', methods=['POST'])
@login_required
def portail_contact_visibilite(contact_id):
    contact = PortalContact.query.get_or_404(contact_id)
    cid = contact.client_id
    valeur = request.form.get('visible_comme_id', '').strip()
    if valeur == 'tout':
        # Option « Voit tout » regroupée dans le même menu déroulant que les
        # autres choix de visibilité, pour n'avoir qu'un seul contrôle par
        # interlocuteur au lieu d'un interrupteur séparé + un menu.
        contact.voit_tout = True
        contact.visible_comme_id = None
        flash(f'« {contact.nom} » a maintenant accès à toutes les interventions/bons du client.', 'success')
    elif not valeur:
        contact.voit_tout = False
        contact.visible_comme_id = None
        flash(f'« {contact.nom} » ne voit plus que ses propres demandes.', 'success')
    else:
        vc_id = int(valeur)
        cible = PortalContact.query.get(vc_id)
        if not cible or cible.client_id != cid or vc_id == contact.id:
            flash('Interlocuteur cible invalide.', 'warning')
            return redirect(url_for('client_detail', id=cid))
        contact.voit_tout = False
        contact.visible_comme_id = vc_id
        flash(f'« {contact.nom} » voit désormais aussi les demandes de « {cible.nom} ».', 'success')
    db.session.commit()
    return redirect(url_for('client_detail', id=cid))

@app.route('/clients/portail/interlocuteurs/<int:contact_id>/desactiver', methods=['POST'])
@login_required
def portail_contact_desactiver(contact_id):
    contact = PortalContact.query.get_or_404(contact_id)
    cid = contact.client_id
    contact.actif = not contact.actif
    db.session.commit()
    etat = "réactivé" if contact.actif else "désactivé"
    flash(f'Accès de « {contact.nom} » {etat}.', 'success')
    return redirect(url_for('client_detail', id=cid))

@app.route('/clients/portail/interlocuteurs/<int:contact_id>/supprimer', methods=['POST'])
@login_required
def portail_contact_supprimer(contact_id):
    contact = PortalContact.query.get_or_404(contact_id)
    cid = contact.client_id
    nom = contact.nom
    db.session.delete(contact)
    db.session.commit()
    flash(f'Interlocuteur « {nom} » supprimé.', 'info')
    return redirect(url_for('client_detail', id=cid))

@app.route('/clients/portail/interlocuteurs/<int:contact_id>/acces', methods=['GET', 'POST'])
@login_required
def portail_contact_acces(contact_id):
    """Permet de choisir, parmi toutes les interventions du client, lesquelles
    sont visibles pour cet interlocuteur à accès limité (celles qui lui sont
    explicitement assignées) — sans avoir à rouvrir chaque intervention une
    par une pour changer son interlocuteur portail."""
    contact = PortalContact.query.get_or_404(contact_id)
    client = contact.client
    interventions = (Intervention.query.options(joinedload(Intervention.portal_contact))
                      .filter_by(client_id=client.id)
                      .order_by(Intervention.date_planifiee.desc()).all())
    if request.method == 'POST':
        checked_ids = {int(x) for x in request.form.getlist('intervention_ids') if x.isdigit()}
        nb = 0
        for i in interventions:
            if i.id in checked_ids:
                i.portal_contact_id = contact.id
                nb += 1
            elif i.portal_contact_id == contact.id:
                i.portal_contact_id = None
        db.session.commit()
        flash(f'Accès mis à jour pour « {contact.nom} » : {nb} intervention(s) visible(s) désormais.', 'success')
        return redirect(url_for('client_detail', id=client.id))
    return render_template('clients/portail_acces.html', contact=contact, client=client, interventions=interventions)

# ─── AGENDA / INTERVENTIONS ───────────────────────────────────────────────────

@app.route('/agenda')
@login_required
def agenda():
    return render_template('interventions/agenda.html')

@app.route('/agenda/api/events')
@login_required
def agenda_events():
    start = request.args.get('start', '')
    end   = request.args.get('end', '')
    q = Intervention.query.options(joinedload(Intervention.client))
    try:
        # FullCalendar envoie des dates ISO avec timezone ex: 2026-05-24T00:00:00+02:00
        # On extrait juste YYYY-MM-DD pour éviter les problèmes de comparaison
        if start:
            start_dt = datetime.strptime(start[:10], '%Y-%m-%d')
            q = q.filter(Intervention.date_planifiee >= start_dt)
        if end:
            end_dt = datetime.strptime(end[:10], '%Y-%m-%d')
            q = q.filter(Intervention.date_planifiee <= end_dt)
    except Exception:
        pass  # Si parsing échoue, on retourne toutes les interventions
    events = []
    for i in q.all():
        try:
            duree = int(i.duree_estimee) if i.duree_estimee else 60
            fin = i.date_planifiee + timedelta(minutes=duree)
            events.append({
                'id': i.id,
                # Titre simplifié au nom du client seul (le type est déjà porté par la
                # couleur/nuance du bloc) — le détail complet (type, technicien, passage,
                # délai curatif) reste disponible au survol et au clic, pour une lecture
                # rapide et sans surcharge sur l'agenda, surtout quand plusieurs rendez-vous
                # se chevauchent au même horaire.
                'title': i.client.nom_affichage,
                'start': i.date_planifiee.isoformat(),
                'end': fin.isoformat(),
                'color': i.couleur,
                'url': url_for('intervention_detail', id=i.id),
                'extendedProps': {
                    'statut': i.statut_label,
                    'priorite': i.priorite,
                    'client': i.client.nom_affichage,
                    'telephone': i.client.telephone or i.client.telephone2 or '',
                    'technicien': i.technicien or '',
                    'type': i.type_intervention or i.titre or '',
                    'numero_passage': i.numero_passage or 1,
                    'decompte_curatif': i.decompte_curatif,
                },
            })
        except Exception:
            pass  # ignorer les interventions corrompues

    # Événements Outlook personnels (lecture seule) — vision complète des disponibilités
    if outlook_connecte():
        oq = OutlookEvent.query
        try:
            if start:
                oq = oq.filter(OutlookEvent.fin >= datetime.strptime(start[:10], '%Y-%m-%d'))
            if end:
                oq = oq.filter(OutlookEvent.debut <= datetime.strptime(end[:10], '%Y-%m-%d'))
        except Exception:
            pass
        for ev in oq.all():
            events.append({
                'id': f'outlook-{ev.id}',
                'title': f"📅 {ev.sujet}",
                'start': ev.debut.isoformat(),
                'end': ev.fin.isoformat(),
                'color': '#8e44ad',
                'url': '',
                'extendedProps': {
                    'source': 'outlook',
                    'lieu': ev.lieu or '',
                },
            })
    return jsonify(events)

@app.route('/agenda/api/planning-suivi')
@login_required
def agenda_planning_suivi():
    """Liste légère des interventions déjà planifiées sur les prochains jours,
    avec leur adresse — utilisée par le widget « Planning actuel » affiché lors
    de la programmation d'un passage de suivi (bon d'intervention / audit), pour
    aider à choisir une date sans double-réserver un technicien ou repasser deux
    fois dans le même secteur inutilement."""
    horizon_jours = request.args.get('jours', 30, type=int)
    debut = datetime.now()
    fin = debut + timedelta(days=horizon_jours)
    q = (Intervention.query.options(joinedload(Intervention.client))
         .filter(Intervention.date_planifiee >= debut,
                 Intervention.date_planifiee <= fin,
                 Intervention.statut != 'annulee')
         .order_by(Intervention.date_planifiee.asc()))
    data = []
    for i in q.all():
        try:
            data.append({
                'date': i.date_planifiee.strftime('%d/%m/%Y'),
                'jour': i.date_planifiee.strftime('%a').capitalize(),
                'heure': i.date_planifiee.strftime('%H:%M'),
                'client': i.client.nom_affichage if i.client else '',
                'adresse': (i.adresse or (_adresse_client(i.client) if i.client else '') or ''),
                'technicien': i.technicien or '',
                'type': i.type_intervention or i.titre or '',
                'statut': i.statut_label,
            })
        except Exception:
            pass
    return jsonify(data)

@app.route('/agenda/api/calendrier-suivi')
@login_required
def agenda_calendrier_suivi():
    """Mini-calendrier de programmation d'un passage de suivi (bon / audit).
    Pour chaque jour de la fenêtre [debut, debut + jours[ : nombre de RDV déjà
    planifiés, détail des RDV, et distance (vol d'oiseau) entre le client et le
    RDV le plus proche ce jour-là. Un jour est « proche » si une tournée passe à
    moins de DETOUR_MAX_KM du client. Renvoie aussi les meilleures dates
    suggérées de la fenêtre (même score que la page de report du portail)."""
    client = Client.query.get(request.args.get('client_id', type=int) or 0)
    today = datetime.now().date()
    try:
        debut = datetime.strptime(request.args.get('debut', ''), '%Y-%m-%d').date()
    except ValueError:
        debut = today + timedelta(days=1)
    jours = min(max(request.args.get('jours', 42, type=int), 7), 92)
    fin = debut + timedelta(days=jours)

    client_geo = False
    if client:
        if not (client.latitude and client.longitude):
            _geocoder_client(client)
        client_geo = bool(client.latitude and client.longitude)

    inters = (Intervention.query.options(joinedload(Intervention.client))
              .filter(Intervention.date_planifiee >= datetime.combine(debut, datetime.min.time()),
                      Intervention.date_planifiee < datetime.combine(fin, datetime.min.time()),
                      Intervention.statut != 'annulee')
              .order_by(Intervention.date_planifiee.asc()).all())
    par_jour = {}
    for i in inters:
        par_jour.setdefault(i.date_planifiee.date(), []).append(i)

    resultat, suggestions = [], []
    for k in range(jours):
        jour = debut + timedelta(days=k)
        liste = par_jour.get(jour, [])
        detour = None
        rdv = []
        for i in liste:
            c = i.client
            dist = None
            if client_geo and c and c.latitude and c.longitude:
                dist = _haversine(client.latitude, client.longitude, c.latitude, c.longitude)
                detour = dist if detour is None else min(detour, dist)
            rdv.append({
                'heure': i.date_planifiee.strftime('%H:%M'),
                'client': c.nom_affichage if c else '',
                'commune': (c.ville if c and c.ville and c.ville != 'None' else ''),
                'technicien': i.technicien or '',
                'type': i.type_intervention or i.titre or '',
                'meme_client': bool(client and c and c.id == client.id),
                'km': round(dist, 1) if dist is not None else None,
            })
        proche = detour is not None and detour <= DETOUR_MAX_KM
        score = None
        if proche:
            score = max(0, round(100 - detour * (100 / DETOUR_MAX_KM)))
            if len(liste) > 6:
                score = max(0, score - (len(liste) - 6) * 5)
        resultat.append({
            'date': jour.isoformat(),
            'passe': jour <= today,
            'dimanche': jour.weekday() == 6,
            'nb': len(liste),
            'detour_km': round(detour, 1) if detour is not None else None,
            'proche': proche,
            'score': score,
            'rdv': rdv,
        })
        # Pas de suggestion un jour où ce client a déjà un passage (anti-doublon)
        deja_client = any(r['meme_client'] for r in rdv)
        if proche and not deja_client and jour > today and jour.weekday() != 6:
            suggestions.append({'date': jour.isoformat(), 'score': score,
                                'nb': len(liste), 'detour_km': round(detour, 1)})
    suggestions.sort(key=lambda s: (-s['score'], s['date']))
    return jsonify({
        'debut': debut.isoformat(), 'fin': fin.isoformat(),
        'client_geocode': client_geo, 'rayon_km': DETOUR_MAX_KM,
        'jours': resultat, 'suggestions': suggestions[:6],
    })

def _adr_norm(s):
    """Adresse normalisée pour la recherche : minuscules, sans accents ni
    ponctuation, abréviations courantes développées (r. → rue, bd → boulevard…)."""
    import unicodedata
    s = unicodedata.normalize('NFKD', str(s or '')).encode('ascii', 'ignore').decode().lower()
    s = re.sub(r"[^a-z0-9]+", ' ', s)
    abr = {'r': 'rue', 'av': 'avenue', 'ave': 'avenue', 'bd': 'boulevard', 'bld': 'boulevard',
           'bvd': 'boulevard', 'pl': 'place', 'imp': 'impasse', 'all': 'allee', 'che': 'chemin',
           'ch': 'chemin', 'rte': 'route', 'sq': 'square', 'res': 'residence', 'st': 'saint', 'ste': 'sainte'}
    return ' '.join(abr.get(m, m) for m in s.split())

RECHERCHE_ADRESSE_MAX = 15   # nombre maximum d'adresses différentes renvoyées

@app.route('/agenda/api/recherche-adresse')
@login_required
def agenda_recherche_adresse():
    """Recherche par adresse (agenda) : pour chaque adresse correspondante, le
    dernier passage effectué, le prochain RDV programmé (ou, s'il n'y en a pas,
    une date conseillée et un lien pour le programmer) et l'historique récent.
    L'adresse prise en compte est celle du site d'intervention, sinon celle de la
    fiche client. La recherche ignore majuscules, accents et abréviations."""
    q = _adr_norm(request.args.get('q', ''))
    mots = [m for m in q.split() if len(m) >= 2 or m.isdigit()]
    if not mots or len(q) < 3:
        return jsonify({'resultats': []})
    # Pré-filtre SQL sur le mot le plus discriminant, puis filtre exact en Python
    cle = max(mots, key=lambda m: (not m.isdigit(), len(m)))
    motif = f'%{cle}%'
    candidats = (Intervention.query.options(joinedload(Intervention.client), joinedload(Intervention.bon))
                 .outerjoin(Client, Intervention.client_id == Client.id)
                 .filter(Intervention.statut != 'annulee')
                 .filter(db.or_(Intervention.adresse.ilike(motif), Client.adresse.ilike(motif),
                                Client.ville.ilike(motif)))
                 .order_by(Intervention.date_planifiee.desc()).limit(3000).all())
    groupes = OrderedDict()
    for i in candidats:
        adr = i.adresse or (_adresse_client(i.client) if i.client else '')
        n = _adr_norm(adr)
        if not adr or not all(re.search(r'(^| )' + re.escape(m), n) for m in mots):
            continue
        groupes.setdefault(n, {'adresse': adr, 'items': []})['items'].append(i)
    maintenant = datetime.now()

    def item(i):
        return {'id': i.id, 'reference': i.reference,
                'date': i.date_planifiee.strftime('%d/%m/%Y'), 'heure': i.date_planifiee.strftime('%H:%M'),
                'titre': i.titre, 'type': i.type_intervention or '', 'technicien': i.technicien or '',
                'statut': i.statut_label, 'client': i.client.nom_affichage if i.client else '',
                'bon_id': i.bon.id if i.bon else None, 'bon_numero': i.bon.numero if i.bon else None,
                'url': url_for('intervention_detail', id=i.id)}

    resultats = []
    for g in groupes.values():
        its = sorted(g['items'], key=lambda i: i.date_planifiee)
        passes = [i for i in its if i.date_planifiee <= maintenant]
        futurs = [i for i in its if i.date_planifiee > maintenant and i.statut in ('planifiee', 'en_cours')]
        dernier = passes[-1] if passes else None
        prochain = futurs[0] if futurs else None
        conseil = None
        if not prochain and dernier:
            # Date conseillée : cadence du contrat actif du client, sinon
            # l'écart entre les deux derniers passages à cette adresse.
            jours, source = None, ''
            contrat = ContratClient.query.filter_by(client_id=dernier.client_id, actif=True).first()
            if contrat and (contrat.passages_annuels or 0) > 0:
                jours, source = round(365 / contrat.passages_annuels), f"contrat {contrat.passages_annuels} passage(s)/an"
            elif len(passes) >= 2:
                ecart = (passes[-1].date_planifiee - passes[-2].date_planifiee).days
                if 7 <= ecart <= 400:
                    jours, source = ecart, "même écart que les 2 derniers passages"
            date_c = (dernier.date_planifiee + timedelta(days=jours)).date() if jours else None
            if date_c and date_c <= maintenant.date():
                date_c = maintenant.date() + timedelta(days=1)
            params = {'modele': dernier.id}
            if date_c:
                params['date'] = date_c.isoformat()
            conseil = {
                'date': date_c.strftime('%d/%m/%Y') if date_c else None,
                'source': source,
                'url': url_for('intervention_nouvelle', **params),
            }
        resultats.append({
            'adresse': g['adresse'],
            'client': (dernier or prochain or its[-1]).client.nom_affichage if (dernier or prochain or its[-1]).client else '',
            'total': len(its),
            'dernier': item(dernier) if dernier else None,
            'prochain': item(prochain) if prochain else None,
            'conseil': conseil,
            'historique': [item(i) for i in reversed(its[-20:])],
            '_tri': its[-1].date_planifiee,
        })
    # Adresses avec l'activité la plus récente en premier, limitées à RECHERCHE_ADRESSE_MAX
    resultats.sort(key=lambda r: r.pop('_tri'), reverse=True)
    return jsonify({'resultats': resultats[:RECHERCHE_ADRESSE_MAX],
                    'limite': len(resultats) > RECHERCHE_ADRESSE_MAX})

@app.route('/interventions')
@login_required
def interventions_liste():
    statut   = request.args.get('statut', '')
    priorite = request.args.get('priorite', '')
    cid      = request.args.get('client_id', '')
    vue      = request.args.get('vue', 'liste')   # 'liste' ou 'dossiers'

    q = Intervention.query
    if statut:   q = q.filter_by(statut=statut)
    if priorite: q = q.filter_by(priorite=priorite)
    if cid:      q = q.filter_by(client_id=int(cid))

    # Tri : par nom client puis par date pour la vue dossiers
    # (contains_eager réutilise le join déjà fait pour le tri, au lieu d'en
    # ajouter un second — et joinedload évite une requête « bon » par ligne)
    interventions = (q.join(Client)
                      .options(contains_eager(Intervention.client), joinedload(Intervention.bon))
                      .order_by(Client.nom.asc(), Intervention.date_planifiee.desc())
                      .all())

    clients = Client.query.filter_by(actif=True).order_by(Client.nom).all()

    # Grouper par nom client (dict ordonné)
    groupes = OrderedDict()
    for i in interventions:
        nom = i.client.nom_affichage
        groupes.setdefault(nom, []).append(i)

    return render_template('interventions/index.html',
                           interventions=interventions,
                           groupes=groupes,
                           clients=clients,
                           statut=statut, priorite=priorite, cid=cid,
                           vue=vue)

def _portal_contacts_map():
    """Retourne {client_id: [{id, nom, email}, ...]} pour tous les interlocuteurs
    de portail actifs — utilisé pour peupler dynamiquement le menu déroulant
    'Sous-portail destinataire' selon le client choisi dans le formulaire."""
    contacts = PortalContact.query.filter_by(actif=True).order_by(PortalContact.nom).all()
    m = {}
    for c in contacts:
        m.setdefault(c.client_id, []).append({'id': c.id, 'nom': c.nom, 'email': c.email or ''})
    return m

@app.route('/interventions/nouvelle', methods=['GET', 'POST'])
@login_required
def intervention_nouvelle():
    if request.method == 'POST':
        try:
            dp = datetime.strptime(request.form['date_planifiee'], '%Y-%m-%dT%H:%M')
        except ValueError:
            dp = datetime.strptime(request.form['date_planifiee'], '%Y-%m-%d %H:%M')
        client_id = int(request.form['client_id'])
        pc_id = request.form.get('portal_contact_id', '').strip()
        portal_contact_id = int(pc_id) if pc_id else None
        # Sécurité : l'interlocuteur choisi doit bien appartenir au client sélectionné
        if portal_contact_id:
            pc = PortalContact.query.get(portal_contact_id)
            if not pc or pc.client_id != client_id:
                portal_contact_id = None
        i = Intervention(
            reference=next_ref(Intervention, 'INT'),
            client_id=client_id,
            titre=request.form['titre'].strip(),
            description=request.form.get('description','').strip(),
            type_intervention=request.form.get('type_intervention','').strip(),
            priorite=request.form.get('priorite','normale'),
            date_planifiee=dp,
            duree_estimee=int(request.form.get('duree_estimee', 60) or 60),
            technicien=request.form.get('technicien','').strip(),
            notes=request.form.get('notes','').strip(),
            adresse=request.form.get('adresse','').strip(),
            numero_bon_commande=request.form.get('numero_bon_commande','').strip(),
            portal_contact_id=portal_contact_id,
        )
        db.session.add(i)
        db.session.commit()
        _lier_demande(request.form.get('demande_id'), client_id=client_id, intervention_id=i.id)
        note_rapide_id = request.form.get('note_rapide_id', '').strip()
        if note_rapide_id:
            note = NoteRapide.query.get(int(note_rapide_id))
            if note and note.statut != 'traitee':
                note.statut = 'traitee'
                note.intervention_id = i.id
                db.session.commit()
        flash(f'Intervention {i.reference} planifiée.', 'success')
        _outlook_sync_intervention(i.id)
        # Notification au client si portail actif
        date_str = i.date_planifiee.strftime('%d/%m/%Y à %H:%M')
        lien_p = url_for('portail_access', token=i.client.access_token, _external=True) if i.client.access_token else None
        _notif_async(i.client_id,
            f"Nouveau rendez-vous planifié le {i.date_planifiee.strftime('%d/%m/%Y')}",
            "Nouveau rendez-vous",
            f"Un nouveau rendez-vous a été planifié pour vous :\n\n"
            f"📅 Date : {date_str}\n"
            f"🔧 Type : {i.type_intervention or i.titre}\n"
            + (f"👷 Technicien : {i.technicien}\n" if i.technicien else "") +
            f"\nRetrouvez tous les détails dans votre espace client.",
            lien_p,
            sms_court=f"RDV planifie le {i.date_planifiee.strftime('%d/%m/%Y')} - {i.type_intervention or i.titre}. Consultez votre espace : {lien_p or ''}")
        if request.form.get('creer_bon'):
            b = BonIntervention(numero=next_bon_num(), intervention_id=i.id)
            db.session.add(b)
            db.session.commit()
            return redirect(url_for('bon_detail', id=b.id))
        return redirect(url_for('intervention_detail', id=i.id))

    clients = Client.query.filter_by(actif=True).order_by(Client.nom).all()
    cid = request.args.get('client_id')
    techniciens = get_param('techniciens', '')
    types_inter = get_param('types_intervention', '')
    contacts_map = _portal_contacts_map()
    note_id = request.args.get('note_id')
    note = NoteRapide.query.get(int(note_id)) if note_id else None
    # Préremplissage « Programmer le prochain passage » depuis la recherche par
    # adresse de l'agenda : ?modele=<id intervention> (&date=AAAA-MM-JJ facultatif)
    pre = {}
    modele = Intervention.query.get(request.args.get('modele', type=int) or 0)
    if modele:
        cid = cid or modele.client_id
        pre = {'adresse': modele.adresse or _adresse_client(modele.client),
               'titre': modele.titre, 'type_intervention': modele.type_intervention,
               'technicien': modele.technicien, 'duree_estimee': modele.duree_estimee}
        try:
            d = datetime.strptime(request.args.get('date', ''), '%Y-%m-%d')
            pre['date_planifiee'] = d.replace(hour=modele.date_planifiee.hour,
                                             minute=modele.date_planifiee.minute).strftime('%Y-%m-%dT%H:%M')
        except ValueError:
            pass
    # Depuis une demande client (fiche de contact) : ?demande=<id>
    dem = DemandeClient.query.get(request.args.get('demande', type=int) or 0)
    if dem and dem.client_id:
        cid = dem.client_id
        nuis = ', '.join(dem.nuisibles_libelles)
        pre = {'adresse': dem.adresse_intervention or _adresse_client(dem.client),
               'titre': (nuis or 'Intervention') + (f' — {dem.client.nom_affichage}' if dem.client else ''),
               'description': '\n'.join(p for p in [dem.description, dem.specificites_site and
                                                      'Spécificités du site : ' + dem.specificites_site] if p),
               'priorite': 'urgente' if dem.urgence in ('urgente', 'rapide') else 'normale'}
    else:
        dem = None
    return render_template('interventions/create.html', intervention=None,
                           clients=clients, cid=int(cid) if cid else None,
                           techniciens=techniciens, types_inter=types_inter,
                           contacts_map=contacts_map, note=note, pre=pre, demande=dem)

@app.route('/interventions/<int:id>')
@login_required
def intervention_detail(id):
    i = Intervention.query.get_or_404(id)
    return render_template('interventions/detail.html', intervention=i)

@app.route('/interventions/<int:id>/modifier', methods=['GET', 'POST'])
@login_required
def intervention_modifier(id):
    i = Intervention.query.get_or_404(id)
    if request.method == 'POST':
        try:
            i.date_planifiee = datetime.strptime(request.form['date_planifiee'], '%Y-%m-%dT%H:%M')
        except ValueError:
            i.date_planifiee = datetime.strptime(request.form['date_planifiee'], '%Y-%m-%d %H:%M')
        i.client_id = int(request.form['client_id'])
        i.titre = request.form['titre'].strip()
        i.description = request.form.get('description','').strip()
        i.type_intervention = request.form.get('type_intervention','').strip()
        i.priorite = request.form.get('priorite','normale')
        i.statut = request.form.get('statut','planifiee')
        i.duree_estimee = int(request.form.get('duree_estimee', 60) or 60)
        i.technicien = request.form.get('technicien','').strip()
        i.notes = request.form.get('notes','').strip()
        i.adresse = request.form.get('adresse','').strip()
        i.numero_bon_commande = request.form.get('numero_bon_commande','').strip()
        pc_id = request.form.get('portal_contact_id', '').strip()
        portal_contact_id = int(pc_id) if pc_id else None
        if portal_contact_id:
            pc = PortalContact.query.get(portal_contact_id)
            if not pc or pc.client_id != i.client_id:
                portal_contact_id = None
        i.portal_contact_id = portal_contact_id
        db.session.commit()
        flash('Intervention mise à jour.', 'success')
        _outlook_sync_intervention(i.id)
        return redirect(url_for('intervention_detail', id=id))
    clients = Client.query.filter_by(actif=True).order_by(Client.nom).all()
    techniciens = get_param('techniciens', '')
    types_inter = get_param('types_intervention', '')
    contacts_map = _portal_contacts_map()
    return render_template('interventions/create.html', intervention=i,
                           clients=clients, cid=i.client_id,
                           techniciens=techniciens, types_inter=types_inter,
                           contacts_map=contacts_map, note=None)

@app.route('/interventions/<int:id>/statut', methods=['POST'])
@login_required
def intervention_statut(id):
    i = Intervention.query.get_or_404(id)
    s = request.form.get('statut')
    if s in ['planifiee','en_cours','terminee','annulee']:
        i.statut = s
        db.session.commit()
        flash(f'Statut → {i.statut_label}', 'success')
        _outlook_sync_intervention(i.id)
    return redirect(url_for('intervention_detail', id=id))

@app.route('/interventions/<int:id>/supprimer', methods=['POST'])
@login_required
def intervention_supprimer(id):
    i = Intervention.query.get_or_404(id)
    outlook_event_id = i.outlook_event_id
    DemandeClient.query.filter_by(intervention_id=i.id).update(
        {DemandeClient.intervention_id: None}, synchronize_session=False)
    db.session.delete(i)
    db.session.commit()
    _outlook_supprimer_evenement_async(outlook_event_id)
    flash('Intervention supprimée.', 'info')
    return redirect(url_for('interventions_liste'))

# ─── NOTES RAPIDES (disponibles hors-ligne) ──────────────────────────────────
# Pense-bête minimal utilisable sans réseau (voir NoteRapide) : le technicien
# note le client, une description et une priorité ; une fois de retour en
# ligne, le gérant la transforme en véritable intervention planifiée.

@app.route('/notes-rapides')
@login_required
def notes_rapides_liste():
    notes = NoteRapide.query.order_by(NoteRapide.created_at.desc()).all()
    return render_template('notes_rapides/index.html', notes=notes)

@app.route('/notes-rapides/nouvelle', methods=['GET', 'POST'])
@login_required
def note_rapide_nouvelle():
    if request.method == 'POST':
        client_texte = request.form.get('client_texte', '').strip()
        if not client_texte:
            flash("Merci d'indiquer au moins le nom du client.", 'warning')
            return redirect(url_for('note_rapide_nouvelle'))
        n = NoteRapide(
            client_texte=client_texte,
            description=request.form.get('description', '').strip(),
            adresse=request.form.get('adresse', '').strip(),
            priorite=request.form.get('priorite', 'normale'),
        )
        db.session.add(n)
        db.session.commit()
        flash('Note enregistrée — à transformer en intervention dès que possible.', 'success')
        return redirect(url_for('notes_rapides_liste'))
    clients = Client.query.filter_by(actif=True).order_by(Client.nom).all()
    return render_template('notes_rapides/nouvelle.html', clients=clients)

@app.route('/notes-rapides/<int:id>/supprimer', methods=['POST'])
@login_required
def note_rapide_supprimer(id):
    n = NoteRapide.query.get_or_404(id)
    db.session.delete(n)
    db.session.commit()
    flash('Note supprimée.', 'info')
    return redirect(url_for('notes_rapides_liste'))

# ─── BONS D'INTERVENTION ──────────────────────────────────────────────────────

LIMIT_BONS_LISTE = 200  # au-delà, affichage limité par défaut (liste globale, tous clients confondus)

@app.route('/bons')
@login_required
def bons_liste():
    statut = request.args.get('statut','')
    client_q = request.args.get('client','').strip()
    texte_q = request.args.get('q','').strip()

    query = BonIntervention.query
    if statut or client_q or texte_q:
        query = query.join(Intervention, BonIntervention.intervention_id == Intervention.id)
        if client_q:
            query = query.join(Client, Intervention.client_id == Client.id).filter(db.or_(
                Client.nom.ilike(f'%{client_q}%'),
                Client.prenom.ilike(f'%{client_q}%'),
                Client.societe.ilike(f'%{client_q}%'),
            ))
        if texte_q:
            query = query.filter(db.or_(
                BonIntervention.travaux_effectues.ilike(f'%{texte_q}%'),
                BonIntervention.observations.ilike(f'%{texte_q}%'),
                BonIntervention.recommandations.ilike(f'%{texte_q}%'),
                Intervention.titre.ilike(f'%{texte_q}%'),
                Intervention.adresse.ilike(f'%{texte_q}%'),
            ))
        if statut:
            query = query.filter(BonIntervention.statut == statut)

    total_bons = query.count()
    voir_tout_bons = request.args.get('tout') == '1'
    query = (query.options(joinedload(BonIntervention.intervention).joinedload(Intervention.client))
                  .order_by(BonIntervention.date_creation.desc()))
    if not voir_tout_bons:
        query = query.limit(LIMIT_BONS_LISTE)
    bons = query.all()

    def _extrait(b, terme):
        """Renvoie un court extrait du champ où le terme recherché apparaît,
        pour l'afficher dans la liste sans avoir à ouvrir chaque bon."""
        if not terme:
            return None
        terme_l = terme.lower()
        for champ, label in [(b.travaux_effectues, 'Travaux'), (b.observations, 'Observations'),
                              (b.recommandations, 'Recommandations')]:
            if champ and terme_l in champ.lower():
                idx = champ.lower().index(terme_l)
                debut = max(0, idx - 40)
                fin = min(len(champ), idx + len(terme) + 40)
                extrait = champ[debut:fin].strip()
                return f"{label} : " + ('…' if debut > 0 else '') + extrait + ('…' if fin < len(champ) else '')
        return None

    extraits = {b.id: _extrait(b, texte_q) for b in bons} if texte_q else {}

    def _adresse_bon(b):
        i = b.intervention
        if not i:
            return 'Adresse non renseignée'
        adr = i.adresse or (_adresse_client(i.client) if i.client else '')
        return adr.strip() if adr and adr.strip() else 'Adresse non renseignée'

    # Regroupe les bons par adresse d'intervention. Comme `bons` est déjà trié
    # par date de création décroissante, la première rencontre de chaque adresse
    # correspond à son bon le plus récent : en conservant l'ordre d'insertion
    # (dict Python), les groupes se retrouvent naturellement triés par « adresse
    # ayant le bon le plus récent en premier », sans tri supplémentaire à part.
    groupes_par_adresse = {}
    for b in bons:
        groupes_par_adresse.setdefault(_adresse_bon(b), []).append(b)
    groupes_bons = list(groupes_par_adresse.items())

    return render_template('bons/index.html', bons=bons, groupes_bons=groupes_bons, statut=statut,
                           client_q=client_q, texte_q=texte_q, extraits=extraits,
                           total_bons=total_bons, voir_tout_bons=voir_tout_bons,
                           limite_bons=LIMIT_BONS_LISTE)

@app.route('/bons/nouveau', methods=['GET', 'POST'])
@login_required
def bon_nouveau():
    if request.method == 'POST':
        iid = int(request.form['intervention_id'])
        inter = Intervention.query.get_or_404(iid)
        if inter.bon:
            flash('Un bon existe déjà pour cette intervention.', 'warning')
            return redirect(url_for('bon_detail', id=inter.bon.id))
        mats = _extract_mats(request)
        b = BonIntervention(
            numero=next_bon_num(), intervention_id=iid,
            travaux_effectues=request.form.get('travaux_effectues','').strip(),
            observations=request.form.get('observations','').strip(),
            recommandations=request.form.get('recommandations','').strip(),
            temps_passe=int(request.form['temps_passe']) if request.form.get('temps_passe') else None,
            materiaux_utilises=json.dumps(mats, ensure_ascii=False) if mats else None,
            niveau_risque=request.form.get('niveau_risque', '').strip() or None,
            risque_frequence=request.form.get('risque_frequence', '').strip() or None,
            risque_gravite=request.form.get('risque_gravite', '').strip() or None,
            **_resultat_visite_form(request.form),
        )
        db.session.add(b)
        inter.statut = 'terminee'
        db.session.commit()
        _sauvegarder_amdec_lignes(request.form, client_id=inter.client_id, bon_id=b.id)
        _creer_interventions_suivi(
            request.form, client_id=inter.client_id,
            adresse_defaut=inter.adresse or '', type_defaut=inter.type_intervention or '',
            technicien_defaut=inter.technicien or '', titre_defaut=inter.titre,
            intervention_origine=inter)
        flash(f'Bon N° {b.numero} créé.', 'success')
        # Notification au client
        lien_p = url_for('portail_access', token=inter.client.access_token, _external=True) if inter.client.access_token else None
        _notif_async(inter.client_id,
            f"Votre bon d'intervention N° {b.numero} est disponible",
            "Bon d'intervention disponible",
            f"Votre bon d'intervention N° {b.numero} du {inter.date_planifiee.strftime('%d/%m/%Y')} "
            f"est disponible dans votre espace client.\n\n"
            f"Vous pouvez le consulter, le télécharger en PDF et le signer électroniquement.",
            lien_p,
            sms_court=f"Bon {b.numero} disponible. Consultez et signez sur votre espace : {lien_p or ''}")
        return redirect(url_for('bon_detail', id=b.id))

    iid = request.args.get('intervention_id')
    existing_ids = db.session.query(BonIntervention.intervention_id).all()
    existing_ids = [e[0] for e in existing_ids]
    interventions = Intervention.query.filter(
        Intervention.id.notin_(existing_ids)
    ).order_by(Intervention.date_planifiee.desc()).all()
    selected_intervention = Intervention.query.get(int(iid)) if iid else None
    pv = _prochaine_visite_prevue(selected_intervention)
    return render_template('bons/create.html', bon=None, interventions=interventions,
                           iid=int(iid) if iid else None, intervention=selected_intervention, materiaux=[],
                           postes_init=_postes_precedents(selected_intervention),
                           prochaine_init=pv.strftime('%Y-%m-%d') if pv else '',
                           types_visite=BON_TYPES_VISITE, efficacites=BON_EFFICACITES,
                           delais_rentree=BON_DELAIS_RENTREE, poste_etats=POSTE_ETATS, poste_actions=POSTE_ACTIONS,
                           travaux_modeles=TRAVAUX_MODELES,
                           preconisations_modeles=PRECONISATIONS_MODELES,
                           amdec_modeles=AMDEC_MODELES,
                           amdec_echelle_g=AMDEC_ECHELLE_G, amdec_echelle_f=AMDEC_ECHELLE_F,
                           amdec_echelle_d=AMDEC_ECHELLE_D, amdec_fiches=[], amdec_fiches_json=[],
                           grille_frequences=GRILLE_FREQUENCES, grille_gravites=GRILLE_GRAVITES,
                           grille_niveaux=GRILLE_NIVEAUX,
                           techniciens=get_param('techniciens', ''),
                           types_inter=get_param('types_intervention', ''))

@app.route('/bons/<int:id>')
@login_required
def bon_detail(id):
    b = BonIntervention.query.get_or_404(id)
    mats = json.loads(b.materiaux_utilises) if b.materiaux_utilises else []
    return render_template('bons/detail.html', bon=b, materiaux=mats,
                           poste_etats=POSTE_ETATS, poste_actions=POSTE_ACTIONS,
                           show_amsom=_est_client_amsom(b.intervention.client))

@app.route('/bons/<int:id>/signer', methods=['POST'])
@login_required
def bon_signer(id):
    b = BonIntervention.query.get_or_404(id)
    sig_client = request.form.get('signature_client_data', '').strip()
    sig_tech   = request.form.get('signature_technicien_data', '').strip()
    if sig_client:
        b.signature_image  = sig_client
        b.signature_client = True
        b.date_signature   = datetime.utcnow()
        b.statut = 'signe'
    if sig_tech:
        b.signature_technicien = sig_tech
        if b.statut == 'brouillon':
            b.statut = 'finalise'
            b.date_finalisation = datetime.utcnow()
    db.session.commit()
    flash('Signature enregistrée avec succès.', 'success')
    return redirect(url_for('bon_detail', id=id))

@app.route('/bons/<int:id>/modifier', methods=['GET', 'POST'])
@login_required
def bon_modifier(id):
    b = BonIntervention.query.get_or_404(id)
    if request.method == 'POST':
        b.travaux_effectues = request.form.get('travaux_effectues','').strip()
        b.observations = request.form.get('observations','').strip()
        b.recommandations = request.form.get('recommandations','').strip()
        b.temps_passe = int(request.form['temps_passe']) if request.form.get('temps_passe') else None
        b.niveau_risque = request.form.get('niveau_risque', '').strip() or None
        b.risque_frequence = request.form.get('risque_frequence', '').strip() or None
        b.risque_gravite = request.form.get('risque_gravite', '').strip() or None
        for k, v in _resultat_visite_form(request.form).items():
            setattr(b, k, v)
        dc = (request.form.get('date_creation') or '').strip()
        if dc:
            try:
                b.date_creation = datetime.strptime(dc, '%Y-%m-%d').replace(
                    hour=b.date_creation.hour if b.date_creation else 12,
                    minute=b.date_creation.minute if b.date_creation else 0)
            except ValueError:
                pass
        mats = _extract_mats(request)
        b.materiaux_utilises = json.dumps(mats, ensure_ascii=False) if mats else None
        if request.form.get('finaliser'):
            b.statut = 'finalise'
            b.date_finalisation = datetime.utcnow()
            # Notification finalisation
            inter = b.intervention
            lien_p = url_for('portail_access', token=inter.client.access_token, _external=True) if inter.client.access_token else None
            _notif_async(inter.client_id,
                f"Votre compte-rendu d'intervention est prêt — N° {b.numero}",
                "Compte-rendu finalisé",
                f"Le compte-rendu de votre intervention du {inter.date_planifiee.strftime('%d/%m/%Y')} "
                f"(bon N° {b.numero}) a été finalisé par votre technicien.\n\n"
                f"Il est maintenant disponible dans votre espace client pour consultation et signature.",
                lien_p,
                sms_court=f"Compte-rendu {b.numero} finalise, pret a signer. Acces : {lien_p or ''}")

        # ── Gestion photo ajoutée depuis le formulaire modifier ──
        if request.form.get('ajouter_photo'):
            file = request.files.get('photo_upload')
            if file and file.filename and file.mimetype.startswith('image/'):
                file.seek(0, 2); size = file.tell(); file.seek(0)
                if size <= 8 * 1024 * 1024:
                    img_bytes = _corriger_orientation(file.read())
                    data_b64 = base64.b64encode(img_bytes).decode('utf-8')
                    photo = BonPhoto(bon_id=id, nom=file.filename,
                                     data=data_b64, mimetype='image/jpeg')
                    db.session.add(photo)
                    flash('Photo ajoutée.', 'success')
                else:
                    flash('Image trop lourde (max 8 Mo).', 'danger')

        db.session.commit()
        _sauvegarder_amdec_lignes(request.form, client_id=b.intervention.client_id, bon_id=b.id)
        _creer_interventions_suivi(
            request.form, client_id=b.intervention.client_id,
            adresse_defaut=b.intervention.adresse or '', type_defaut=b.intervention.type_intervention or '',
            technicien_defaut=b.intervention.technicien or '', titre_defaut=b.intervention.titre,
            intervention_origine=b.intervention)
        if not request.form.get('ajouter_photo'):
            flash('Bon mis à jour.', 'success')
        return redirect(url_for('bon_modifier', id=id))
    mats = json.loads(b.materiaux_utilises) if b.materiaux_utilises else []
    pv = b.prochaine_visite or _prochaine_visite_prevue(b.intervention)
    return render_template('bons/create.html', bon=b, intervention=b.intervention,
                           interventions=[], iid=b.intervention_id, materiaux=mats,
                           postes_init=b.postes or _postes_precedents(b.intervention),
                           prochaine_init=pv.strftime('%Y-%m-%d') if pv else '',
                           types_visite=BON_TYPES_VISITE, efficacites=BON_EFFICACITES,
                           delais_rentree=BON_DELAIS_RENTREE, poste_etats=POSTE_ETATS, poste_actions=POSTE_ACTIONS,
                           travaux_modeles=TRAVAUX_MODELES,
                           preconisations_modeles=PRECONISATIONS_MODELES,
                           amdec_modeles=AMDEC_MODELES,
                           amdec_echelle_g=AMDEC_ECHELLE_G, amdec_echelle_f=AMDEC_ECHELLE_F,
                           amdec_echelle_d=AMDEC_ECHELLE_D, amdec_fiches=b.amdec_fiches,
                           amdec_fiches_json=_amdec_fiches_json(b.amdec_fiches),
                           grille_frequences=GRILLE_FREQUENCES, grille_gravites=GRILLE_GRAVITES,
                           grille_niveaux=GRILLE_NIVEAUX,
                           techniciens=get_param('techniciens', ''),
                           types_inter=get_param('types_intervention', ''))

def _resultat_visite_form(form):
    """Champs « Résultat de la visite » du bon (§ 5.10 à 5.12)."""
    def choix(k, liste):
        v = (form.get(k) or '').strip()
        return v if v in dict(liste) else None
    try:
        pv = datetime.strptime(form.get('prochaine_visite', ''), '%Y-%m-%d').date()
    except ValueError:
        pv = None
    postes = []
    for num, empl, etat, action, rem in zip(form.getlist('poste_num[]'), form.getlist('poste_emplacement[]'),
                                            form.getlist('poste_etat[]'), form.getlist('poste_action[]'),
                                            form.getlist('poste_remarque[]')):
        if not (num.strip() or empl.strip()):
            continue
        postes.append({'num': num.strip()[:20], 'emplacement': empl.strip()[:120],
                       'etat': etat if etat in dict(POSTE_ETATS) else 'intact',
                       'action': action if action in dict(POSTE_ACTIONS) else 'rien',
                       'remarque': rem.strip()[:200]})
    return dict(type_visite=choix('type_visite', BON_TYPES_VISITE), efficacite=choix('efficacite', BON_EFFICACITES),
                efficacite_commentaire=(form.get('efficacite_commentaire') or '').strip(),
                delai_rentree=choix('delai_rentree', BON_DELAIS_RENTREE),
                delai_rentree_detail=(form.get('delai_rentree_detail') or '').strip()[:150],
                prochaine_visite=pv, postes_json=json.dumps(postes, ensure_ascii=False) if postes else None)


def _postes_precedents(inter):
    """Postes du dernier bon du même client à la même adresse (états remis à « intact »)."""
    if not inter:
        return []
    q = (BonIntervention.query.join(Intervention, BonIntervention.intervention_id == Intervention.id)
         .filter(Intervention.client_id == inter.client_id, Intervention.id != inter.id,
                 BonIntervention.postes_json.isnot(None)))
    adr = _adr_norm(inter.adresse or '')
    for b in q.order_by(Intervention.date_planifiee.desc()).limit(20):
        if adr and _adr_norm(b.intervention.adresse or '') != adr:
            continue
        return [{'num': x.get('num', ''), 'emplacement': x.get('emplacement', ''), 'etat': 'intact',
                 'action': 'rien', 'remarque': ''} for x in b.postes if x.get('action') != 'retire']
    return []


def _prochaine_visite_prevue(inter):
    if not inter:
        return None
    n = (Intervention.query.filter(Intervention.client_id == inter.client_id,
                                   Intervention.date_planifiee > inter.date_planifiee,
                                   Intervention.statut.in_(['planifiee', 'en_cours']))
         .order_by(Intervention.date_planifiee).first())
    return n.date_planifiee.date() if n else None


@app.route('/bons/api/resultat-precedent')
@login_required
def bon_api_resultat_precedent():
    inter = Intervention.query.get(request.args.get('intervention_id', type=int) or 0)
    pv = _prochaine_visite_prevue(inter)
    return jsonify({'postes': _postes_precedents(inter), 'prochaine_visite': pv.strftime('%Y-%m-%d') if pv else ''})


def _extract_mats(req):
    desig = req.form.getlist('mat_designation[]')
    qty = req.form.getlist('mat_quantite[]')
    unit = req.form.getlist('mat_unite[]')
    return [{'designation': d, 'quantite': q, 'unite': u}
            for d, q, u in zip(desig, qty, unit) if d.strip()]

def _est_client_amsom(client):
    """Détecte si un client est AMSOM Habitat, pour afficher son logo sur ses
    bons d'intervention et audits (en-tête PDF + pages à l'écran)."""
    return bool(client) and 'amsom' in (client.nom_affichage or '').lower()

def _adresse_client(client):
    """Adresse du client sur une seule ligne (rue + code postal + ville), pour préremplir
    l'adresse des interventions de suivi programmées depuis un audit. Ignore les champs
    vides ou contenant la chaîne littérale 'None' (certaines fiches importées ont ce
    défaut au lieu d'être simplement vides)."""
    ligne2 = ' '.join(filter(None, [_txt_client(client.code_postal), _txt_client(client.ville)]))
    return ', '.join(p for p in [_txt_client(client.adresse), ligne2] if p)

def _creer_interventions_suivi(form, client_id, adresse_defaut='', type_defaut='',
                                technicien_defaut='', titre_defaut='Passage de suivi',
                                intervention_origine=None):
    """Crée une ou plusieurs interventions de suivi (2ème/3ème passage) directement
    programmées depuis un formulaire de bon d'intervention ou d'audit, via les lignes
    répétables 'suivi_date[]' / 'suivi_type[]' / 'suivi_technicien[]'. Reprend
    automatiquement le client, l'adresse, le type et le technicien de l'origine
    (modifiables ligne par ligne), synchronise chaque nouvelle intervention vers
    Outlook et notifie le client si son portail est actif. N'agit pas si aucune
    date n'a été renseignée.
    Si intervention_origine est fournie (cas des bons — pas des audits, qui ne
    sont pas rattachés à une intervention précise), chaque passage créé reprend
    aussi la description, la priorité, la durée estimée et le n° de bon de
    commande de cette intervention d'origine, et se voit attribuer un numéro de
    passage (2, 3, ...) affiché sous forme de badge dans les listes."""
    dates = form.getlist('suivi_date[]')
    # Nouveau formulaire : date et heure saisies séparément (suivi_jour[] /
    # suivi_heure[]) pour que le mini-calendrier ne remplisse que la date.
    # Heure absente → 08:30 par défaut (le formulaire bloque normalement l'envoi).
    jours_f = form.getlist('suivi_jour[]')
    if jours_f:
        heures_f = form.getlist('suivi_heure[]')
        dates = []
        for idx, j in enumerate(jours_f):
            j = (j or '').strip()
            h = (heures_f[idx].strip() if idx < len(heures_f) else '') or '08:30'
            dates.append(f"{j}T{h}" if j else '')
    types = form.getlist('suivi_type[]')
    technos = form.getlist('suivi_technicien[]')
    numero_base = (intervention_origine.numero_passage or 1) if intervention_origine else 1
    crees = []
    for idx, d in enumerate(dates):
        d = (d or '').strip()
        if not d:
            continue
        try:
            dp = datetime.strptime(d, '%Y-%m-%dT%H:%M')
        except ValueError:
            continue
        type_i = (types[idx].strip() if idx < len(types) and types[idx].strip() else type_defaut)
        tech_i = (technos[idx].strip() if idx < len(technos) and technos[idx].strip() else technicien_defaut)
        i = Intervention(
            reference=next_ref(Intervention, 'INT'),
            client_id=client_id,
            titre=type_i or titre_defaut,
            type_intervention=type_i,
            date_planifiee=dp,
            technicien=tech_i,
            adresse=adresse_defaut,
            statut='planifiee',
            numero_passage=numero_base + idx + 1,
            intervention_origine_id=intervention_origine.id if intervention_origine else None,
        )
        if intervention_origine:
            i.description = intervention_origine.description
            i.priorite = intervention_origine.priorite or 'normale'
            i.duree_estimee = intervention_origine.duree_estimee
            # Reprend le même interlocuteur portail que l'intervention d'origine
            # (celui choisi à la création, généralement la personne ayant envoyé
            # la commande) — sans ça, chaque passage de suivi retombait sur le
            # portail principal au lieu de rester visible au bon interlocuteur.
            i.portal_contact_id = intervention_origine.portal_contact_id
            i.numero_bon_commande = intervention_origine.numero_bon_commande
            i.notes = intervention_origine.notes
        db.session.add(i)
        crees.append(i)
    if crees:
        db.session.commit()
        for i in crees:
            _outlook_sync_intervention(i.id)
            lien_p = url_for('portail_access', token=i.client.access_token, _external=True) if i.client.access_token else None
            _notif_async(i.client_id,
                f"Nouveau rendez-vous planifié le {i.date_planifiee.strftime('%d/%m/%Y')}",
                "Nouveau rendez-vous",
                f"Un nouveau rendez-vous de suivi a été planifié pour vous :\n\n"
                f"📅 Date : {i.date_planifiee.strftime('%d/%m/%Y à %H:%M')}\n"
                f"🔧 Type : {i.type_intervention or i.titre}\n"
                + (f"👷 Technicien : {i.technicien}\n" if i.technicien else "") +
                f"\nRetrouvez tous les détails dans votre espace client.",
                lien_p,
                sms_court=f"RDV de suivi le {i.date_planifiee.strftime('%d/%m/%Y')}. Consultez votre espace : {lien_p or ''}")
    return crees

def _amdec_fiches_json(fiches):
    """Sérialise des fiches AMDEC pour hydrater le bloc répétable côté client."""
    return [{
        'id': f.id, 'mode': f.mode_defaillance or '', 'effet': f.effet or '',
        'cause': f.cause or '', 'action': f.actions_correctives or '',
        'g': f.gravite, 'f': f.frequence, 'd': f.detectabilite,
    } for f in fiches]

def _sauvegarder_amdec_lignes(form, client_id=None, audit_id=None, bon_id=None):
    """Enregistre les lignes AMDEC saisies dans un formulaire d'audit ou de bon
    (mêmes tableaux répétables que les matériaux). Crée, met à jour et supprime
    les fiches selon les identifiants transmis."""
    ids = form.getlist('amdec_id[]')
    modes = form.getlist('amdec_mode[]')
    effets = form.getlist('amdec_effet[]')
    causes = form.getlist('amdec_cause[]')
    actions = form.getlist('amdec_action[]')
    gravites = form.getlist('amdec_gravite[]')
    frequences = form.getlist('amdec_frequence[]')
    detectabilites = form.getlist('amdec_detectabilite[]')
    supprimees = set(f for f in form.getlist('amdec_supprimer[]') if f)

    for fid in supprimees:
        try:
            f = AmdecFiche.query.get(int(fid))
            if f:
                db.session.delete(f)
        except (ValueError, TypeError):
            pass

    for i, mode in enumerate(modes):
        mode = mode.strip()
        if not mode:
            continue
        fid = ids[i] if i < len(ids) else ''
        if fid and fid in supprimees:
            continue
        fiche = AmdecFiche.query.get(int(fid)) if fid else None
        if not fiche:
            fiche = AmdecFiche(reference=next_ref(AmdecFiche, 'AMD'), categorie='metier')
            db.session.add(fiche)
        fiche.client_id = client_id
        fiche.audit_id = audit_id
        fiche.bon_id = bon_id
        fiche.mode_defaillance = mode
        fiche.effet = effets[i].strip() if i < len(effets) else ''
        fiche.cause = causes[i].strip() if i < len(causes) else ''
        fiche.actions_correctives = actions[i].strip() if i < len(actions) else ''
        fiche.gravite = max(1, min(5, int(gravites[i]))) if i < len(gravites) and gravites[i] else 1
        fiche.frequence = max(1, min(5, int(frequences[i]))) if i < len(frequences) and frequences[i] else 1
        fiche.detectabilite = max(1, min(5, int(detectabilites[i]))) if i < len(detectabilites) and detectabilites[i] else 1
    db.session.commit()

@app.route('/bons/<int:id>/pdf')
@login_required
def bon_pdf(id):
    b = BonIntervention.query.get_or_404(id)
    try:
        buf = generer_pdf(b)
        return send_file(buf, download_name=f"bon_{b.numero}.pdf",
                         mimetype='application/pdf',
                         as_attachment=request.args.get('dl') == '1')
    except Exception as e:
        flash(f'Erreur PDF : {e}', 'danger')
        return redirect(url_for('bon_detail', id=id))

@app.route('/bons/<int:id>/envoyer', methods=['POST'])
@login_required
def bon_envoyer(id):
    b = BonIntervention.query.get_or_404(id)
    ok, msg = envoyer_bon_email(b)
    if ok:
        b.statut = 'envoye'
        b.date_envoi = datetime.utcnow()
        db.session.commit()
    flash(msg, 'success' if ok else 'danger')
    return redirect(url_for('bon_detail', id=id))

@app.route('/test-email')
@login_required
def test_email():
    env_vars = {k: ('***' if 'KEY' in k or 'PASSWORD' in k else v) for k, v in os.environ.items() if k.startswith('APP_')}
    raw_key = os.environ.get('APP_BREVO_API_KEY', '')
    api_key = ''.join(raw_key.split())
    version = 'v5-join-split'
    if not api_key:
        return jsonify({
            'statut': 'erreur',
            'message': 'APP_BREVO_API_KEY manquant — ajoutez cette variable dans Render > Environment',
            'env_vars_detectes': env_vars,
            'version_code': version,
        })
    req = urllib.request.Request(
        'https://api.brevo.com/v3/account',
        headers={'api-key': api_key},
    )
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            data = json.loads(resp.read())

            test_send = {}
            try:
                dest = data.get('email') or ''
                payload = json.dumps({
                    'sender': {'name': 'Test diagnostic', 'email': dest or 'no-reply@hps-interventions.fr'},
                    'to': [{'email': dest}],
                    'subject': 'Test diagnostic Brevo',
                    'htmlContent': '<p>Email de test du diagnostic /test-email.</p>',
                }).encode('utf-8')
                req2 = urllib.request.Request(
                    'https://api.brevo.com/v3/smtp/email', data=payload,
                    headers={'api-key': api_key, 'Content-Type': 'application/json'}, method='POST')
                with urllib.request.urlopen(req2, timeout=15) as resp2:
                    resp2.read()
                    test_send = {'statut': 'ok', 'message': f'Email de test envoyé à {dest}'}
            except urllib.error.HTTPError as e2:
                test_send = {'statut': 'erreur', 'code': e2.code, 'message': e2.read().decode('utf-8', errors='ignore')[:500]}
            except Exception as e2:
                test_send = {'statut': 'erreur', 'message': str(e2)}

            return jsonify({
                'statut': 'ok',
                'message': f"Connexion Brevo réussie — compte : {data.get('email', '?')}",
                'plan': data.get('plan'),
                'test_envoi_email': test_send,
                'env_vars_detectes': env_vars,
                'version_code': version,
            })
    except urllib.error.HTTPError as e:
        detail = e.read().decode('utf-8', errors='ignore')[:300]
        return jsonify({'statut': 'erreur', 'message': f'Erreur Brevo {e.code} : {detail}', 'env_vars_detectes': env_vars, 'version_code': version, 'key_longueur': len(api_key)})
    except Exception as e:
        return jsonify({'statut': 'erreur', 'message': str(e), 'env_vars_detectes': env_vars, 'version_code': version, 'key_longueur_raw': len(raw_key), 'key_longueur_clean': len(api_key)})

@app.route('/bons/<int:id>/supprimer', methods=['POST'])
@login_required
def bon_supprimer(id):
    b = BonIntervention.query.get_or_404(id)
    iid = b.intervention_id
    db.session.delete(b)
    db.session.commit()
    flash('Bon supprimé.', 'info')
    return redirect(url_for('intervention_detail', id=iid))

# ─── TOURNÉE ──────────────────────────────────────────────────────────────────

@app.route('/tournee')
@login_required
def tournee():
    date_str = request.args.get('date', datetime.now().strftime('%Y-%m-%d'))
    try:
        jour = datetime.strptime(date_str, '%Y-%m-%d').date()
    except ValueError:
        jour = datetime.now().date()
    interventions = Intervention.query.filter(
        db.func.date(Intervention.date_planifiee) == jour,
        Intervention.statut.in_(['planifiee', 'en_cours'])
    ).order_by(Intervention.date_planifiee).all()
    adresse_depart = get_param('adresse_depart', '6 rue d\'amiens 80110 thennes')
    return render_template('tournee.html', interventions=interventions,
                           date_str=date_str, jour=jour,
                           adresse_depart=adresse_depart)

@app.route('/tournee/api/optimiser')
@login_required
def tournee_optimiser():
    date_str = request.args.get('date', datetime.now().strftime('%Y-%m-%d'))
    depart = request.args.get('depart', '').strip()
    try:
        jour = datetime.strptime(date_str, '%Y-%m-%d').date()
    except ValueError:
        return jsonify({'error': 'Date invalide'}), 400

    interventions = Intervention.query.filter(
        db.func.date(Intervention.date_planifiee) == jour,
        Intervention.statut.in_(['planifiee', 'en_cours'])
    ).all()

    points = []
    sans_adresse = []
    for inter in interventions:
        cli = inter.client
        if not cli.adresse and not cli.ville:
            sans_adresse.append(inter.id)
            continue
        _geocoder_client(cli)
        time.sleep(0.3)  # respecter la limite Nominatim
        if cli.latitude and cli.longitude:
            points.append({
                'id': inter.id,
                'client': cli.nom_affichage,
                'adresse': f"{cli.adresse or ''} {cli.code_postal or ''} {cli.ville or ''}".strip(),
                'type': inter.type_intervention or '',
                'heure': inter.date_planifiee.strftime('%H:%M'),
                'telephone': cli.telephone or '',
                'lat': cli.latitude,
                'lon': cli.longitude,
                'url': url_for('intervention_detail', id=inter.id),
            })
        else:
            sans_adresse.append(inter.id)

    # Géocoder le point de départ si fourni
    depart_lat = depart_lon = None
    if depart:
        try:
            req = urllib.request.Request(
                f"https://nominatim.openstreetmap.org/search?q={urllib.request.quote(depart + ' France')}&format=json&limit=1",
                headers={'User-Agent': 'AgendaHPS/1.0'}
            )
            with urllib.request.urlopen(req, timeout=5) as resp:
                data = json.loads(resp.read())
                if data:
                    depart_lat = float(data[0]['lat'])
                    depart_lon = float(data[0]['lon'])
        except Exception:
            pass

    route_optimisee = _optimiser_tournee(points, depart_lat, depart_lon)

    # Distance totale estimée
    dist_total = 0
    all_pts = ([{'lat': depart_lat, 'lon': depart_lon}] if depart_lat else []) + route_optimisee
    for i in range(len(all_pts) - 1):
        dist_total += _haversine(all_pts[i]['lat'], all_pts[i]['lon'],
                                 all_pts[i+1]['lat'], all_pts[i+1]['lon'])

    # Lien Google Maps avec tous les waypoints (départ inclus si fourni)
    if route_optimisee:
        stops = '/'.join(f"{p['lat']},{p['lon']}" for p in route_optimisee)
        if depart_lat and depart_lon:
            gmaps_url = f"https://www.google.com/maps/dir/{depart_lat},{depart_lon}/{stops}"
        else:
            gmaps_url = f"https://www.google.com/maps/dir/{stops}"
        waze_first = f"https://waze.com/ul?ll={route_optimisee[0]['lat']},{route_optimisee[0]['lon']}&navigate=yes"
    else:
        gmaps_url = waze_first = ''

    return jsonify({
        'route': route_optimisee,
        'sans_adresse': sans_adresse,
        'distance_km': round(dist_total, 1),
        'gmaps_url': gmaps_url,
        'waze_url': waze_first,
        'depart_lat': depart_lat,
        'depart_lon': depart_lon,
    })

# ─── AUDITS DIAGNOSTIC ────────────────────────────────────────────────────────

@app.route('/audits')
@login_required
def audits_liste():
    audits = AuditClient.query.order_by(AuditClient.date_audit.desc()).all()
    return render_template('audits/liste.html', audits=audits)

@app.route('/clients/<int:id>/audits/nouveau', methods=['GET', 'POST'])
@login_required
def audit_nouveau(id):
    client = Client.query.get_or_404(id)
    if request.method == 'POST':
        data = _parse_audit_form(request.form)
        audit = AuditClient(reference=next_audit_ref(), client_id=id, **data)
        db.session.add(audit)
        db.session.commit()
        _sauvegarder_amdec_lignes(request.form, client_id=id, audit_id=audit.id)
        _lier_demande(request.form.get('demande_id'), client_id=id, audit_id=audit.id)
        _creer_interventions_suivi(
            request.form, client_id=id, adresse_defaut=_adresse_client(client),
            technicien_defaut=audit.technicien or '',
            titre_defaut=f"Suivi audit — {client.nom_affichage}")
        flash(f'Audit {audit.reference} créé.', 'success')
        return redirect(url_for('audit_detail', id=audit.id))
    techniciens = get_param('techniciens', '')
    today = datetime.now().date().strftime('%Y-%m-%d')
    # Depuis une demande client : type de site et nuisibles signalés repris
    dem = DemandeClient.query.get(request.args.get('demande', type=int) or 0)
    if dem and dem.client_id not in (None, id):
        dem = None
    return render_template('audits/form.html', client=client, audit=None, demande=dem,
                           prefill_nuisibles=dem.nuisibles if dem else [],
                           nuisibles_types=NUISIBLES_TYPES, techniciens=techniciens,
                           types_inter=get_param('types_intervention', ''),
                           adresse_client=_adresse_client(client),
                           today=today, amdec_modeles=AMDEC_MODELES,
                           amdec_echelle_g=AMDEC_ECHELLE_G, amdec_echelle_f=AMDEC_ECHELLE_F,
                           amdec_echelle_d=AMDEC_ECHELLE_D, amdec_fiches=[], amdec_fiches_json=[],
                           grille_frequences=GRILLE_FREQUENCES, grille_gravites=GRILLE_GRAVITES,
                           grille_niveaux=GRILLE_NIVEAUX,
                           prefill_batiment=request.args.get('batiment', '').strip(),
                           prefill_type_site=request.args.get('type_site', '').strip()
                               or (_DEMANDE_TYPE_SITE.get(dem.type_client, '') if dem else ''))

@app.route('/audits/<int:id>')
@login_required
def audit_detail(id):
    audit = AuditClient.query.get_or_404(id)
    return render_template('audits/detail.html', audit=audit,
                           show_amsom=_est_client_amsom(audit.client))

@app.route('/audits/<int:id>/modifier', methods=['GET', 'POST'])
@login_required
def audit_modifier(id):
    audit = AuditClient.query.get_or_404(id)
    if request.method == 'POST':
        data = _parse_audit_form(request.form)
        for k, v in data.items():
            setattr(audit, k, v)
        db.session.commit()
        _sauvegarder_amdec_lignes(request.form, client_id=audit.client_id, audit_id=audit.id)
        _creer_interventions_suivi(
            request.form, client_id=audit.client_id, adresse_defaut=_adresse_client(audit.client),
            technicien_defaut=audit.technicien or '',
            titre_defaut=f"Suivi audit — {audit.client.nom_affichage}")
        flash('Audit mis à jour.', 'success')
        return redirect(url_for('audit_detail', id=id))
    techniciens = get_param('techniciens', '')
    today = datetime.now().date().strftime('%Y-%m-%d')
    return render_template('audits/form.html', client=audit.client, audit=audit,
                           nuisibles_types=NUISIBLES_TYPES, techniciens=techniciens,
                           types_inter=get_param('types_intervention', ''),
                           adresse_client=_adresse_client(audit.client),
                           today=today, amdec_modeles=AMDEC_MODELES,
                           amdec_echelle_g=AMDEC_ECHELLE_G, amdec_echelle_f=AMDEC_ECHELLE_F,
                           amdec_echelle_d=AMDEC_ECHELLE_D, amdec_fiches=audit.amdec_fiches,
                           amdec_fiches_json=_amdec_fiches_json(audit.amdec_fiches),
                           grille_frequences=GRILLE_FREQUENCES, grille_gravites=GRILLE_GRAVITES,
                           grille_niveaux=GRILLE_NIVEAUX)

@app.route('/audits/<int:id>/finaliser', methods=['POST'])
@login_required
def audit_finaliser(id):
    audit = AuditClient.query.get_or_404(id)
    audit.statut = 'finalise'
    audit.date_finalisation = datetime.utcnow()
    db.session.commit()
    if audit.client.portal_actif:
        lien_p = url_for('portail_access', token=audit.client.access_token, _external=True)
        _notif_async(
            audit.client_id,
            sujet=f"Votre rapport d'audit est disponible ({audit.reference})",
            titre="📋 Rapport d'audit disponible",
            corps=(f"Votre diagnostic d'infestation et plan de gestion des nuisibles "
                   f"({audit.reference} — {audit.date_audit.strftime('%d/%m/%Y')}) "
                   f"est disponible dans votre espace client."),
            lien=lien_p,
        )
    msg = 'Audit finalisé.'
    if audit.client.portal_actif:
        msg += ' Client notifié.'
    flash(msg, 'success')
    return redirect(url_for('audit_detail', id=id))

@app.route('/audits/<int:id>/supprimer', methods=['POST'])
@login_required
def audit_supprimer(id):
    audit = AuditClient.query.get_or_404(id)
    cid = audit.client_id
    DemandeClient.query.filter_by(audit_id=audit.id).update(
        {DemandeClient.audit_id: None}, synchronize_session=False)
    PropositionTechnique.query.filter_by(audit_id=audit.id).delete(synchronize_session=False)
    db.session.delete(audit)
    db.session.commit()
    flash('Audit supprimé.', 'info')
    return redirect(url_for('client_detail', id=cid))

@app.route('/audits/<int:id>/pdf')
@login_required
def audit_pdf(id):
    audit = AuditClient.query.get_or_404(id)
    try:
        buf = generer_pdf_audit(audit)
        return send_file(buf, download_name=f"audit_{audit.reference}.pdf",
                         mimetype='application/pdf', as_attachment=bool(request.args.get('dl')))
    except Exception as e:
        flash(f'Erreur PDF : {e}', 'danger')
        return redirect(url_for('audit_detail', id=id))

# ─── DEMANDES CLIENTS (fiche de contact CEPA § 5.1) ──────────────────────────

def _lier_demande(demande_id, client_id=None, audit_id=None, intervention_id=None):
    """Rattache un audit / une intervention créé(e) depuis une demande client."""
    try:
        dem = DemandeClient.query.get(int(demande_id or 0))
    except (TypeError, ValueError):
        return
    if not dem or (dem.client_id and client_id and dem.client_id != client_id):
        return
    if client_id and not dem.client_id:
        dem.client_id = client_id
    if audit_id:
        dem.audit_id = audit_id
        if dem.statut == 'a_traiter':
            dem.statut = 'audit'
    if intervention_id:
        dem.intervention_id = intervention_id
        if dem.statut in ('a_traiter', 'audit'):
            dem.statut = 'intervention'
    db.session.commit()


def _parse_demande_form(form):
    def txt(k): return (form.get(k) or '').strip()
    try:
        dc = datetime.strptime(form.get('date_contact', ''), '%Y-%m-%dT%H:%M')
    except ValueError:
        dc = datetime.now().replace(second=0, microsecond=0)
    nuisibles = []
    for key, _label in NUISIBLES_TYPES:
        if form.get(f'nuis_{key}'):
            niveau = form.get(f'nuis_{key}_niveau', '')
            nuisibles.append({'type': key,
                              'niveau': niveau if niveau in dict(DEMANDE_NIVEAUX) else '',
                              'zones': txt(f'nuis_{key}_zones')})
    def choix(k, liste, defaut):
        v = form.get(k, defaut)
        return v if v in [x[0] for x in liste] else defaut
    cid = form.get('client_id', type=int)
    return dict(
        date_contact=dc, mode_contact=choix('mode_contact', DEMANDE_MODES, 'telephone'),
        recu_par=txt('recu_par'),
        client_id=cid if cid and Client.query.get(cid) else None,
        contact_nom=txt('contact_nom'), contact_fonction=txt('contact_fonction'), societe=txt('societe'),
        telephone=txt('telephone'), email=txt('email'), adresse=txt('adresse'),
        code_postal=txt('code_postal'), ville=txt('ville'), adresse_site=txt('adresse_site'),
        type_client=choix('type_client', DEMANDE_TYPES_CLIENT, 'particulier'), activite=txt('activite'),
        exigences=txt('exigences'), nuisibles_json=json.dumps(nuisibles, ensure_ascii=False),
        description=txt('description'), specificites_site=txt('specificites_site'), risques=txt('risques'),
        contrat_envisage=choix('contrat_envisage', DEMANDE_CONTRATS, 'a_definir'),
        urgence=choix('urgence', DEMANDE_URGENCES, 'normale'),
        statut=choix('statut', DEMANDE_STATUTS, 'a_traiter'), commentaires=txt('commentaires'),
    )


def _demande_form_ctx(demande, client=None):
    return dict(demande=demande, client=client,
                clients=Client.query.filter_by(actif=True).order_by(Client.nom).all(),
                nuisibles_types=NUISIBLES_TYPES, modes=DEMANDE_MODES, types_client=DEMANDE_TYPES_CLIENT,
                contrats=DEMANDE_CONTRATS, urgences=DEMANDE_URGENCES, statuts=DEMANDE_STATUTS,
                niveaux=DEMANDE_NIVEAUX, techniciens=get_param('techniciens', ''),
                maintenant=datetime.now().strftime('%Y-%m-%dT%H:%M'))


@app.route('/demandes')
@login_required
def demandes_liste():
    statut = request.args.get('statut', 'ouvertes')
    q = DemandeClient.query
    if statut == 'ouvertes':
        q = q.filter(DemandeClient.statut == 'a_traiter')
    elif statut in [s[0] for s in DEMANDE_STATUTS]:
        q = q.filter(DemandeClient.statut == statut)
    demandes = q.order_by(DemandeClient.date_contact.desc()).limit(300).all()
    compte = dict(db.session.query(DemandeClient.statut, db.func.count(DemandeClient.id))
                  .group_by(DemandeClient.statut).all())
    return render_template('demandes/liste.html', demandes=demandes, statut=statut,
                           statuts=DEMANDE_STATUTS, compte=compte)


@app.route('/demandes/nouvelle', methods=['GET', 'POST'])
@login_required
def demande_nouvelle():
    if request.method == 'POST':
        data = _parse_demande_form(request.form)
        dem = DemandeClient(reference=next_ref(DemandeClient, 'DEM'), **data)
        db.session.add(dem)
        db.session.commit()
        flash(f'Demande {dem.reference} enregistrée.', 'success')
        return redirect(url_for('demande_detail', id=dem.id))
    client = Client.query.get(request.args.get('client_id', type=int) or 0)
    dem = None
    if client:
        # Coordonnées reprises de la fiche client (modifiables)
        dem = DemandeClient(client_id=client.id,
                            contact_nom=client.nom_complet, societe=client.societe,
                            telephone=client.telephone, email=client.email, adresse=client.adresse,
                            code_postal=client.code_postal, ville=client.ville,
                            type_client='particulier' if client.type_client == 'particulier' else '')
    ctx = _demande_form_ctx(dem, client)
    ctx['nouvelle'] = True
    return render_template('demandes/form.html', **ctx)


@app.route('/demandes/<int:id>')
@login_required
def demande_detail(id):
    dem = DemandeClient.query.get_or_404(id)
    return render_template('demandes/detail.html', demande=dem, niveaux=dict(DEMANDE_NIVEAUX),
                           statuts=DEMANDE_STATUTS)


@app.route('/demandes/<int:id>/modifier', methods=['GET', 'POST'])
@login_required
def demande_modifier(id):
    dem = DemandeClient.query.get_or_404(id)
    if request.method == 'POST':
        for k, v in _parse_demande_form(request.form).items():
            setattr(dem, k, v)
        db.session.commit()
        flash('Demande mise à jour.', 'success')
        return redirect(url_for('demande_detail', id=id))
    ctx = _demande_form_ctx(dem, dem.client)
    ctx['nouvelle'] = False
    return render_template('demandes/form.html', **ctx)


@app.route('/demandes/<int:id>/statut', methods=['POST'])
@login_required
def demande_statut(id):
    dem = DemandeClient.query.get_or_404(id)
    s = request.form.get('statut')
    if s in [x[0] for x in DEMANDE_STATUTS]:
        dem.statut = s
        db.session.commit()
        flash(f'Statut : {dem.statut_label}', 'success')
    return redirect(url_for('demande_detail', id=id))


def _client_depuis_demande(dem):
    """Crée la fiche client à partir des coordonnées de la demande (si besoin)."""
    if dem.client:
        return dem.client
    pro = dem.type_client not in (None, '', 'particulier')
    nom, prenom = (dem.contact_nom or '').strip(), ''
    if not pro and ' ' in nom:
        prenom, nom = nom.split(' ', 1)
    c = Client(reference=next_ref(Client, 'CLT'),
               nom=nom or dem.societe or 'Client', prenom=prenom,
               societe=dem.societe if pro else '', type_client='professionnel' if pro else 'particulier',
               telephone=dem.telephone, email=dem.email, adresse=dem.adresse,
               code_postal=dem.code_postal, ville=dem.ville,
               notes=f"Créé depuis la demande {dem.reference}"
                     + (f" — contact : {dem.contact_nom} ({dem.contact_fonction})" if pro and dem.contact_fonction else ''))
    db.session.add(c)
    db.session.flush()
    dem.client_id = c.id
    db.session.commit()
    if c.adresse or c.ville:
        threading.Thread(target=lambda: _geocoder_avec_ctx(c.id), daemon=True).start()
    flash(f'Fiche client {c.reference} créée à partir de la demande.', 'success')
    return c


@app.route('/demandes/<int:id>/suite/<action>', methods=['POST'])
@login_required
def demande_suite(id, action):
    dem = DemandeClient.query.get_or_404(id)
    client = _client_depuis_demande(dem)
    if action == 'audit':
        return redirect(url_for('audit_nouveau', id=client.id, demande=dem.id))
    if action == 'intervention':
        return redirect(url_for('intervention_nouvelle', client_id=client.id, demande=dem.id))
    return redirect(url_for('client_detail', id=client.id))


@app.route('/demandes/<int:id>/supprimer', methods=['POST'])
@login_required
def demande_supprimer(id):
    dem = DemandeClient.query.get_or_404(id)
    db.session.delete(dem)
    db.session.commit()
    flash(f'Demande {dem.reference} supprimée.', 'info')
    return redirect(url_for('demandes_liste'))


def generer_pdf_demande(dem):
    """Fiche de contact client imprimable (trace de la demande initiale)."""
    if not PDF_OK:
        raise RuntimeError("ReportLab non installé.")
    from xml.sax.saxutils import escape as _esc
    buf = io.BytesIO()
    doc = SimpleDocTemplate(buf, pagesize=A4, rightMargin=1.8*cm, leftMargin=1.8*cm,
                            topMargin=1.6*cm, bottomMargin=1.6*cm,
                            title=f"Fiche de contact {dem.reference}")
    styles = getSampleStyleSheet()
    s_titre = ParagraphStyle('t', parent=styles['Title'], fontSize=14, alignment=TA_CENTER, spaceAfter=2)
    s_h = ParagraphStyle('h', parent=styles['Normal'], fontSize=10, fontName='Helvetica-Bold',
                         textColor=colors.HexColor('#1b8fc0'), spaceBefore=8, spaceAfter=3)
    s_n = ParagraphStyle('n', parent=styles['Normal'], fontSize=8.5, leading=11)
    s_c = ParagraphStyle('c', parent=styles['Normal'], fontSize=8.5, alignment=TA_CENTER, textColor=colors.grey)
    def P(v): return Paragraph(_esc(str(v or '—')).replace('\n', '<br/>'), s_n)
    def grille(lignes, larg=(4.2*cm, 13.2*cm)):
        t = Table([[Paragraph(f'<b>{a}</b>', s_n), P(b)] for a, b in lignes], colWidths=list(larg))
        t.setStyle(TableStyle([('GRID', (0, 0), (-1, -1), 0.4, colors.HexColor('#c9d3dc')),
                               ('BACKGROUND', (0, 0), (0, -1), colors.HexColor('#f0f6fa')),
                               ('VALIGN', (0, 0), (-1, -1), 'TOP'), ('PADDING', (0, 0), (-1, -1), 4)]))
        return t
    soc = get_param('societe', 'HPS')
    elems = []
    logo_path = os.path.join(os.path.dirname(__file__), 'static', 'logo.png')
    info_soc = ' | '.join(filter(None, [get_param('adresse'), get_param('telephone'), get_param('email')]))
    entete = Paragraph(f"<b>{_esc(soc)}</b><br/><font size='8'>{_esc(info_soc)}</font>",
                       ParagraphStyle('sh', parent=styles['Normal'], fontSize=9, alignment=TA_RIGHT))
    try:
        logo = RLImage(logo_path, width=4*cm, height=1.8*cm, kind='proportional') if os.path.exists(logo_path) else ''
    except Exception:
        logo = ''
    ht = Table([[logo, entete]], colWidths=[5*cm, 12.4*cm])
    ht.setStyle(TableStyle([('VALIGN', (0, 0), (-1, -1), 'MIDDLE'),
                            ('LINEBELOW', (0, 0), (-1, 0), 1.5, colors.HexColor('#1aabe3')),
                            ('BOTTOMPADDING', (0, 0), (-1, 0), 8)]))
    elems += [ht, Spacer(1, 0.3*cm), Paragraph('FICHE DE CONTACT CLIENT', s_titre),
              Paragraph(f'Référence <b>{dem.reference}</b> — enregistrement de la demande initiale '
                        f'(NF EN 16636 § 5.1)', s_c), Spacer(1, 0.2*cm)]

    elems.append(Paragraph('1. Prise de contact', s_h))
    elems.append(grille([('Date et heure', dem.date_contact.strftime('%d/%m/%Y à %H:%M') if dem.date_contact else ''),
                         ('Mode de contact', dem.mode_label), ('Reçue par', dem.recu_par),
                         ('Urgence', dem.urgence_label)]))
    elems.append(Paragraph('2. Demandeur', s_h))
    elems.append(grille([('Client', (dem.client.nom_affichage + (f' ({dem.client.reference})' if dem.client.reference else ''))
                          if dem.client else 'Prospect (pas encore de fiche client)'),
                         ('Contact / fonction', ' — '.join(p for p in [dem.contact_nom, dem.contact_fonction] if p)),
                         ('Société / organisme', dem.societe), ('Téléphone', dem.telephone), ('E-mail', dem.email),
                         ('Adresse', dem.adresse_complete),
                         ("Lieu(x) d'intervention", dem.adresse_site or 'Identique à l\'adresse ci-dessus')]))
    elems.append(Paragraph('3. Contexte du site', s_h))
    elems.append(grille([('Type de client', dem.type_client_label), ('Activité', dem.activite),
                         ('Exigences réglementaires / cahier des charges', dem.exigences),
                         ('Spécificités du site', dem.specificites_site),
                         ('Risques (client, tiers, environnement)', dem.risques)]))
    elems.append(Paragraph('4. Nuisibles signalés et demande', s_h))
    niv = dict(DEMANDE_NIVEAUX)
    lib = dict(NUISIBLES_TYPES)
    lignes = [[Paragraph('<b>Nuisible</b>', s_n), Paragraph('<b>Niveau estimé</b>', s_n),
               Paragraph('<b>Localisation indiquée</b>', s_n)]]
    for n in dem.nuisibles:
        lignes.append([P(lib.get(n.get('type'), n.get('type'))), P(niv.get(n.get('niveau'), '') or '—'), P(n.get('zones'))])
    if len(lignes) == 1:
        lignes.append([P('Non précisé'), P(''), P('')])
    tn = Table(lignes, colWidths=[5.5*cm, 3.4*cm, 8.5*cm])
    tn.setStyle(TableStyle([('GRID', (0, 0), (-1, -1), 0.4, colors.HexColor('#c9d3dc')),
                            ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor('#f0f6fa')),
                            ('VALIGN', (0, 0), (-1, -1), 'TOP'), ('PADDING', (0, 0), (-1, -1), 4)]))
    elems += [tn, Spacer(1, 0.15*cm), grille([('Demande exprimée', dem.description),
                                              ('Type de contrat envisagé', dem.contrat_label)])]
    elems.append(Paragraph('5. Suite donnée', s_h))
    suite = [('Statut', dem.statut_label)]
    if dem.audit:
        suite.append(('Diagnostic', f"{dem.audit.reference} du {dem.audit.date_audit.strftime('%d/%m/%Y')}"))
    if dem.intervention:
        suite.append(('Intervention', f"{dem.intervention.reference} le "
                                      f"{dem.intervention.date_planifiee.strftime('%d/%m/%Y à %H:%M')}"))
    suite.append(('Commentaires', dem.commentaires))
    elems.append(grille(suite))
    elems += [Spacer(1, 0.4*cm),
              Paragraph(f"Document généré le {datetime.now().strftime('%d/%m/%Y à %H:%M')} — {_esc(soc)}", s_c)]
    doc.build(elems)
    buf.seek(0)
    return buf


@app.route('/demandes/<int:id>/pdf')
@login_required
def demande_pdf(id):
    dem = DemandeClient.query.get_or_404(id)
    try:
        buf = generer_pdf_demande(dem)
        return send_file(buf, download_name=f"fiche_contact_{dem.reference}.pdf",
                         mimetype='application/pdf', as_attachment=bool(request.args.get('dl')))
    except Exception as e:
        flash(f'Erreur PDF : {e}', 'danger')
        return redirect(url_for('demande_detail', id=id))

# ─── PROPOSITION TECHNIQUE (CEPA § 5.7) ─────────────────────────────────────

_TRAITEMENT_RISQUES = [
    (('rongeurs',), "Rodenticides : risque d'ingestion par des enfants ou des animaux non cibles. Les appâts sont placés "
                    "uniquement dans des postes sécurisés, fixés et étiquetés, repérés sur un plan d'appâtage ; les "
                    "appâts consommés et les cadavres sont retirés à chaque passage."),
    (('blattes', 'punaises', 'fourmis', 'mouches', 'moustiques'),
     "Insecticides : application ciblée (gel, pulvérisation localisée) ; respecter le délai de rentrée indiqué, aérer, "
     "éloigner les animaux domestiques et aquariums, protéger les denrées et ustensiles pendant le traitement."),
    (('guepes',), "Destruction de nids : périmètre de sécurité pendant l'intervention, travail en hauteur avec matériel "
                  "adapté, produit appliqué directement dans le nid ; ne pas s'approcher du nid dans les 24 h qui suivent."),
    (('pigeons',), "Dispositifs anti-pigeons (filets, pics) : vérification préalable de l'absence d'espèces protégées "
                   "(hirondelles, martinets, chauves-souris) et de nichées."),
    (('taupes',), "Taupes : piégeage mécanique, sans produit chimique ; pièges signalés et relevés."),
]


def _proposition_prefill(audit):
    """Préremplit les points g à j à partir du diagnostic et du plan de gestion de l'audit."""
    lignes = []
    for t in audit.traitements:
        det = ' — '.join(p for p in [t.get('zones') and f"zones : {t['zones']}",
                                     t.get('frequence') and f"fréquence : {t['frequence']}",
                                     t.get('produit') and f"produit / méthode : {t['produit']}"] if p)
        lignes.append(f"- {t.get('type', '')}" + (f" ({det})" if det else ''))
    pco = [m['mesure'] for m in audit.mesures if m.get('pco')]
    strategie = ''
    if audit.mesures_immediates:
        strategie += f"Mesures immédiates : {audit.mesures_immediates}\n\n"
    if lignes:
        strategie += "Traitements proposés :\n" + '\n'.join(lignes) + '\n\n'
    if pco:
        strategie += "Actions réalisées par HPS 3D :\n" + '\n'.join(f"- {m}" for m in pco) + '\n\n'
    if audit.frequence:
        strategie += f"Fréquence de visite préconisée : {audit.frequence}\n"
    cli = [m['mesure'] for m in audit.mesures if m.get('client')]
    prevention = ''
    if cli:
        prevention += "À la charge du client :\n" + '\n'.join(f"- {m}" for m in cli) + '\n\n'
    if audit.recommandations:
        prevention += audit.recommandations + '\n\n'
    prevention += ("Le client s'engage à laisser l'accès aux zones à traiter, à ne pas déplacer les postes "
                   "d'appâtage ni les dispositifs, et à signaler toute nouvelle activité de nuisibles.")
    types = {n.get('type') for n in audit.nuisibles}
    risques = [txt for cles, txt in _TRAITEMENT_RISQUES if types & set(cles)]
    risques.append("Les fiches de données de sécurité (FDS) des produits utilisés sont disponibles sur demande "
                   "et sur votre espace client.")
    assistance = []
    if audit.points_entree:
        assistance.append("Rebouchage des points d'entrée par une entreprise du bâtiment si les travaux dépassent "
                          "le cadre de notre intervention.")
    if 'abeilles' in types:
        assistance.append("Essaim d'abeilles : récupération par un apiculteur.")
    return dict(strategie=strategie.strip(), prevention_client=prevention.strip(),
                risques_traitement='\n\n'.join(risques), assistance_exterieure='\n'.join(assistance))


def _parse_proposition_form(form):
    def txt(k): return (form.get(k) or '').strip()
    try:
        d = datetime.strptime(form.get('date_proposition', ''), '%Y-%m-%d').date()
    except ValueError:
        d = _maintenant_fr().date()
    montant = None
    m = txt('devis_montant_ht').replace(' ', '').replace(' ', '').replace('€', '').replace(',', '.')
    if m:
        try:
            montant = round(float(m), 2)
        except ValueError:
            montant = None
    tc = form.get('type_contrat', 'annuel')
    statut = form.get('statut', 'brouillon')
    return dict(date_proposition=d, site=txt('site'), type_contrat=tc if tc in ('ponctuel', 'annuel') else 'annuel',
                duree=txt('duree'), devis_numero=txt('devis_numero'), devis_montant_ht=montant,
                strategie=txt('strategie'), prevention_client=txt('prevention_client'),
                assistance_exterieure=txt('assistance_exterieure'), risques_traitement=txt('risques_traitement'),
                autres_infos=txt('autres_infos'),
                statut=statut if statut in [s[0] for s in PROPOSITION_STATUTS] else 'brouillon')


@app.route('/audits/<int:id>/proposition/nouvelle', methods=['GET', 'POST'])
@login_required
def proposition_nouvelle(id):
    audit = AuditClient.query.get_or_404(id)
    if request.method == 'POST':
        data = _parse_proposition_form(request.form)
        if data['statut'] == 'signee':
            data['statut'] = 'brouillon'   # la signature passe par l'écran de la proposition
        p = PropositionTechnique(reference=next_ref(PropositionTechnique, 'PROP'), audit_id=audit.id,
                                 client_id=audit.client_id, **data)
        db.session.add(p)
        db.session.commit()
        flash(f'Proposition technique {p.reference} créée.', 'success')
        return redirect(url_for('proposition_detail', id=p.id))
    pre = _proposition_prefill(audit)
    p = PropositionTechnique(audit_id=audit.id, client_id=audit.client_id, date_proposition=_maintenant_fr().date(),
                             site=', '.join(x for x in [_adresse_client(audit.client), audit.batiment] if x),
                             type_contrat='annuel' if audit.frequence else 'ponctuel',
                             duree='1 an' if audit.frequence else '', **pre)
    return render_template('propositions/form.html', p=p, audit=audit, nouvelle=True, statuts=PROPOSITION_STATUTS)


@app.route('/propositions/<int:id>')
@login_required
def proposition_detail(id):
    p = PropositionTechnique.query.get_or_404(id)
    return render_template('propositions/detail.html', p=p, audit=p.audit, statuts=PROPOSITION_STATUTS,
                           infos=NUISIBLES_INFOS)


@app.route('/propositions/<int:id>/modifier', methods=['GET', 'POST'])
@login_required
def proposition_modifier(id):
    p = PropositionTechnique.query.get_or_404(id)
    if request.method == 'POST':
        data = _parse_proposition_form(request.form)
        if data['statut'] == 'signee' and not (p.signature_image or p.statut == 'signee'):
            data['statut'] = p.statut
        for k, v in data.items():
            setattr(p, k, v)
        db.session.commit()
        flash('Proposition mise à jour.', 'success')
        return redirect(url_for('proposition_detail', id=id))
    return render_template('propositions/form.html', p=p, audit=p.audit, nouvelle=False, statuts=PROPOSITION_STATUTS)


@app.route('/propositions/<int:id>/signer', methods=['POST'])
@login_required
def proposition_signer(id):
    p = PropositionTechnique.query.get_or_404(id)
    sig = request.form.get('signature_data', '').strip()
    nom = request.form.get('signataire_nom', '').strip()
    if request.form.get('papier'):
        # Signée sur papier : on trace seulement la date et le nom
        p.signature_image = None
    elif not sig.startswith('data:image/png;base64,') or len(sig) > 600000:
        flash('Signature absente ou invalide.', 'danger')
        return redirect(url_for('proposition_detail', id=id))
    else:
        p.signature_image = sig
    p.signataire_nom = nom
    p.date_signature = _maintenant_fr()
    p.statut = 'signee'
    db.session.commit()
    flash('Proposition signée.', 'success')
    return redirect(url_for('proposition_detail', id=id))


@app.route('/propositions/<int:id>/supprimer', methods=['POST'])
@login_required
def proposition_supprimer(id):
    p = PropositionTechnique.query.get_or_404(id)
    aid = p.audit_id
    db.session.delete(p)
    db.session.commit()
    flash(f'Proposition {p.reference} supprimée.', 'info')
    return redirect(url_for('audit_detail', id=aid))


def generer_pdf_proposition(p):
    """Proposition formelle au client (§ 5.7 NF EN 16636), points a à l + signatures."""
    if not PDF_OK:
        raise RuntimeError("ReportLab non installé.")
    from xml.sax.saxutils import escape as _esc
    audit, cli = p.audit, p.client
    buf = io.BytesIO()
    doc = SimpleDocTemplate(buf, pagesize=A4, rightMargin=1.8*cm, leftMargin=1.8*cm,
                            topMargin=1.5*cm, bottomMargin=1.5*cm,
                            title=f"Proposition technique {p.reference}")
    styles = getSampleStyleSheet()
    s_titre = ParagraphStyle('t', parent=styles['Title'], fontSize=14, alignment=TA_CENTER, spaceAfter=2)
    s_h = ParagraphStyle('h', parent=styles['Normal'], fontSize=10, fontName='Helvetica-Bold',
                         textColor=colors.HexColor('#1b8fc0'), spaceBefore=8, spaceAfter=3)
    s_n = ParagraphStyle('n', parent=styles['Normal'], fontSize=8.8, leading=11.5)
    s_c = ParagraphStyle('c', parent=styles['Normal'], fontSize=8.5, alignment=TA_CENTER, textColor=colors.grey)
    def P(v, st=s_n): return Paragraph(_esc(str(v or '—')).replace('\n', '<br/>'), st)
    def H(lettre, titre): return Paragraph(f"{lettre}. {titre}", s_h)
    def grille(lignes, larg=(4.2*cm, 13.2*cm)):
        t = Table([[Paragraph(f'<b>{a}</b>', s_n), b if not isinstance(b, (str, type(None))) else P(b)]
                   for a, b in lignes], colWidths=list(larg))
        t.setStyle(TableStyle([('GRID', (0, 0), (-1, -1), 0.4, colors.HexColor('#c9d3dc')),
                               ('BACKGROUND', (0, 0), (0, -1), colors.HexColor('#f0f6fa')),
                               ('VALIGN', (0, 0), (-1, -1), 'TOP'), ('PADDING', (0, 0), (-1, -1), 4)]))
        return t
    soc = get_param('societe', 'HPS')
    elems = []
    logo_path = os.path.join(os.path.dirname(__file__), 'static', 'logo.png')
    info_soc = ' | '.join(filter(None, [get_param('adresse'), get_param('telephone'), get_param('email')]))
    entete = Paragraph(f"<b>{_esc(soc)}</b><br/><font size='8'>{_esc(info_soc)}</font>",
                       ParagraphStyle('sh', parent=styles['Normal'], fontSize=9, alignment=TA_RIGHT))
    try:
        logo = RLImage(logo_path, width=4*cm, height=1.8*cm, kind='proportional') if os.path.exists(logo_path) else ''
    except Exception:
        logo = ''
    ht = Table([[logo, entete]], colWidths=[5*cm, 12.4*cm])
    ht.setStyle(TableStyle([('VALIGN', (0, 0), (-1, -1), 'MIDDLE'),
                            ('LINEBELOW', (0, 0), (-1, 0), 1.5, colors.HexColor('#1aabe3')),
                            ('BOTTOMPADDING', (0, 0), (-1, 0), 8)]))
    elems += [ht, Spacer(1, 0.3*cm), Paragraph('PROPOSITION TECHNIQUE', s_titre),
              Paragraph(f"Référence <b>{p.reference}</b> du {p.date_proposition.strftime('%d/%m/%Y')} — "
                        f"établie d'après le diagnostic {audit.reference} — annexe au devis"
                        f"{' n° ' + _esc(p.devis_numero) if p.devis_numero else ''}", s_c), Spacer(1, 0.25*cm)]
    elems.append(grille([('Client', cli.nom_affichage + (f" ({cli.reference})" if cli.reference else '')),
                         ('Adresse', _adresse_client(cli)), ('Site à traiter', p.site),
                         ('Type de contrat', p.type_contrat_label + (f" — {p.duree}" if p.duree else '')),
                         ('Diagnostic du', f"{audit.date_audit.strftime('%d/%m/%Y')} par {audit.technicien or '—'}")]))

    # a — analyse du risque
    elems.append(H('a', 'Analyse du risque'))
    a_txt = [('Niveau de risque', audit.niveau_label + (f" ({audit.risque_frequence_label} × {audit.risque_gravite_label})"
                                                        if audit.risque_frequence and audit.risque_gravite else ''))]
    if audit.situation_site_label:
        a_txt.append(('Situation du site', audit.situation_site_label))
    if audit.type_site:
        a_txt.append(('Type de site', audit.type_site))
    elems.append(grille(a_txt))
    # b, c, d, e — nuisibles
    niv = {'faible': 'Faible', 'moyen': 'Moyen', 'eleve': 'Élevé', 'critique': 'Critique'}
    elems.append(H('b–e', "Nuisibles identifiés, informations, niveau d'infestation et risques associés"))
    if audit.nuisibles:
        rows = [[Paragraph('<b>b. Nuisible</b>', s_n), Paragraph("<b>d. Niveau / localisation</b>", s_n),
                 Paragraph('<b>c. Informations</b>', s_n), Paragraph('<b>e. Risques associés</b>', s_n)]]
        for n in audit.nuisibles:
            info, risq = NUISIBLES_INFOS.get(n.get('type'), ('', ''))
            rows.append([P(n.get('label') or n.get('type')),
                         P(' — '.join(x for x in [niv.get(n.get('niveau'), n.get('niveau')), n.get('zones')] if x)),
                         P(info), P(risq)])
        tn = Table(rows, colWidths=[3*cm, 3.4*cm, 5.5*cm, 5.5*cm], repeatRows=1)
        tn.setStyle(TableStyle([('GRID', (0, 0), (-1, -1), 0.4, colors.HexColor('#c9d3dc')),
                                ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor('#f0f6fa')),
                                ('VALIGN', (0, 0), (-1, -1), 'TOP'), ('PADDING', (0, 0), (-1, -1), 4)]))
        elems.append(tn)
    else:
        elems.append(P("Aucune infestation constatée lors du diagnostic : proposition de surveillance préventive."))
    # f — facteurs
    facteurs = [audit.facteurs_favorisants] + [f"{n.get('label') or n.get('type')} : {n['facteurs']}"
                                               for n in audit.nuisibles if n.get('facteurs')]
    if audit.points_entree:
        facteurs.append(f"Points d'entrée : {audit.points_entree}")
    elems += [H('f', "Facteurs favorisant l'infestation"), P('\n'.join(x for x in facteurs if x))]
    elems += [H('g', "Stratégie proposée et méthodes d'intervention"), P(p.strategie)]
    elems += [H('h', 'Prévention et responsabilités du client'), P(p.prevention_client)]
    if p.assistance_exterieure:
        elems += [H('i', 'Assistance extérieure suggérée'), P(p.assistance_exterieure)]
    elems += [H('j', 'Risques liés au traitement proposé et précautions'), P(p.risques_traitement)]
    if p.autres_infos:
        elems += [H('k', 'Autres informations'), P(p.autres_infos)]
    # l — proposition chiffrée
    elems.append(H('l', 'Proposition chiffrée'))
    if p.devis_numero:
        chif = f"Devis n° {p.devis_numero} joint" + (f", d'un montant de {p.montant_fr}" if p.montant_fr else '') + \
               ". La présente proposition technique fait partie intégrante de ce devis."
    else:
        chif = "Devis joint. La présente proposition technique fait partie intégrante de ce devis."
    elems.append(P(chif))
    elems.append(Spacer(1, 0.4*cm))
    # Signatures
    img = _sig_to_image(p.signature_image) if p.signature_image else ''
    date_sig = p.date_signature.strftime('%d/%m/%Y à %H:%M') if p.date_signature else ''
    gauche = [Paragraph(f'<b>Pour {_esc(soc)}</b>', s_n),
              P(f"{audit.technicien or 'Nicolas Jacques'} — le {p.date_proposition.strftime('%d/%m/%Y')}")]
    droite = [Paragraph("<b>Bon pour accord du client</b>", s_n),
              P("Nom, date, signature et cachet :" if not p.date_signature else
                f"{p.signataire_nom or '—'} — signé le {date_sig}")]
    if img:
        droite.append(img)
    sig = Table([[gauche, droite]], colWidths=[8.7*cm, 8.7*cm], rowHeights=[3.6*cm])
    sig.setStyle(TableStyle([('BOX', (0, 0), (0, 0), 0.8, colors.black), ('BOX', (1, 0), (1, 0), 0.8, colors.black),
                             ('VALIGN', (0, 0), (-1, -1), 'TOP'), ('PADDING', (0, 0), (-1, -1), 6)]))
    from reportlab.platypus import KeepTogether
    elems.append(KeepTogether([sig]))
    elems += [Spacer(1, 0.3*cm),
              Paragraph(f"Proposition établie conformément à la norme NF EN 16636 (§ 5.7) — {_esc(soc)}", s_c)]
    doc.build(elems)
    buf.seek(0)
    return buf


@app.route('/propositions/<int:id>/pdf')
@login_required
def proposition_pdf(id):
    p = PropositionTechnique.query.get_or_404(id)
    try:
        buf = generer_pdf_proposition(p)
        nom = f"proposition_{p.reference}" + (f"_devis_{p.devis_numero}" if p.devis_numero else '')
        nom = re.sub(r'[^A-Za-z0-9_.-]+', '_', nom)
        return send_file(buf, download_name=f"{nom}.pdf", mimetype='application/pdf',
                         as_attachment=bool(request.args.get('dl')))
    except Exception as e:
        flash(f'Erreur PDF : {e}', 'danger')
        return redirect(url_for('proposition_detail', id=id))

# ─── SAUVEGARDE DE LA BASE (CEPA / NF EN 16636 § 6.4) ───────────────────────
# Export complet (une table = un fichier JSON) dans un ZIP : téléchargeable
# depuis Paramètres, et envoyé automatiquement par e-mail chaque mois.
_SAUV_COLONNES_SECRETES = {'password_hash', 'portal_password_hash', 'reset_token', 'reset_token_expiry'}
_SAUV_LIMITE_MAIL = 200_000      # dans la copie envoyée par e-mail, les fichiers (photos…) plus gros sont retirés


def _sauv_valeur(v):
    from decimal import Decimal
    import datetime as _dt
    if isinstance(v, (_dt.datetime, _dt.date, _dt.time)):
        return v.isoformat()
    if isinstance(v, Decimal):
        return str(v)
    if isinstance(v, (bytes, bytearray, memoryview)):
        return base64.b64encode(bytes(v)).decode('ascii')
    return v


def generer_sauvegarde(chemin, pour_email=False):
    """Écrit le ZIP de sauvegarde dans `chemin` et renvoie le nombre de lignes par table.
    pour_email : retire les secrets (mots de passe, jetons) et les gros fichiers."""
    import zipfile
    comptes = {}
    with zipfile.ZipFile(chemin, 'w', compression=zipfile.ZIP_DEFLATED, compresslevel=6) as z:
        for table in db.metadata.sorted_tables:
            cols = [c.name for c in table.columns]
            lignes = []
            try:
                res = db.session.execute(table.select()).mappings()
                for r in res:
                    d = {}
                    for c in cols:
                        v = _sauv_valeur(r.get(c))
                        if pour_email:
                            if c in _SAUV_COLONNES_SECRETES:
                                v = None
                            elif isinstance(v, str) and len(v) > _SAUV_LIMITE_MAIL:
                                v = '[fichier non inclus dans la copie e-mail — voir la sauvegarde complète]'
                        d[c] = v
                    if pour_email and table.name == 'parametres' and any(
                            m in (d.get('cle') or '').lower() for m in ('token', 'secret', 'password', 'mdp')):
                        d['valeur'] = None
                    lignes.append(d)
            except Exception as e:
                db.session.rollback()
                lignes = {'erreur': str(e)}
            comptes[table.name] = len(lignes) if isinstance(lignes, list) else 'erreur'
            z.writestr(f"tables/{table.name}.json", json.dumps(lignes, ensure_ascii=False, indent=1))
        manifeste = {'application': 'Agenda HPS 3D', 'date': _maintenant_fr().strftime('%d/%m/%Y %H:%M'),
                     'type': 'copie e-mail (sans secrets ni gros fichiers)' if pour_email else 'complète',
                     'tables': comptes}
        z.writestr('manifeste.json', json.dumps(manifeste, ensure_ascii=False, indent=2))
        z.writestr('LISEZMOI.txt',
                   "Sauvegarde de l'application Agenda HPS 3D\n"
                   f"Date : {manifeste['date']} — type : {manifeste['type']}\n\n"
                   "Le dossier tables/ contient une copie de chaque table de la base (format JSON, une ligne\n"
                   "par enregistrement). Le fichier manifeste.json indique le nombre d'enregistrements par table.\n"
                   "À conserver au moins un an (NF EN 16636 § 6.4). Ne pas transmettre : contient des données clients.\n")
    return comptes


def _sauv_journal(entree):
    try:
        j = json.loads(get_param('sauvegardes_journal', '[]') or '[]')
    except ValueError:
        j = []
    j.insert(0, entree)
    set_param('sauvegardes_journal', json.dumps(j[:36], ensure_ascii=False))


def envoyer_sauvegarde_email(origine='automatique'):
    """Génère la copie e-mail et l'envoie à l'adresse de contact. Renvoie (ok, message)."""
    import tempfile
    api_key = ''.join(os.environ.get('APP_BREVO_API_KEY', '').split())
    dest = get_param('email') or os.environ.get('APP_MAIL_USERNAME', '')
    date = _maintenant_fr()
    if not api_key or not dest:
        ok, msg, taille, comptes = False, "Clé API Brevo ou e-mail de contact manquant.", 0, {}
    else:
        with tempfile.NamedTemporaryFile(suffix='.zip') as f:
            comptes = generer_sauvegarde(f.name, pour_email=True)
            f.seek(0)
            contenu = f.read()
        taille = len(contenu)
        nom = f"sauvegarde_agenda_{date.strftime('%Y-%m-%d')}.zip"
        total = sum(v for v in comptes.values() if isinstance(v, int))
        soc = get_param('societe', 'HPS')
        payload = json.dumps({
            "sender": {"name": soc, "email": dest}, "to": [{"email": dest}],
            "subject": f"Sauvegarde mensuelle de l'agenda — {date.strftime('%d/%m/%Y')}",
            "htmlContent": (f"<p>Voici la sauvegarde {origine} de la base de l'application "
                            f"({total} enregistrements, {round(taille / 1024 / 1024, 1)} Mo).</p>"
                            "<p>À enregistrer dans le dossier CEPA (conservation au moins un an, NF EN 16636 § 6.4). "
                            "Les photos et documents volumineux ne sont pas dans cette copie : la sauvegarde complète "
                            "se télécharge depuis Paramètres → Sauvegardes.</p>"),
            "attachment": [{"name": nom, "content": base64.b64encode(contenu).decode('ascii')}],
        }).encode('utf-8')
        req = urllib.request.Request('https://api.brevo.com/v3/smtp/email', data=payload,
                                     headers={'api-key': api_key, 'Content-Type': 'application/json'}, method='POST')
        try:
            with urllib.request.urlopen(req, timeout=60) as resp:
                ok = resp.status in (200, 201, 202)
                msg = f"Sauvegarde envoyée à {dest}." if ok else f"Erreur Brevo : statut {resp.status}"
        except urllib.error.HTTPError as e:
            ok, msg = False, f"Erreur Brevo {e.code} : {e.read().decode('utf-8', errors='ignore')[:200]}"
        except Exception as e:
            ok, msg = False, str(e)[:200]
    _sauv_journal({'date': date.strftime('%Y-%m-%d %H:%M'), 'type': f"E-mail ({origine})",
                   'taille_ko': round(taille / 1024), 'ok': ok, 'message': msg,
                   'enregistrements': sum(v for v in comptes.values() if isinstance(v, int))})
    return ok, msg


def sauvegarde_mensuelle_si_due():
    """Appelée par la boucle de surveillance : une sauvegarde par mois, à partir du 1er à 3 h."""
    maintenant = _maintenant_fr()
    mois = maintenant.strftime('%Y-%m')
    if maintenant.hour < 3 or get_param('sauvegarde_auto_mois', '') == mois:
        return
    set_param('sauvegarde_auto_mois', mois)   # posé avant l'envoi : évite un doublon entre workers
    ok, msg = envoyer_sauvegarde_email('mensuelle automatique')
    if not ok:
        envoyer_email_admin("⚠️ Sauvegarde mensuelle échouée",
                            f"<p>La sauvegarde automatique du {maintenant.strftime('%d/%m/%Y')} n'a pas pu être envoyée : "
                            f"{msg}</p><p>Téléchargez-la depuis Paramètres → Sauvegardes.</p>")


@app.route('/parametres/sauvegardes')
@login_required
def sauvegardes():
    try:
        journal = json.loads(get_param('sauvegardes_journal', '[]') or '[]')
    except ValueError:
        journal = []
    return render_template('sauvegardes.html', journal=journal,
                           email=get_param('email') or os.environ.get('APP_MAIL_USERNAME', ''),
                           prochaine=(_maintenant_fr().replace(day=1) + timedelta(days=32)).replace(day=1))


@app.route('/parametres/sauvegardes/telecharger', methods=['POST'])
@login_required
def sauvegarde_telecharger():
    import tempfile
    f = tempfile.NamedTemporaryFile(suffix='.zip', delete=False)
    f.close()
    comptes = generer_sauvegarde(f.name)
    date = _maintenant_fr()
    taille = os.path.getsize(f.name)
    _sauv_journal({'date': date.strftime('%Y-%m-%d %H:%M'), 'type': 'Téléchargement complet',
                   'taille_ko': round(taille / 1024), 'ok': True,
                   'message': f"Téléchargée par {current_user.nom or current_user.username}",
                   'enregistrements': sum(v for v in comptes.values() if isinstance(v, int))})
    with open(f.name, 'rb') as fh:
        data = io.BytesIO(fh.read())
    os.unlink(f.name)
    return send_file(data, download_name=f"sauvegarde_complete_agenda_{date.strftime('%Y-%m-%d_%Hh%M')}.zip",
                     mimetype='application/zip', as_attachment=True)


@app.route('/parametres/sauvegardes/envoyer', methods=['POST'])
@login_required
def sauvegarde_envoyer():
    ok, msg = envoyer_sauvegarde_email('manuelle')
    flash(msg, 'success' if ok else 'danger')
    return redirect(url_for('sauvegardes'))

# ─── AMDEC (FMEA) ─────────────────────────────────────────────────────────────

def _parse_amdec_form(form):
    return dict(
        categorie=form.get('categorie', 'metier'),
        client_id=int(form['client_id']) if form.get('client_id') else None,
        audit_id=int(form['audit_id']) if form.get('audit_id') else None,
        processus=form.get('processus', '').strip(),
        mode_defaillance=form.get('mode_defaillance', '').strip(),
        effet=form.get('effet', '').strip(),
        cause=form.get('cause', '').strip(),
        gravite=max(1, min(5, int(form.get('gravite') or 1))),
        frequence=max(1, min(5, int(form.get('frequence') or 1))),
        detectabilite=max(1, min(5, int(form.get('detectabilite') or 1))),
        actions_correctives=form.get('actions_correctives', '').strip(),
        statut=form.get('statut', 'ouvert'),
    )

@app.route('/amdec')
@login_required
def amdec_liste():
    categorie = request.args.get('categorie', '')
    query = AmdecFiche.query
    if categorie in ('metier', 'technique'):
        query = query.filter_by(categorie=categorie)
    fiches = query.all()
    fiches.sort(key=lambda f: f.criticite, reverse=True)
    return render_template('amdec/liste.html', fiches=fiches, categorie=categorie)

@app.route('/amdec/nouvelle', methods=['GET', 'POST'])
@login_required
def amdec_nouvelle():
    if request.method == 'POST':
        data = _parse_amdec_form(request.form)
        if not data['mode_defaillance']:
            flash('Le mode de défaillance est obligatoire.', 'warning')
            return redirect(url_for('amdec_nouvelle'))
        fiche = AmdecFiche(reference=next_ref(AmdecFiche, 'AMD'), **data)
        db.session.add(fiche)
        db.session.commit()
        flash(f'Fiche AMDEC {fiche.reference} créée.', 'success')
        return redirect(url_for('amdec_detail', id=fiche.id))
    clients = Client.query.filter_by(actif=True).order_by(Client.nom).all()
    client_id = request.args.get('client_id', type=int)
    audit_id = request.args.get('audit_id', type=int)
    categorie = request.args.get('categorie', 'metier')
    audits = AuditClient.query.order_by(AuditClient.date_audit.desc()).all()
    return render_template('amdec/form.html', fiche=None, clients=clients, audits=audits,
                           client_id=client_id, audit_id=audit_id, categorie=categorie,
                           amdec_modeles=AMDEC_MODELES, amdec_echelle_g=AMDEC_ECHELLE_G,
                           amdec_echelle_f=AMDEC_ECHELLE_F, amdec_echelle_d=AMDEC_ECHELLE_D)

@app.route('/amdec/<int:id>')
@login_required
def amdec_detail(id):
    fiche = AmdecFiche.query.get_or_404(id)
    return render_template('amdec/detail.html', fiche=fiche)

@app.route('/amdec/<int:id>/modifier', methods=['GET', 'POST'])
@login_required
def amdec_modifier(id):
    fiche = AmdecFiche.query.get_or_404(id)
    if request.method == 'POST':
        data = _parse_amdec_form(request.form)
        if not data['mode_defaillance']:
            flash('Le mode de défaillance est obligatoire.', 'warning')
            return redirect(url_for('amdec_modifier', id=id))
        for k, v in data.items():
            setattr(fiche, k, v)
        db.session.commit()
        flash('Fiche AMDEC mise à jour.', 'success')
        return redirect(url_for('amdec_detail', id=id))
    clients = Client.query.filter_by(actif=True).order_by(Client.nom).all()
    audits = AuditClient.query.order_by(AuditClient.date_audit.desc()).all()
    return render_template('amdec/form.html', fiche=fiche, clients=clients, audits=audits,
                           client_id=fiche.client_id, audit_id=fiche.audit_id, categorie=fiche.categorie,
                           amdec_modeles=AMDEC_MODELES, amdec_echelle_g=AMDEC_ECHELLE_G,
                           amdec_echelle_f=AMDEC_ECHELLE_F, amdec_echelle_d=AMDEC_ECHELLE_D)

@app.route('/amdec/<int:id>/supprimer', methods=['POST'])
@login_required
def amdec_supprimer(id):
    fiche = AmdecFiche.query.get_or_404(id)
    db.session.delete(fiche)
    db.session.commit()
    flash('Fiche AMDEC supprimée.', 'info')
    return redirect(url_for('amdec_liste'))

@app.route('/portail/<token>/audits/<int:aid>')
def portail_audit_detail(token, aid):
    c, _pc = _portail_resoudre(token)
    if not c: abort(404)
    if flask_session.get('portal_cid') != c.id:
        return redirect(url_for('portail_access', token=token))
    audit = AuditClient.query.filter_by(id=aid, client_id=c.id, statut='finalise').first_or_404()
    return render_template('portal/audit_detail.html', client=c, token=token, audit=audit)

@app.route('/portail/<token>/audits/<int:aid>/pdf')
def portail_audit_pdf(token, aid):
    c, _pc = _portail_resoudre(token)
    if not c: abort(404)
    if flask_session.get('portal_cid') != c.id:
        return redirect(url_for('portail_access', token=token))
    audit = AuditClient.query.filter_by(id=aid, client_id=c.id, statut='finalise').first_or_404()
    try:
        buf = generer_pdf_audit(audit)
        return send_file(buf, download_name=f"audit_{audit.reference}.pdf", mimetype='application/pdf')
    except Exception as e:
        flash(f'Erreur PDF : {e}', 'danger')
        return redirect(url_for('portail_audit_detail', token=token, aid=aid))

# ─── DOCUMENTS TECHNIQUES & FDS ───────────────────────────────────────────────

@app.route('/clients/<int:id>/documents/associer', methods=['POST'])
@login_required
def client_document_associer(id):
    c = Client.query.get_or_404(id)
    doc_id = request.form.get('document_id', type=int)
    if doc_id:
        existing = ClientDocument.query.filter_by(client_id=id, document_id=doc_id).first()
        if not existing:
            db.session.add(ClientDocument(client_id=id, document_id=doc_id))
            db.session.commit()
            flash('Document associé au client.', 'success')
        else:
            flash('Ce document est déjà associé à ce client.', 'info')
    return redirect(url_for('client_detail', id=id) + '#docs')

@app.route('/clients/<int:id>/documents/<int:did>/retirer', methods=['POST'])
@login_required
def client_document_retirer(id, did):
    cd = ClientDocument.query.filter_by(client_id=id, document_id=did).first_or_404()
    db.session.delete(cd)
    db.session.commit()
    flash('Document retiré du client.', 'success')
    return redirect(url_for('client_detail', id=id) + '#docs')

@app.route('/documents')
@login_required
def documents_liste():
    docs = DocumentTechnique.query.order_by(
        DocumentTechnique.type_prestation, DocumentTechnique.type_doc, DocumentTechnique.nom
    ).all()
    grouped = {}
    for d in docs:
        k = d.type_prestation or 'Général'
        grouped.setdefault(k, {'ft': [], 'fds': []})
        bucket = d.type_doc if d.type_doc in ('ft', 'fds') else 'ft'
        grouped[k][bucket].append(d)
    return render_template('documents/liste.html', grouped=grouped, nb_docs=len(docs))

@app.route('/documents/nouveau', methods=['GET', 'POST'])
@login_required
def document_nouveau():
    if request.method == 'POST':
        f = request.files.get('fichier')
        if not f or not f.filename:
            flash('Veuillez sélectionner un fichier.', 'danger')
            return redirect(request.url)
        raw = f.read()
        taille = len(raw)
        if taille > 15 * 1024 * 1024:
            flash('Fichier trop volumineux (15 Mo max).', 'danger')
            return redirect(request.url)
        b64 = base64.b64encode(raw).decode('utf-8')
        nom = request.form.get('nom', '').strip() or f.filename
        doc = DocumentTechnique(
            nom=nom,
            type_doc=request.form.get('type_doc', 'ft'),
            type_prestation=request.form.get('type_prestation', '').strip(),
            produit=request.form.get('produit', '').strip(),
            description=request.form.get('description', '').strip(),
            filename_orig=f.filename,
            data=b64,
            mimetype=f.mimetype or 'application/octet-stream',
            taille=taille,
        )
        db.session.add(doc)
        db.session.commit()
        flash(f'Document « {doc.nom} » ajouté avec succès.', 'success')
        return redirect(url_for('documents_liste'))
    existing_types = [r[0] for r in
        db.session.query(DocumentTechnique.type_prestation).distinct().all() if r[0]]
    return render_template('documents/form.html',
                           existing_types=existing_types,
                           types_prestation=TYPES_PRESTATION)

# ── Types MIME autorisés à s'afficher "inline" dans le navigateur ──
# Tout le reste (html, svg, js, xml...) est forcé en téléchargement pour
# empêcher qu'un fichier uploadé avec un type MIME falsifié ne s'exécute
# dans le navigateur au sein de l'origine de l'application (anti-XSS stocké).
_MIME_INLINE_SAFE = {
    'application/pdf', 'image/png', 'image/jpeg', 'image/jpg',
    'image/gif', 'image/webp', 'image/bmp',
}

def _servir_document_technique(doc):
    """Sert un DocumentTechnique en base64 de façon sûre : nom de fichier
    assaini (anti-injection d'en-tête) et affichage inline restreint aux
    types MIME sans risque d'exécution (PDF/images)."""
    raw = base64.b64decode(doc.data)
    mimetype = doc.mimetype or 'application/octet-stream'
    dl = request.args.get('dl', '0') == '1'
    as_attachment = dl or mimetype not in _MIME_INLINE_SAFE
    return send_file(
        io.BytesIO(raw),
        mimetype=mimetype if mimetype in _MIME_INLINE_SAFE else 'application/octet-stream',
        as_attachment=as_attachment,
        download_name=doc.filename_orig or doc.nom or 'document',
    )

@app.route('/documents/<int:id>/voir')
@login_required
def document_voir(id):
    doc = DocumentTechnique.query.get_or_404(id)
    try:
        return _servir_document_technique(doc)
    except Exception:
        flash('Erreur lors de l\'ouverture du document.', 'danger')
        return redirect(url_for('documents_liste'))

@app.route('/documents/<int:id>/supprimer', methods=['POST'])
@login_required
def document_supprimer(id):
    doc = DocumentTechnique.query.get_or_404(id)
    nom = doc.nom
    db.session.delete(doc)
    db.session.commit()
    flash(f'Document « {nom} » supprimé.', 'success')
    return redirect(url_for('documents_liste'))

@app.route('/portail/<token>/documents')
def portail_documents(token):
    c, _pc = _portail_resoudre(token)
    if not c: abort(404)
    if flask_session.get('portal_cid') != c.id:
        return redirect(url_for('portail_access', token=token))
    # Si le client a des documents spécifiquement associés → les utiliser
    # Sinon → afficher tous les documents de la bibliothèque
    if c.doc_associations:
        docs = [cd.document for cd in sorted(c.doc_associations, key=lambda x: (
            x.document.type_prestation or '', x.document.type_doc or '', x.document.nom))]
        filtre_client = True
    else:
        docs = DocumentTechnique.query.order_by(
            DocumentTechnique.type_prestation, DocumentTechnique.type_doc, DocumentTechnique.nom
        ).all()
        filtre_client = False
    grouped = {}
    for d in docs:
        k = d.type_prestation or 'Documents généraux'
        grouped.setdefault(k, {'ft': [], 'fds': []})
        bucket = d.type_doc if d.type_doc in ('ft', 'fds') else 'ft'
        grouped[k][bucket].append(d)
    client_prestations = [ct.type_prestation for ct in c.contrats if ct.actif]
    soc = get_param('societe', 'HPS')
    return render_template('portal/documents.html', client=c, token=token,
                           grouped=grouped, client_prestations=client_prestations,
                           filtre_client=filtre_client, soc=soc)

@app.route('/portail/<token>/documents/<int:did>/voir')
def portail_document_voir(token, did):
    c, _pc = _portail_resoudre(token)
    if not c: abort(404)
    if flask_session.get('portal_cid') != c.id:
        return redirect(url_for('portail_access', token=token))
    doc = DocumentTechnique.query.get_or_404(did)
    try:
        return _servir_document_technique(doc)
    except Exception:
        return redirect(url_for('portail_dashboard', token=token))

# ─── CONTRATS CLIENTS ────────────────────────────────────────────────────────

TYPES_PRESTATION = [
    'Dératisation',
    'Désinsectisation',
    'Désinfection',
    'Dépigeonnage',
    'Taupe',
    'Nid frelons',
    'Frelons asiatiques',
    'Guêpes',
    'Abeilles',
]

# Modèles de travaux effectués — groupés par type de prestation
TRAVAUX_MODELES = [
    # ══════════════════ DÉRATISATION ══════════════════
    {"groupe": "Dératisation", "label": "Pose d'appâts rodenticides",
     "texte": "Pose d'appâts rodenticides sécurisés dans les zones d'activité rongeurs (dépôts de fèces, coulées, traces). Sécurisation des postes d'appâtage. Inspection des accès et points d'entrée potentiels. Recommandations transmises au client."},
    {"groupe": "Dératisation", "label": "Relevé et renouvellement des postes",
     "texte": "Relevé et renouvellement des postes d'appâtage. Consommation constatée : légère / moyenne / forte (à compléter). Ajustement du dispositif en fonction de l'activité rongeurs. Contrôle des accès."},
    {"groupe": "Dératisation", "label": "Remplacement appâts",
     "texte": "Remplacement des appâts rodenticides consommés ou dégradés. Vérification de l'état des postes d'appâtage. Consommation notée par poste. Activité rongeurs : active / en baisse / nulle (à compléter). Prochain passage planifié."},
    {"groupe": "Dératisation", "label": "Audit infestation",
     "texte": "Audit complet des locaux : inspection visuelle de l'ensemble des zones (caves, locaux techniques, périphérie bâtiment, faux plafonds, gaines). Identification des signes d'activité rongeurs (fèces, coulées, gnures, odeurs). Cartographie des zones à risque réalisée. Plan d'action proposé au client."},
    {"groupe": "Dératisation", "label": "Contrôle mensuel",
     "texte": "Visite de contrôle mensuelle. Relevé de l'ensemble des postes d'appâtage intérieurs et extérieurs. Consommation globale : à compléter. Aucune nouvelle activité détectée / Activité résiduelle constatée (à compléter). Renouvellement des postes consommés. Compte rendu transmis."},
    {"groupe": "Dératisation", "label": "Mise en conformité HACCP",
     "texte": "Intervention dans le cadre de la mise en conformité HACCP. Mise en place ou révision du plan de lutte antiparasitaire. Positionnement des postes d'appâtage conformément au plan de maîtrise sanitaire. Cartographie remise au client. Documentation conforme aux exigences réglementaires."},
    {"groupe": "Dératisation", "label": "Contrôle extérieur",
     "texte": "Contrôle des postes d'appâtage extérieurs (périphérie bâtiment, clôtures, zones de stockage, quais). Inspection des entrées de terriers et des coulées en périphérie. Renouvellement des appâts consommés. Aucune intrusion récente constatée / Points d'entrée identifiés (à compléter). Recommandations de colmatage transmises."},
    {"groupe": "Dératisation", "label": "Contrôle faux plafonds",
     "texte": "Inspection des faux plafonds et combles à la recherche de signes d'activité rongeurs (fèces, nids, gnures, odeurs). Zones contrôlées : à compléter. Activité détectée : oui / non (à compléter). Pose ou repositionnement de postes d'appâtage si nécessaire. Accès bouchés ou signalés pour intervention maçonnerie."},
    {"groupe": "Dératisation", "label": "Inspection caméra",
     "texte": "Inspection des réseaux, gaines et zones inaccessibles par caméra endoscopique. Localisation des coulées et passages empruntés par les rongeurs. Images transmises au client. Détection de points d'entrée ou de nids. Plan d'action établi en conséquence."},
    {"groupe": "Dératisation", "label": "Dépistage positif — mise en place du plan",
     "texte": "Dépistage positif rongeurs. Mise en place du plan d'action : pose de postes d'appâtage intérieurs et extérieurs. Localisation des terriers et coulées. Conseils de prévention transmis au client (stockage, obturations)."},
    {"groupe": "Dératisation", "label": "Fin de traitement — levée de doute",
     "texte": "Relevé final des postes d'appâtage. Aucune consommation constatée. Activité rongeurs nulle. Retrait des postes ou maintien préventif selon accord client. Bilan transmis."},

    # ══════════════════ DÉSINSECTISATION ══════════════════
    {"groupe": "Désinsectisation", "label": "Traitement insecticide — pulvérisation",
     "texte": "Traitement insecticide par pulvérisation des zones infestées (plinthes, recoins, joints, passages). Produit homologué utilisé. Zone traitée laissée vide pendant 2h minimum. Aération recommandée avant retour."},
    {"groupe": "Désinsectisation", "label": "Pose de plaques engluantes",
     "texte": "Pose de pièges à insectes (plaques engluantes / phéromones) dans les zones sensibles. Inspection des zones de stockage, sanitaires et locaux techniques. Compte rendu de l'infestation transmis."},
    {"groupe": "Désinsectisation", "label": "Cafards cuisine",
     "texte": "Traitement anti-cafards ciblé en cuisine professionnelle. Application de gel insecticide aux points stratégiques (dessous équipements, joints, prises, arrière mobilier). Traitement des évacuations et locaux déchets. Localisation des foyers d'infestation. Résultat attendu sous 2 à 3 semaines. Visite de contrôle planifiée."},
    {"groupe": "Désinsectisation", "label": "Blattes germaniques",
     "texte": "Traitement anti-blattes germaniques (Blattella germanica) par application de gel appât insecticide aux points d'infestation (meubles, électroménager, gaines). Pose de pièges de monitoring. Forte résistance possible aux pyréthrinoïdes — produit rotatif utilisé. Second passage prévu à J+21."},
    {"groupe": "Désinsectisation", "label": "Punaises de lit",
     "texte": "Traitement anti-punaises de lit par application d'insecticide contact sur les zones de repos, sommiers, cadres de lit, plinthes. Mise en sac des textiles recommandée. Second traitement prévu à J+14."},
    {"groupe": "Désinsectisation", "label": "Fourmis",
     "texte": "Traitement anti-fourmis par pose d'appâts gel et pulvérisation des pistes et entrées de colonie. Traitement périphérique extérieur réalisé. Efficacité visible sous 5 à 10 jours."},
    {"groupe": "Désinsectisation", "label": "Mouches",
     "texte": "Traitement anti-mouches par pose de pièges lumineux UV et/ou application d'insecticide. Inspection des zones sources (déchets, évacuations, matières organiques). Traitement des zones de repos et d'accès. Recommandations d'hygiène transmises au client. Résultat visible sous 48h."},
    {"groupe": "Désinsectisation", "label": "Traitement vapeur",
     "texte": "Traitement thermique par vapeur sèche des zones infestées (matelas, sommiers, canapés, plinthes). Température appliquée : 120°C en surface — léthale pour tous les stades de développement. Aucun produit chimique. Zone traitée réutilisable immédiatement."},
    {"groupe": "Désinsectisation", "label": "Traitement gel insecticide",
     "texte": "Application de gel insecticide appât (attractif + insecticide) aux points d'infestation et de passage. Technique propre, sans odeur, sans évacuation des locaux. Action en réseau sur la colonie. Contrôle à J+15 recommandé."},
    {"groupe": "Désinsectisation", "label": "Fumigation",
     "texte": "Traitement par fumigation des locaux infestés. Mise en place du protocole de sécurité : évacuation des personnes et animaux, obturation des ouvertures. Diffusion du produit fumigène homologué. Aération de 4h minimum avant retour. Efficace sur l'ensemble des insectes présents."},

    # ══════════════════ DÉSINFECTION ══════════════════
    {"groupe": "Désinfection", "label": "Désinfection par nébulisation",
     "texte": "Désinfection générale des surfaces par nébulisation avec produit biocide homologué. Toutes les zones traitées (sol, murs, surfaces de contact). Aération obligatoire 2h minimum avant retour dans les locaux. Certificat de désinfection remis."},
    {"groupe": "Désinfection", "label": "Désinfection ciblée (zone contaminée)",
     "texte": "Désinfection ciblée des zones contaminées par projection de produit désinfectant. Ramassage et évacuation des déjections / cadavres dans des sacs hermétiques. Port des EPI adapté. Zone condamnée le temps du traitement."},
    {"groupe": "Désinfection", "label": "Désinfection virus",
     "texte": "Désinfection virale des locaux par nébulisation de produit biocide à spectre virucide homologué (norme EN 14476). Toutes les surfaces traitées. Temps de contact respecté. Aération 2h avant retour. Protocole conforme aux recommandations sanitaires en vigueur."},
    {"groupe": "Désinfection", "label": "Désinfection bactérienne",
     "texte": "Désinfection bactéricide des locaux et surfaces. Produit biocide bactéricide homologué (norme EN 1276 / EN 13697) appliqué par pulvérisation ou nébulisation. Surfaces de contact traitées en priorité. Locaux ventilés après intervention. Attestation remise."},
    {"groupe": "Désinfection", "label": "Syndrome Diogène",
     "texte": "Intervention dans le cadre d'un syndrome de Diogène. Évacuation et tri des déchets accumulés. Nettoyage en profondeur des surfaces, sols et murs. Désinfection et déodorisation de l'ensemble des pièces par nébulisation biocide. Port des EPI intégral. Déchets évacués selon réglementation. Rapport d'intervention transmis."},
    {"groupe": "Désinfection", "label": "Désinfection après décès",
     "texte": "Désinfection des locaux suite à découverte de corps / décès non assisté. Neutralisation des zones biologiquement contaminées. Application de produit biocide désinfectant et déodorisant. Évacuation des déchets biologiques dans des sacs conformes. Port des EPI de niveau 3. Intervention discrète et confidentielle."},
    {"groupe": "Désinfection", "label": "Locaux médicaux",
     "texte": "Désinfection de locaux médicaux, cabinet de soins ou établissement de santé. Protocole renforcé conforme aux exigences des établissements de santé. Produits biocides à spectre élargi (bactéricide, fongicide, virucide). Traitement de l'air et des surfaces. Traçabilité complète remise au responsable."},
    {"groupe": "Désinfection", "label": "Désinfection alimentaire",
     "texte": "Désinfection des locaux de production ou de stockage alimentaire. Produits biocides conformes aux normes agroalimentaires (sans rinçage / alimentaire). Traitement des surfaces de contact, équipements et zones de stockage. Respect des délais d'attente avant remise en production. Conforme aux exigences HACCP."},

    # ══════════════════ DÉPIGEONNAGE ══════════════════
    {"groupe": "Dépigeonnage", "label": "Pose de pics anti-pigeons",
     "texte": "Pose de pics anti-pigeons en acier inoxydable sur les zones de posage et de nidification (corniches, rebords, appuis de fenêtres, toiture). Nettoyage et désinfection préalable des surfaces souillées. Surface traitée transmise au client."},
    {"groupe": "Dépigeonnage", "label": "Pose de filets anti-pigeons",
     "texte": "Pose de filets anti-pigeons sur les ouvertures et zones d'accès. Fixation mécanique sécurisée. Surface couverte : à compléter (m²). Nettoyage des fientes réalisé avant installation. Entretien annuel recommandé."},
    {"groupe": "Dépigeonnage", "label": "Nettoyage et désinfection fientes",
     "texte": "Ramassage, nettoyage et désinfection des zones souillées par les fientes de pigeons. Port des EPI (masque FFP3, combinaison). Décontamination des surfaces à l'aide de produit biocide. Déchets évacués conformément à la réglementation."},
    {"groupe": "Dépigeonnage", "label": "Désinfection toiture",
     "texte": "Désinfection de la toiture et des abords souillés par les déjections de pigeons. Application de produit biocide fongicide et bactéricide sur les zones impactées. Port des EPI complet. Nids retirés et évacués. Recommandation de traitement préventif sur l'ensemble de la toiture."},
    {"groupe": "Dépigeonnage", "label": "Étanchéification des accès",
     "texte": "Identification et obturation des points d'accès utilisés par les pigeons (ouvertures, joints, fissures, passages de gaines). Pose de grillages ou de mousse expansive sur les zones de pénétration. Recommandations pour travaux de maçonnerie transmises au client. Suivi dans 30 jours."},

    # ══════════════════ TAUPE ══════════════════
    {"groupe": "Taupe", "label": "Pose de pièges taupiers",
     "texte": "Repérage des galeries actives par sondage. Pose de pièges taupiers aux galeries principales. Galeries traitées : à compléter. Retour prévu sous 48 à 72h pour relève des pièges. Remblayage des taupinières après traitement."},
    {"groupe": "Taupe", "label": "Relevé des pièges — résultat",
     "texte": "Relevé des pièges taupiers. Résultat : capture(s) constatée(s) / aucune capture (à compléter). Réajustement de la position des pièges si nécessaire. Surveillance recommandée sur les 15 jours suivants."},

    # ══════════════════ NID FRELONS ══════════════════
    {"groupe": "Nid frelons", "label": "Destruction nid de frelons",
     "texte": "Destruction du nid de frelons par injection d'insecticide à action foudroyante dans le nid. Nid retiré et éliminé après neutralisation complète. Sécurisation de la zone. Port des EPI complet obligatoire."},

    # ══════════════════ FRELONS ASIATIQUES ══════════════════
    {"groupe": "Frelons asiatiques", "label": "Destruction nid frelons asiatiques",
     "texte": "Traitement et destruction du nid de frelons asiatiques (Vespa velutina) par injection de produit insecticide homologué. Intervention réalisée en tenue de protection intégrale. Nid décroché et évacué. Aucun risque résiduel constaté."},
    {"groupe": "Frelons asiatiques", "label": "Intervention nacelle",
     "texte": "Destruction du nid de frelons asiatiques en hauteur, nécessitant l'utilisation d'une nacelle élévatrice. Traitement par injection d'insecticide homologué. Port des EPI intégral. Nid décroché et évacué après neutralisation complète. Zone sécurisée pendant l'intervention."},
    {"groupe": "Frelons asiatiques", "label": "Nid en hauteur",
     "texte": "Destruction du nid de frelons asiatiques situé en hauteur (arbre, façade, toiture). Accès sécurisé par échelle / perche télescopique / nacelle (à compléter). Injection d'insecticide dans le nid. Neutralisation complète avant décrochage. Nid éliminé. Zone dégagée."},
    {"groupe": "Frelons asiatiques", "label": "Nid en toiture",
     "texte": "Destruction du nid de frelons asiatiques installé en toiture / sous les tuiles / dans la charpente. Accès au comble sécurisé. Injection d'insecticide par les accès du nid. Neutralisation confirmée avant retrait. Obturation de l'entrée conseillée. Port des EPI complet."},
    {"groupe": "Frelons asiatiques", "label": "Nid en arbre",
     "texte": "Localisation et destruction du nid de frelons asiatiques dans un arbre. Traitement nocturne recommandé (moindre activité). Injection d'insecticide homologué dans le nid via perche ou directement. Nid décroché et éliminé après neutralisation. Zone sécurisée 24h."},
    {"groupe": "Frelons asiatiques", "label": "Intervention urgence",
     "texte": "Intervention d'urgence suite à signalement de nid de frelons asiatiques présentant un danger immédiat. Périmètre de sécurité mis en place. Traitement immédiat par injection d'insecticide. Nid neutralisé et retiré. Client informé des consignes de sécurité post-intervention."},

    # ══════════════════ GUÊPES ══════════════════
    {"groupe": "Guêpes", "label": "Destruction nid de guêpes",
     "texte": "Localisation et destruction du nid de guêpes par injection d'insecticide. Intervention en fin de journée (moindre activité). Port des EPI. Nid retiré et éliminé après neutralisation. Zone sécurisée."},

    # ══════════════════ ABEILLES ══════════════════
    {"groupe": "Abeilles", "label": "Récupération essaim d'abeilles",
     "texte": "Récupération de l'essaim d'abeilles en douceur et transfert vers un apiculteur partenaire. Aucun produit chimique utilisé. Intervention réalisée en tenue de protection apicole."},
    {"groupe": "Abeilles", "label": "Traitement colonie abeilles (bâtiment)",
     "texte": "Traitement de la colonie d'abeilles installée dans les parois/toiture. Injection d'insecticide dans les accès de la ruche sauvage. Obturation des entrées après traitement. Recommandation de contacter un apiculteur en amont si essaim récent."},
]

PRECONISATIONS_MODELES = [
    # ══════════════ DÉRATISATION ══════════════
    {"groupe": "Dératisation", "label": "Hygiène — denrées et nettoyage",
     "texte": "• Stocker les denrées alimentaires dans des contenants hermétiques.\n• Éviter les sacs poubelles ouverts.\n• Nettoyer les zones grasses et résidus alimentaires.\n• Supprimer les sources d'eau stagnante.\n• Nettoyer sous les équipements et meubles."},
    {"groupe": "Dératisation", "label": "Bâtiment — étanchéité et accès",
     "texte": "• Obturer les passages de canalisations.\n• Installer des grilles anti-rongeurs sur les orifices.\n• Reboucher fissures et trous dans les parois.\n• Vérifier et renforcer les bas de portes.\n• Poser des brosses ou plinthes anti-intrusion.\n• Contrôler faux plafonds et gaines techniques."},
    {"groupe": "Dératisation", "label": "Extérieur — environnement",
     "texte": "• Réduire les zones d'encombrement à l'extérieur.\n• Élaguer la végétation proche des bâtiments.\n• Éviter tout stockage extérieur non protégé.\n• Contrôler les regards et évacuations.\n• Fermer les accès aux locaux techniques."},
    {"groupe": "Dératisation", "label": "Prévention et suivi",
     "texte": "• Maintenir un contrat de suivi préventif régulier.\n• Réaliser des contrôles périodiques des postes.\n• Cartographier les postes d'appâtage.\n• Former le personnel aux bonnes pratiques et à la détection précoce."},
    {"groupe": "Dératisation", "label": "Colmatage des points d'entrée",
     "texte": "Colmatage urgent des points d'entrée identifiés (gaines, fissures, passages de tuyauteries). Intervention maçonnerie ou pose de grillage anti-rongeurs recommandée. Sans cette action, le traitement restera insuffisant."},
    {"groupe": "Dératisation", "label": "Amélioration stockage alimentaire",
     "texte": "Améliorer les conditions de stockage : produits alimentaires dans des contenants hermétiques (inox ou plastique rigide), surélevés du sol (minimum 15 cm). Supprimer tout accès à la nourriture et à l'eau pour les rongeurs."},
    {"groupe": "Dératisation", "label": "Plan de contrôle mensuel",
     "texte": "Mise en place d'un plan de contrôle mensuel recommandée. Passage régulier du technicien pour relevé des postes et ajustement du dispositif. Indispensable pour maintenir le site sous contrôle et répondre aux exigences HACCP."},
    {"groupe": "Dératisation", "label": "Formation du personnel",
     "texte": "Formation du personnel à la détection des signes d'activité rongeurs (fèces, gnures, traces, bruits nocturnes). Signalement immédiat à la direction en cas de constat. Tenue d'un registre des observations recommandée."},
    {"groupe": "Dératisation", "label": "Nettoyage zones de stockage",
     "texte": "Nettoyage en profondeur des zones de stockage et locaux techniques recommandé. Élimination des déchets, cartons et matériaux accumulés qui constituent des sites de nidification. Fréquence : minimum mensuelle."},
    {"groupe": "Dératisation", "label": "Inspection des réseaux",
     "texte": "Inspection des réseaux d'évacuation et siphons de sol recommandée. Pose de clapets anti-refoulement sur les évacuations si remontée de rongeurs par les canalisations suspectée."},

    # ══════════════ DÉSINSECTISATION ══════════════
    {"groupe": "Désinsectisation", "label": "Cafards / Blattes — mesures correctives",
     "texte": "• Nettoyage approfondi des graisses sous équipements.\n• Réduction de l'humidité dans les locaux sensibles.\n• Éviter la vaisselle stagnante et les résidus alimentaires.\n• Contrôle et entretien des siphons d'évacuation.\n• Obturation des fissures et joints décollés.\n• Éliminer les cartons inutiles (sites de refuge).\n• Nettoyer les moteurs des appareils frigorifiques."},
    {"groupe": "Désinsectisation", "label": "Punaises de lit — protocole client",
     "texte": "• Lavage de tous les textiles à haute température (60°C minimum).\n• Limiter les déplacements d'objets contaminés vers d'autres pièces.\n• Aspiration minutieuse des matelas, sommiers, plinthes et recoins.\n• Traitement simultané des pièces adjacentes recommandé.\n• Utilisation de housses anti-punaises sur matelas et sommiers.\n• Contrôle visuel à réaliser 2 semaines après intervention."},
    {"groupe": "Désinsectisation", "label": "Fourmis — prévention",
     "texte": "• Supprimer les résidus sucrés et miellats (nettoyage régulier).\n• Étanchéifier les accès extérieurs (joints, fissures).\n• Contrôler l'humidité dans les zones touchées.\n• Détruire les pistes de phéromones avec un produit adapté."},
    {"groupe": "Désinsectisation", "label": "Mouches — mesures préventives",
     "texte": "• Installer des moustiquaires sur les ouvertures.\n• Nettoyer régulièrement les zones organiques (bacs à compost, poubelles).\n• Contrôler et entretenir les évacuations et siphons.\n• Installer des destructeurs d'insectes UV dans les locaux sensibles.\n• Éviter les déchets alimentaires exposés."},
    {"groupe": "Désinsectisation", "label": "Moustiques — gîtes larvaires",
     "texte": "• Supprimer toutes les eaux stagnantes (soucoupes, bâches, pneus).\n• Nettoyer régulièrement les gouttières.\n• Couvrir les récupérateurs d'eau de pluie.\n• Entretenir les espaces verts et bassins."},
    {"groupe": "Désinsectisation", "label": "Puces — traitement global",
     "texte": "• Traiter les animaux de compagnie simultanément (vétérinaire).\n• Aspirer soigneusement les textiles, tapis et coussins.\n• Nettoyage vapeur des sols et mobilier recommandé.\n• Répéter le traitement si nécessaire à J+15 (cycle biologique)."},
    {"groupe": "Désinsectisation", "label": "Renforcement hygiène locaux",
     "texte": "Renforcement de l'hygiène des locaux indispensable : nettoyage quotidien des plans de travail, évacuations et joints. Élimination des résidus alimentaires. Sans amélioration des conditions d'hygiène, le risque de réinfestation est élevé."},
    {"groupe": "Désinsectisation", "label": "Traitement préventif trimestriel",
     "texte": "Traitement préventif trimestriel recommandé pour maintenir le site sous contrôle. Un passage régulier permet d'agir avant tout développement de foyer d'infestation."},
    {"groupe": "Désinsectisation", "label": "Remplacement des joints cuisine",
     "texte": "Remplacement des joints de cuisine et de plomberie endommagés ou décollés recommandé. Les joints dégradés constituent des refuges idéaux pour les cafards et blattes. Intervention plombier / carreleur conseillée."},
    {"groupe": "Désinsectisation", "label": "Nettoyage des évacuations",
     "texte": "Nettoyage régulier des évacuations, siphons et grilles d'égout recommandé (minimum mensuel). Les dépôts organiques favorisent la prolifération des insectes. Utilisation d'un désinfectant adapté."},
    {"groupe": "Désinsectisation", "label": "Remplacement des pièges de contrôle",
     "texte": "Remplacement régulier des pièges de contrôle (plaques engluantes) tous les 2 mois ou dès saturation. Ces pièges permettent de détecter précocement toute réapparition d'infestation."},
    {"groupe": "Désinsectisation", "label": "Lavage des textiles (punaises)",
     "texte": "Lavage de l'ensemble des textiles à 60°C minimum (draps, taies, rideaux, vêtements). Passage de l'aspirateur sur les matelas, sommiers et plinthes. Mise en sac hermétique des textiles non lavables pendant 72h minimum."},

    # ══════════════ DÉSINFECTION ══════════════
    {"groupe": "Désinfection", "label": "Après désinfection — consignes",
     "texte": "• Respecter le temps de réentrée indiqué sur la fiche technique.\n• Aérer les locaux avant retour des occupants.\n• Nettoyer les surfaces critiques régulièrement.\n• Désinfecter les points de contact fréquents (poignées, interrupteurs).\n• Utiliser des produits homologués conformes aux normes EN.\n• Mettre en place un protocole sanitaire documenté."},
    {"groupe": "Désinfection", "label": "Prévention sanitaire",
     "texte": "• Renforcer le lavage des mains (savon bactéricide).\n• Port des EPI adaptés dans les zones à risque.\n• Gestion des déchets DASRI si nécessaire.\n• Contrôle et entretien de la ventilation et VMC.\n• Nettoyage fréquent des sanitaires et points de contact."},
    {"groupe": "Désinfection", "label": "Agroalimentaire / HACCP",
     "texte": "• Respect strict de la chaîne du froid.\n• Désinfection quotidienne des zones de production alimentaire.\n• Traçabilité des interventions de désinfection (registre).\n• Contrôle microbiologique régulier des surfaces.\n• Plan de nettoyage et désinfection documenté et affiché."},
    {"groupe": "Désinfection", "label": "Suivi médical post-intervention",
     "texte": "• Consultation médicale recommandée pour toute personne exposée avant désinfection.\n• En cas de symptômes (nausées, fièvre, troubles respiratoires), consulter un médecin rapidement.\n• Conserver le rapport d'intervention pour le dossier médical si nécessaire."},
    {"groupe": "Désinfection", "label": "Renouvellement traitement",
     "texte": "Renouvellement du traitement de désinfection recommandé dans 3 mois. Mise en place d'un protocole de désinfection régulière des surfaces de contact (journalier ou hebdomadaire selon usage)."},
    {"groupe": "Désinfection", "label": "Protocole désinfection quotidienne",
     "texte": "Mise en place d'un protocole de désinfection quotidienne des surfaces de contact recommandée. Utilisation d'un produit désinfectant homologué. Formation du personnel aux bonnes pratiques d'hygiène."},
    {"groupe": "Désinfection", "label": "Aération et ventilation",
     "texte": "Amélioration de la ventilation des locaux recommandée. Une bonne aération réduit le développement bactérien et fongique. Vérification et entretien des grilles de ventilation et VMC."},
    {"groupe": "Désinfection", "label": "Suivi médical (après décès)",
     "texte": "Suivi médical recommandé pour toute personne ayant été exposée à la zone avant désinfection. Consultation d'un médecin en cas de symptômes (nausées, fièvre, troubles respiratoires). Conservation du rapport d'intervention pour dossier."},

    # ══════════════ TAUPE ══════════════
    {"groupe": "Taupe", "label": "Suivi et prévention — terrain",
     "texte": "• Identifier et surveiller les galeries actives régulièrement.\n• Limiter l'arrosage excessif du sol (favorise l'activité des taupes).\n• Réduire la présence de vers blancs (larves) dans le sol.\n• Contrôler l'humidité des sols.\n• Éviter les vibrations excessives après pose des pièges.\n• Maintenir un suivi sur plusieurs semaines.\n• Reboucher les anciennes galeries après neutralisation."},
    {"groupe": "Taupe", "label": "Surveillance sur 30 jours",
     "texte": "Surveillance du terrain sur 30 jours recommandée. Signalement immédiat de toute nouvelle taupinière. En cas de réactivité, nouveau cycle de pièges à programmer rapidement."},
    {"groupe": "Taupe", "label": "Traitement préventif de la pelouse",
     "texte": "Traitement préventif recommandé en période d'activité intense (printemps / automne). Un suivi saisonnier permet de limiter les dégâts sur les espaces verts."},

    # ══════════════ DÉPIGEONNAGE ══════════════
    {"groupe": "Dépigeonnage", "label": "Prévention des accès",
     "texte": "• Installer des pics anti-pigeons sur les zones de posage.\n• Poser des filets de protection sur les ouvertures.\n• Fermer les accès aux combles et greniers.\n• Étanchéifier les ouvertures de toiture.\n• Installer des fils tendus si nécessaire (grandes surfaces)."},
    {"groupe": "Dépigeonnage", "label": "Hygiène et nettoyage",
     "texte": "• Nettoyer les fientes régulièrement (risque sanitaire).\n• Désinfecter les zones contaminées après nettoyage.\n• Utiliser des protections respiratoires (masque FFP3) lors du nettoyage.\n• Éviter l'accumulation de déchets alimentaires à proximité."},
    {"groupe": "Dépigeonnage", "label": "Prévention durable",
     "texte": "• Interdire strictement le nourrissage des oiseaux sur le site.\n• Contrôle régulier des installations anti-pigeons.\n• Maintenance annuelle recommandée (vérification fixations, remplacement éléments dégradés)."},
    {"groupe": "Dépigeonnage", "label": "Inspection annuelle des dispositifs",
     "texte": "Inspection annuelle des dispositifs anti-pigeons recommandée. Vérification de l'état des pics, filets et fixations. Remplacement des éléments endommagés. Nettoyage préventif des zones traitées."},
    {"groupe": "Dépigeonnage", "label": "Traitement toiture complet",
     "texte": "Traitement anti-pigeon complet de la toiture recommandé. L'intervention ponctuelle n'empêche pas les pigeons de se redéployer sur d'autres zones. Un traitement global assure une protection durable."},
    {"groupe": "Dépigeonnage", "label": "Nettoyage trimestriel",
     "texte": "Nettoyage trimestriel des zones souillées par les fientes recommandé. Les fientes de pigeon sont corrosives et présentent un risque sanitaire (histoplasmose). Désinfection systématique après chaque nettoyage."},
    {"groupe": "Dépigeonnage", "label": "Obturation des accès toiture",
     "texte": "Obturation de l'ensemble des accès à la toiture (lucanes, chatières, joints de rives) recommandée pour empêcher la nidification. Intervention couvreur / maçon à prévoir. Devis sur demande."},

    # ══════════════ FRELONS / GUÊPES ══════════════
    {"groupe": "Frelons asiatiques", "label": "Sécurité et prévention nids",
     "texte": "• Éviter toute approche du nid avant traitement professionnel.\n• Sécuriser le périmètre autour du nid (5m minimum).\n• Prévoir l'intervention tôt le matin ou la nuit (activité réduite).\n• Contrôler régulièrement toiture et arbres en période estivale.\n• Vérifier l'absence de nids secondaires dans un périmètre de 500m.\n• Informer l'ensemble des occupants avant toute intervention."},
    {"groupe": "Frelons asiatiques", "label": "Surveillance du secteur",
     "texte": "Surveillance du secteur recommandée : les frelons asiatiques construisent généralement plusieurs nids secondaires dans un périmètre de 500m. Signalement de tout nid suspect au technicien."},
    {"groupe": "Frelons asiatiques", "label": "Signalement à la mairie",
     "texte": "Signalement à la mairie ou à la DDT recommandé (Vespa velutina est une espèce invasive). Certaines communes disposent d'un service de traitement gratuit ou subventionné."},
    {"groupe": "Frelons asiatiques", "label": "Ne pas obstruer l'entrée du nid",
     "texte": "Ne pas obstruer l'entrée du nid avant traitement complet. Les frelons enfermés deviennent agressifs et peuvent percer les cloisons. Périmètre de sécurité de 5m à respecter jusqu'à neutralisation confirmée."},
    {"groupe": "Guêpes", "label": "Prévention et sécurité",
     "texte": "• Éviter de laisser des aliments sucrés ou boissons à l'air libre.\n• Obturer le site de nidification après neutralisation complète (48h).\n• Couvrir les poubelles et nettoyer les zones de repas extérieures.\n• Signalement de tout nouveau nid au technicien pour intervention rapide."},
    {"groupe": "Guêpes", "label": "Obturation du site après traitement",
     "texte": "Obturation du site de nidification recommandée après confirmation de la neutralisation du nid (48h). Empêche toute réinstallation dans le même endroit la saison suivante."},
    {"groupe": "Guêpes", "label": "Éviter les odeurs sucrées",
     "texte": "Éviter de laisser des aliments sucrés ou boissons à l'air libre en extérieur. Les guêpes sont attirées par les odeurs sucrées et les protéines. Couvrir les poubelles et nettoyer les zones de repas."},

    # ══════════════ ABEILLES ══════════════
    {"groupe": "Abeilles", "label": "Récupération et protection",
     "texte": "• Favoriser la récupération de l'essaim par un apiculteur (espèce protégée).\n• Éviter la destruction chimique si un apiculteur peut intervenir.\n• Contacter un apiculteur local avant toute décision de traitement.\n• Sécuriser l'accès au public pendant la présence de l'essaim.\n• Contrôler l'absence de réinstallation d'une colonie après intervention."},
    {"groupe": "Abeilles", "label": "Contact apiculteur recommandé",
     "texte": "Contact avec un apiculteur local fortement recommandé avant toute intervention chimique sur un essaim d'abeilles. Les abeilles sont des espèces protégées et utiles. La récupération par un apiculteur est préférable au traitement."},
    {"groupe": "Abeilles", "label": "Obturation après traitement",
     "texte": "Obturation de l'accès à la cavité après traitement (minimum 72h après intervention). Risque de réinstallation d'un nouvel essaim si l'entrée reste ouverte. Restes de cire à retirer si accessible (risque de fusion en été et dégâts aux parois)."},
]

# ══════════════════ AMDEC — échelles et bibliothèque de modes de défaillance ══════════════════

AMDEC_ECHELLE_G = [
    (1, "1 — Mineure (aucun impact perceptible pour le client)"),
    (2, "2 — Faible (remarque du client, sans conséquence)"),
    (3, "3 — Modérée (mécontentement client, reprise nécessaire)"),
    (4, "4 — Élevée (non-conformité HACCP / réglementaire)"),
    (5, "5 — Critique (risque sanitaire, perte de contrat)"),
]
AMDEC_ECHELLE_F = [
    (1, "1 — Très rare (jamais observé)"),
    (2, "2 — Rare (quelques cas isolés)"),
    (3, "3 — Occasionnelle (observée régulièrement)"),
    (4, "4 — Fréquente (à chaque intervention ou presque)"),
    (5, "5 — Systématique"),
]
AMDEC_ECHELLE_D = [
    (1, "1 — Détection immédiate et évidente"),
    (2, "2 — Facilement détectable au contrôle habituel"),
    (3, "3 — Détectable avec une vérification ciblée"),
    (4, "4 — Difficilement détectable (contrôle approfondi requis)"),
    (5, "5 — Indétectable avant que l'incident survienne"),
]

AMDEC_MODELES = [
    {"groupe": "Dératisation", "label": "Appâts non consommés / négligés",
     "mode": "Postes d'appâtage non consommés sur plusieurs passages sans qu'aucune cause ne soit identifiée.",
     "effet": "Infestation non maîtrisée, poursuite de l'activité rongeurs malgré les visites.",
     "cause": "Appât non attractif, produit périmé, ou activité déjà en baisse non vérifiée.",
     "action": "Changer de matière active/appât, vérifier la date de péremption, renforcer le diagnostic avant renouvellement.",
     "g": 3, "f": 3, "d": 3},
    {"groupe": "Dératisation", "label": "Postes endommagés ou déplacés",
     "mode": "Postes d'appâtage cassés, ouverts ou déplacés par des tiers (nettoyage, travaux, animaux).",
     "effet": "Appât rendu inaccessible aux nuisibles, ou accessible à des non-cibles (risque sécurité).",
     "cause": "Fixation insuffisante, absence de sécurisation, zone de passage non anticipée.",
     "action": "Sécuriser/fixer les postes, repositionner hors zone de passage, sensibiliser le client.",
     "g": 4, "f": 2, "d": 2},
    {"groupe": "Dératisation", "label": "Points d'entrée non colmatés",
     "mode": "Points d'entrée identifiés lors d'un audit précédent mais toujours ouverts au passage suivant.",
     "effet": "Ré-infestation continue malgré les traitements, inefficacité du plan de lutte.",
     "cause": "Travaux de colmatage non réalisés par le client ou non suivis par le PCO.",
     "action": "Relancer le client par écrit, proposer un devis de colmatage, tracer le suivi dans le dossier.",
     "g": 4, "f": 3, "d": 2},
    {"groupe": "Dératisation", "label": "Consommation non tracée",
     "mode": "Relevé de consommation des postes non renseigné ou incomplet sur le compte-rendu.",
     "effet": "Impossibilité d'évaluer la tendance de l'infestation dans le temps, non-conformité documentaire HACCP.",
     "cause": "Oubli technicien, manque de temps sur site, support de relevé peu pratique.",
     "action": "Rappel de procédure au technicien, checklist de relevé systématique.",
     "g": 3, "f": 2, "d": 4},
    {"groupe": "Désinsectisation", "label": "Résistance aux insecticides",
     "mode": "Absence d'efficacité du traitement malgré application conforme (résistance de la population ciblée).",
     "effet": "Ré-infestation rapide, perte de confiance du client, traitements répétés inefficaces.",
     "cause": "Résistance acquise de la souche locale à la matière active utilisée.",
     "action": "Rotation des matières actives, associer un traitement mécanique/thermique complémentaire.",
     "g": 4, "f": 2, "d": 3},
    {"groupe": "Désinsectisation", "label": "Zone inaccessible non traitée",
     "mode": "Zone d'infestation non traitée car inaccessible (meuble non déplacé, gaine fermée, zone encombrée).",
     "effet": "Foyer résiduel non traité, ré-infestation depuis la zone non couverte.",
     "cause": "Accès non dégagé par le client, absence de coordination avant intervention.",
     "action": "Prévenir le client en amont des conditions d'accès nécessaires, reprogrammer si besoin.",
     "g": 3, "f": 3, "d": 3},
    {"groupe": "Désinsectisation", "label": "Délai de ré-intervention non respecté",
     "mode": "Second passage prévu (ex : J+14, J+21) non réalisé dans le délai indiqué au client.",
     "effet": "Cycle de traitement rompu, efficacité réduite, non-respect de l'engagement contractuel.",
     "cause": "Planning surchargé, absence de rappel automatique.",
     "action": "Planifier le second passage dès le premier rendez-vous, alerte automatique de suivi.",
     "g": 3, "f": 2, "d": 2},
    {"groupe": "Désinfection", "label": "Temps de contact insuffisant",
     "mode": "Zone traitée réutilisée avant la fin du temps de contact ou d'aération requis par le produit.",
     "effet": "Efficacité biocide réduite, exposition du personnel/client au produit non séché.",
     "cause": "Consigne non transmise ou non respectée par l'occupant des locaux.",
     "action": "Affichage de consigne sur site, communication écrite systématique du délai à respecter.",
     "g": 4, "f": 2, "d": 3},
    {"groupe": "Désinfection", "label": "Zones oubliées lors du traitement",
     "mode": "Surfaces de contact ou recoins non traités lors de la désinfection (angles, sous équipements).",
     "effet": "Contamination résiduelle, désinfection jugée incomplète.",
     "cause": "Check-list de zones à traiter absente ou non suivie.",
     "action": "Utiliser une check-list de zones systématique avant/après intervention.",
     "g": 3, "f": 2, "d": 4},
    {"groupe": "HACCP / Suivi", "label": "Documentation manquante ou incomplète",
     "mode": "Dossier de traçabilité (plans, relevés, certificats) incomplet lors d'un contrôle client ou audit externe.",
     "effet": "Non-conformité HACCP constatée par le client ou un organisme de contrôle, risque contractuel.",
     "cause": "Documents non centralisés, oubli de mise à jour après intervention.",
     "action": "Centraliser la documentation dans le dossier client numérique, contrôle qualité périodique.",
     "g": 4, "f": 2, "d": 3},
    {"groupe": "HACCP / Suivi", "label": "Non-conformité identifiée non corrigée",
     "mode": "Non-conformité relevée lors d'un audit précédent toujours présente au passage suivant.",
     "effet": "Perte de crédibilité du plan de gestion, risque sanitaire persistant.",
     "cause": "Absence de suivi formalisé des actions correctives entre deux audits.",
     "action": "Créer une fiche AMDEC dédiée et la rattacher à chaque audit jusqu'à clôture.",
     "g": 4, "f": 3, "d": 2},
    {"groupe": "HACCP / Suivi", "label": "Fréquence de passage insuffisante",
     "mode": "Fréquence contractuelle de passages inadaptée au niveau de risque réel du site.",
     "effet": "Détection tardive d'une infestation, dégradation de la situation entre deux visites.",
     "cause": "Contrat signé sans réévaluation du niveau de risque, absence de révision périodique.",
     "action": "Réévaluer la fréquence lors de chaque audit, proposer un avenant si le risque a évolué.",
     "g": 4, "f": 2, "d": 3},
    {"groupe": "HACCP / Suivi", "label": "Communication client insuffisante",
     "mode": "Recommandations transmises oralement mais non formalisées, non comprises ou non appliquées par le client.",
     "effet": "Facteurs favorisants non corrigés côté client, réapparition du problème.",
     "cause": "Absence de support écrit systématique, manque de suivi de la mise en œuvre.",
     "action": "Systématiser la remise d'un document écrit et en vérifier l'application au passage suivant.",
     "g": 3, "f": 3, "d": 3},
]

def _planifier_passages_auto(client, type_prestation, passages_annuels, date_debut, date_fin):
    """Crée automatiquement les interventions planifiées pour un contrat.
    Ne crée que les passages futurs et évite les doublons (fenêtre ±15 jours)."""
    from datetime import date as date_type, timedelta
    if passages_annuels <= 0:
        return 0
    today = datetime.now().date()
    debut = date_debut or today
    fin = date_fin or date_type(debut.year, 12, 31)
    total_days = (fin - debut).days
    if total_days <= 0:
        return 0
    interval_days = total_days // passages_annuels
    created = 0
    for i in range(passages_annuels):
        planned_date = debut + timedelta(days=i * interval_days)
        if planned_date < today:
            continue  # ne pas créer dans le passé
        # Vérifier doublon ±15 jours
        win_start = datetime.combine(planned_date - timedelta(days=15), datetime.min.time())
        win_end   = datetime.combine(planned_date + timedelta(days=15), datetime.max.time())
        existing = Intervention.query.filter(
            Intervention.client_id == client.id,
            Intervention.type_intervention.ilike(f'%{type_prestation}%'),
            Intervention.date_planifiee.between(win_start, win_end),
            Intervention.statut.in_(['planifiee', 'en_cours', 'terminee'])
        ).first()
        if not existing:
            heure = datetime.combine(planned_date, datetime.strptime('08:00', '%H:%M').time())
            inter = Intervention(
                reference=next_ref(Intervention, 'INT'),
                client_id=client.id,
                titre=f'{type_prestation} — {client.nom_affichage}',
                type_intervention=type_prestation,
                priorite='normale',
                statut='planifiee',
                date_planifiee=heure,
                duree_estimee=60,
            )
            db.session.add(inter)
            created += 1
    return created


@app.route('/clients/<int:id>/contrats/sauvegarder', methods=['POST'])
@login_required
def contrats_sauvegarder(id):
    """Sauvegarde tous les types de prestation et planifie automatiquement."""
    client = Client.query.get_or_404(id)
    try:
        dd = datetime.strptime(request.form['date_debut'], '%Y-%m-%d').date() if request.form.get('date_debut') else None
        df = datetime.strptime(request.form['date_fin'], '%Y-%m-%d').date() if request.form.get('date_fin') else None
    except ValueError:
        dd = df = None
    nb = int(request.form.get('nb_types', 0))
    planifier = request.form.get('planifier_auto') == '1'
    total_crees = 0
    for i in range(1, nb + 1):
        type_p = request.form.get(f'type_{i}', '').strip()
        passages = int(request.form.get(f'passages_{i}') or 0)
        if not type_p:
            continue
        existing = ContratClient.query.filter_by(client_id=id, type_prestation=type_p).first()
        if existing:
            existing.passages_annuels = passages
            existing.date_debut = dd
            existing.date_fin = df
        else:
            db.session.add(ContratClient(
                client_id=id, type_prestation=type_p,
                passages_annuels=passages, date_debut=dd, date_fin=df
            ))
        # Planification automatique si demandé et passages > 0
        if planifier and passages > 0:
            db.session.flush()  # pour avoir les IDs
            total_crees += _planifier_passages_auto(client, type_p, passages, dd, df)
    db.session.commit()
    if planifier and total_crees > 0:
        flash(f'Contrats mis à jour + {total_crees} intervention(s) planifiée(s) automatiquement dans l\'agenda.', 'success')
    else:
        flash('Contrats mis à jour.', 'success')
    return redirect(url_for('client_detail', id=id))

@app.route('/contrats/<int:cid>/supprimer', methods=['POST'])
@login_required
def contrat_supprimer(cid):
    c = ContratClient.query.get_or_404(cid)
    client_id = c.client_id
    db.session.delete(c)
    db.session.commit()
    flash('Contrat supprimé.', 'info')
    return redirect(url_for('client_detail', id=client_id))

# ─── PLANS D'APPÂTAGE ────────────────────────────────────────────────────────

# Catégories de documents gérées par la même table (plans_appatage)
PLAN_CATEGORIES = {
    'plan':         {'label': "Plan d'appâtage",  'ancre': 'plans-appatage'},
    'conduite':     {'label': 'Conduite à tenir', 'ancre': 'conduite-a-tenir'},
    'certibiocide': {'label': 'Certibiocide',     'ancre': 'certibiocide'},
}

def _plan_cat(value):
    return value if value in PLAN_CATEGORIES else 'plan'

@app.route('/clients/<int:id>/plans/ajouter', methods=['POST'])
@login_required
def plan_ajouter(id):
    c = Client.query.get_or_404(id)
    cat = _plan_cat(request.form.get('categorie', 'plan'))
    ancre = '#' + PLAN_CATEGORIES[cat]['ancre']
    file = request.files.get('plan_file')
    if not file or not file.filename:
        flash('Aucun fichier sélectionné.', 'warning')
        return redirect(url_for('client_detail', id=id) + ancre)
    mime = file.mimetype or 'application/octet-stream'
    if not (mime.startswith('image/') or mime == 'application/pdf'):
        flash('Format accepté : image (JPG, PNG, WEBP) ou PDF.', 'danger')
        return redirect(url_for('client_detail', id=id) + ancre)
    file.seek(0, 2); size = file.tell(); file.seek(0)
    if size > 15 * 1024 * 1024:
        flash('Fichier trop lourd (max 15 Mo).', 'danger')
        return redirect(url_for('client_detail', id=id) + ancre)
    nom = request.form.get('plan_nom', '').strip() or file.filename
    notes = request.form.get('plan_notes', '').strip()
    data_b64 = base64.b64encode(file.read()).decode('utf-8')
    plan = PlanAppatage(client_id=id, nom=nom, notes=notes,
                        data=data_b64, mimetype=mime, categorie=cat)
    db.session.add(plan)
    db.session.commit()
    flash(f'{PLAN_CATEGORIES[cat]["label"]} « {nom} » ajouté.', 'success')
    return redirect(url_for('client_detail', id=id) + ancre)

@app.route('/clients/plans/<int:plan_id>')
@login_required
def plan_voir(plan_id):
    p = PlanAppatage.query.get_or_404(plan_id)
    data = base64.b64decode(p.data)
    ext = 'pdf' if p.mimetype == 'application/pdf' else p.nom.rsplit('.',1)[-1] if '.' in p.nom else 'jpg'
    safe = p.mimetype in _MIME_INLINE_SAFE
    return send_file(io.BytesIO(data), mimetype=p.mimetype if safe else 'application/octet-stream',
                     as_attachment=not safe, download_name=f"plan_{p.client_id}_{p.id}.{ext}")

@app.route('/clients/plans/<int:plan_id>/supprimer', methods=['POST'])
@login_required
def plan_supprimer(plan_id):
    p = PlanAppatage.query.get_or_404(plan_id)
    cid = p.client_id
    nom = p.nom
    cat = _plan_cat(p.categorie)
    db.session.delete(p)
    db.session.commit()
    flash(f'{PLAN_CATEGORIES[cat]["label"]} « {nom} » supprimé.', 'info')
    return redirect(url_for('client_detail', id=cid) + '#' + PLAN_CATEGORIES[cat]['ancre'])


# ─── PHOTOS BONS ─────────────────────────────────────────────────────────────

@app.route('/bons/<int:id>/photos/ajouter', methods=['POST'])
@login_required
def bon_photo_ajouter(id):
    b = BonIntervention.query.get_or_404(id)
    file = request.files.get('photo')
    if not file or not file.filename:
        flash('Aucun fichier sélectionné.', 'warning')
        return redirect(url_for('bon_detail', id=id))
    # Vérifie que c'est bien une image
    if not file.mimetype.startswith('image/'):
        flash('Le fichier doit être une image.', 'danger')
        return redirect(url_for('bon_detail', id=id))
    # Limite à 8 Mo
    file.seek(0, 2)
    size = file.tell()
    file.seek(0)
    if size > 8 * 1024 * 1024:
        flash('Image trop lourde (max 8 Mo). Compressez-la avant.', 'danger')
        return redirect(url_for('bon_detail', id=id))
    img_bytes = _corriger_orientation(file.read())
    data_b64 = base64.b64encode(img_bytes).decode('utf-8')
    photo = BonPhoto(bon_id=id, nom=file.filename,
                     data=data_b64, mimetype='image/jpeg')
    db.session.add(photo)
    db.session.commit()
    flash('Photo ajoutée.', 'success')
    return redirect(url_for('bon_detail', id=id))

@app.route('/bons/<int:id>/photos/importer-lien', methods=['POST'])
@login_required
def bon_photo_importer_lien(id):
    """Importe des photos depuis un fichier JSON {nom: base64} heberge sur le depot GitHub de HPS
    (utilise par l'assistant pour ajouter des photos a distance). Lien limite au depot HPS."""
    BonIntervention.query.get_or_404(id)
    url = (request.form.get('url') or '').strip()
    prefixe = 'https://raw.githubusercontent.com/nicolasjacques62-web/agenda-interventions/'
    if not url.startswith(prefixe):
        return jsonify({'ok': False, 'erreur': 'lien non autorise'}), 400
    try:
        with urllib.request.urlopen(url, timeout=30) as r:
            donnees = json.loads(r.read().decode('utf-8'))
    except Exception as e:
        return jsonify({'ok': False, 'erreur': str(e)}), 400
    ajoutees = []
    for nom, b64 in donnees.items():
        img = _corriger_orientation(base64.b64decode(b64))
        db.session.add(BonPhoto(bon_id=id, nom=nom[:200],
                                data=base64.b64encode(img).decode('utf-8'), mimetype='image/jpeg'))
        ajoutees.append(nom)
    db.session.commit()
    return jsonify({'ok': True, 'photos': ajoutees})

@app.route('/bons/photos/<int:photo_id>')
@login_required
def bon_photo_voir(photo_id):
    p = BonPhoto.query.get_or_404(photo_id)
    img_bytes = base64.b64decode(p.data)
    safe = p.mimetype in _MIME_INLINE_SAFE
    return send_file(io.BytesIO(img_bytes), mimetype=p.mimetype if safe else 'application/octet-stream',
                     as_attachment=not safe, download_name=p.nom)

@app.route('/bons/photos/<int:photo_id>/supprimer', methods=['POST'])
@login_required
def bon_photo_supprimer(photo_id):
    p = BonPhoto.query.get_or_404(photo_id)
    bid = p.bon_id
    db.session.delete(p)
    db.session.commit()
    flash('Photo supprimée.', 'info')
    return redirect(url_for('bon_detail', id=bid))

# ─── PHOTOTHÈQUE LINKEDIN ────────────────────────────────────────────────────

PHOTOTHEQUE_FILTRES = {
    'a_trier': 'À trier', 'validee': 'Validées', 'publiee': 'Publiées', 'refusee': 'Refusées', 'toutes': 'Toutes',
}

@app.route('/phototheque')
@login_required
def phototheque():
    filtre = request.args.get('filtre', 'a_trier')
    if filtre not in PHOTOTHEQUE_FILTRES:
        filtre = 'a_trier'
    page = request.args.get('page', 1, type=int)
    q = (db.session.query(BonPhoto.id, BonPhoto.nom, BonPhoto.created_at, BonPhoto.bon_id,
                          PhotoLinkedin.statut, PhotoLinkedin.note)
         .outerjoin(PhotoLinkedin, PhotoLinkedin.photo_id == BonPhoto.id))
    if filtre == 'a_trier':
        q = q.filter(PhotoLinkedin.id.is_(None))
    elif filtre != 'toutes':
        q = q.filter(PhotoLinkedin.statut == filtre)
    pagination = q.order_by(BonPhoto.created_at.desc(), BonPhoto.id.desc()).paginate(page=page, per_page=24, error_out=False)
    bons = {b.id: b for b in BonIntervention.query.filter(
        BonIntervention.id.in_([r.bon_id for r in pagination.items] or [0])).all()}
    compteurs = {k: 0 for k in PHOTOTHEQUE_FILTRES}
    compteurs['toutes'] = BonPhoto.query.count()
    for st, n in db.session.query(PhotoLinkedin.statut, db.func.count(PhotoLinkedin.id)).group_by(PhotoLinkedin.statut):
        compteurs[st] = n
    compteurs['a_trier'] = compteurs['toutes'] - sum(compteurs[k] for k in ('validee', 'publiee', 'refusee'))
    return render_template('phototheque/index.html', pagination=pagination, bons=bons,
                           filtre=filtre, filtres=PHOTOTHEQUE_FILTRES, compteurs=compteurs)

@app.route('/phototheque/<int:photo_id>/statut', methods=['POST'])
@login_required
def phototheque_statut(photo_id):
    BonPhoto.query.get_or_404(photo_id)
    statut = request.form.get('statut', '')
    sel = PhotoLinkedin.query.filter_by(photo_id=photo_id).first()
    if statut == 'a_trier':
        if sel:
            db.session.delete(sel)
    elif statut in ('validee', 'refusee', 'publiee'):
        if not sel:
            sel = PhotoLinkedin(photo_id=photo_id)
            db.session.add(sel)
        sel.statut = statut
        if 'note' in request.form:
            sel.note = (request.form.get('note') or '').strip()[:300] or None
    else:
        abort(400)
    db.session.commit()
    if request.headers.get('X-Requested-With') == 'fetch':
        return jsonify({'ok': True, 'statut': statut})
    return redirect(request.referrer or url_for('phototheque'))

@app.route('/phototheque/<int:photo_id>/telecharger')
@login_required
def phototheque_telecharger(photo_id):
    p = BonPhoto.query.get_or_404(photo_id)
    nom = f"HPS3D_photo_{p.id}.jpg"
    return send_file(io.BytesIO(base64.b64decode(p.data)), mimetype='image/jpeg',
                     as_attachment=True, download_name=nom)

# ─── PORTAIL CLIENT ───────────────────────────────────────────────────────────

def _portail_resoudre(token):
    """Résout un token de portail — soit le token historique du client
    (Client.access_token), soit celui d'un interlocuteur secondaire
    (PortalContact.access_token). Retourne (client, contact) où contact vaut
    None si c'est le lien principal du client. (None, None) si invalide."""
    c = Client.query.filter_by(access_token=token, portal_actif=True).first()
    if c:
        return c, None
    contact = PortalContact.query.filter_by(access_token=token, actif=True).first()
    if contact and contact.client and contact.client.portal_actif:
        return contact.client, contact
    return None, None

@app.route('/portail/<token>', methods=['GET', 'POST'])
@limiter.limit("15 per minute", methods=["POST"], error_message="Trop de tentatives. Réessayez dans 1 minute.")
def portail_access(token):
    c, contact = _portail_resoudre(token)
    if not c: abort(404)
    viewer = contact or c   # objet qui porte le mot de passe (interlocuteur ou client principal)
    if request.method == 'POST':
        action = request.form.get('action')
        if action == 'register' and not viewer.portal_password_hash:
            pwd = request.form.get('password','')
            cpwd = request.form.get('confirm_password','')
            if len(pwd) < 8:
                flash('Mot de passe trop court (8 caractères minimum).', 'danger')
            elif pwd != cpwd:
                flash('Les mots de passe ne correspondent pas.', 'danger')
            else:
                viewer.set_portal_password(pwd)
                if contact:
                    contact.derniere_connexion = datetime.utcnow()
                db.session.commit()
                flask_session['portal_cid'] = c.id
                flash('Compte créé ! Bienvenue.', 'success')
                return redirect(url_for('portail_dashboard', token=token))
        elif action == 'login':
            if viewer.check_portal_password(request.form.get('password','')):
                if contact:
                    contact.derniere_connexion = datetime.utcnow()
                    db.session.commit()
                flask_session['portal_cid'] = c.id
                nom_bienvenue = contact.nom if contact else (c.prenom or c.nom)
                flash(f'Bienvenue, {nom_bienvenue} !', 'success')
                return redirect(url_for('portail_dashboard', token=token))
            flash('Mot de passe incorrect.', 'danger')
    return render_template('portal/access.html', client=c, token=token,
                           is_registered=bool(viewer.portal_password_hash), mode='default')

@app.route('/portail/<token>/mot-de-passe-oublie', methods=['GET', 'POST'])
@limiter.limit("5 per minute", methods=["POST"], error_message="Trop de tentatives. Réessayez dans 1 minute.")
def portail_reset_request(token):
    c, contact = _portail_resoudre(token)
    if not c: abort(404)
    viewer = contact or c
    if request.method == 'POST':
        email_saisi = request.form.get('email', '').strip().lower()
        # Vérifier sans révéler si l'email existe ou non (sécurité)
        if viewer.email and email_saisi == viewer.email.lower():
            reset_tok = secrets.token_urlsafe(48)
            viewer.reset_token = reset_tok
            viewer.reset_token_expiry = datetime.utcnow() + timedelta(hours=1)
            db.session.commit()
            reset_url = url_for('portail_reset_confirm', reset_token=reset_tok, _external=True)
            threading.Thread(target=lambda: envoyer_email_reset_portail(viewer, reset_url), daemon=True).start()
        # Message neutre dans tous les cas
        flash('Si cette adresse correspond à votre compte, vous recevrez un email sous quelques minutes.', 'info')
        return redirect(url_for('portail_access', token=token))
    return render_template('portal/access.html', client=c, token=token,
                           is_registered=True, mode='reset_request')

@app.route('/portail/reset/<reset_token>', methods=['GET', 'POST'])
@limiter.limit("10 per minute", methods=["POST"], error_message="Trop de tentatives. Réessayez dans 1 minute.")
def portail_reset_confirm(reset_token):
    contact = PortalContact.query.filter_by(reset_token=reset_token).first()
    c = contact.client if contact else Client.query.filter_by(reset_token=reset_token).first()
    viewer = contact or c
    if not viewer or not viewer.reset_token_expiry or viewer.reset_token_expiry < datetime.utcnow():
        flash('Ce lien de réinitialisation est invalide ou expiré. Veuillez refaire une demande.', 'danger')
        return render_template('portal/access.html', client=None, token=None,
                               is_registered=True, mode='reset_expired')
    if request.method == 'POST':
        pwd  = request.form.get('password', '')
        cpwd = request.form.get('confirm_password', '')
        if len(pwd) < 8:
            flash('Mot de passe trop court (8 caractères minimum).', 'danger')
        elif pwd != cpwd:
            flash('Les mots de passe ne correspondent pas.', 'danger')
        else:
            viewer.set_portal_password(pwd)
            viewer.reset_token = None
            viewer.reset_token_expiry = None
            db.session.commit()
            flash('Mot de passe mis à jour. Vous pouvez maintenant vous connecter.', 'success')
            return redirect(url_for('portail_access', token=viewer.access_token if contact else c.access_token))
    return render_template('portal/access.html', client=c, token=viewer.access_token if contact else c.access_token,
                           is_registered=True, mode='reset_confirm', reset_token=reset_token)

@app.route('/portail/<token>/dashboard')
def portail_dashboard(token):
    c, contact = _portail_resoudre(token)
    if not c: abort(404)
    if flask_session.get('portal_cid') != c.id:
        return redirect(url_for('portail_access', token=token))
    now = datetime.now()
    inter_q = Intervention.query.filter_by(client_id=c.id)
    bons_q = BonIntervention.query.join(Intervention).filter(Intervention.client_id == c.id)
    # Interlocuteur secondaire (sous-portail) : ne voit que les interventions
    # qui lui ont été explicitement assignées à la planification, plus celles
    # de l'interlocuteur qu'il "mire" le cas échéant (visible_comme_id — ex:
    # Mugnier configuré pour voir aussi les demandes de Lavallard) — sauf s'il
    # a l'accès complet (voit_tout), auquel cas il voit tout comme le contact
    # principal du client (ex : comptabilité interne). Le contact principal
    # du client (lien historique) continue de tout voir dans tous les cas.
    if contact and not contact.voit_tout:
        contact_ids = {contact.id}
        if contact.visible_comme_id:
            contact_ids.add(contact.visible_comme_id)
        inter_q = inter_q.filter(Intervention.portal_contact_id.in_(contact_ids))
        bons_q = bons_q.filter(Intervention.portal_contact_id.in_(contact_ids))
    a_venir = inter_q.filter(Intervention.date_planifiee >= now,
                              Intervention.statut.in_(['planifiee', 'en_cours']))\
        .order_by(Intervention.date_planifiee.asc()).all()
    passes = inter_q.filter(db.or_(Intervention.date_planifiee < now,
                                    Intervention.statut.in_(['terminee', 'annulee'])))\
        .order_by(Intervention.date_planifiee.desc()).all()
    bons = bons_q.filter(BonIntervention.statut.in_(['finalise', 'envoye', 'signe']))\
        .order_by(BonIntervention.date_creation.desc()).all()
    audits = AuditClient.query.filter_by(client_id=c.id, statut='finalise')\
        .order_by(AuditClient.date_audit.desc()).all()
    nb_docs = DocumentTechnique.query.count()
    soc = get_param('societe', 'HPS')
    tel_soc = get_param('telephone', '')
    email_soc = get_param('email', '')
    return render_template('portal/dashboard.html', client=c,
                           a_venir=a_venir, passes=passes, bons=bons,
                           audits=audits, nb_docs=nb_docs, token=token, soc=soc,
                           tel_soc=tel_soc, email_soc=email_soc)

@app.route('/portail/<token>/bon/<int:bid>/pdf')
def portail_bon_pdf(token, bid):
    c, _pc = _portail_resoudre(token)
    if not c: abort(404)
    if flask_session.get('portal_cid') != c.id:
        return redirect(url_for('portail_access', token=token))
    b = BonIntervention.query.get_or_404(bid)
    if b.intervention.client_id != c.id: abort(403)
    buf = generer_pdf(b)
    return send_file(buf, download_name=f"bon_{b.numero}.pdf", mimetype='application/pdf')

@app.route('/portail/<token>/bon/<int:bid>/signer', methods=['POST'])
def portail_signer(token, bid):
    c, _pc = _portail_resoudre(token)
    if not c: abort(404)
    if flask_session.get('portal_cid') != c.id:
        return redirect(url_for('portail_access', token=token))
    b = BonIntervention.query.get_or_404(bid)
    if b.intervention.client_id != c.id: abort(403)
    sig_data = request.form.get('signature_data', '').strip()
    if not sig_data:
        flash('Veuillez apposer votre signature avant de valider.', 'warning')
        return redirect(url_for('portail_dashboard', token=token))
    b.signature_image  = sig_data
    b.signature_client = True
    b.date_signature   = datetime.utcnow()
    b.statut = 'signe'
    db.session.commit()
    flash('Bon signé électroniquement. Merci !', 'success')
    return redirect(url_for('portail_dashboard', token=token))

@app.route('/portail/<token>/deconnexion')
def portail_deconnexion(token):
    flask_session.pop('portal_cid', None)
    return redirect(url_for('portail_access', token=token))

# ─── PORTAIL : DEMANDE DE REPORT ─────────────────────────────────────────────

@app.route('/portail/<token>/intervention/<int:iid>/reporter', methods=['GET', 'POST'])
@limiter.limit("10 per minute", methods=["POST"])
def portail_reporter(token, iid):
    c, _pc = _portail_resoudre(token)
    if not c: abort(404)
    if flask_session.get('portal_cid') != c.id:
        return redirect(url_for('portail_access', token=token))
    inter = Intervention.query.filter_by(id=iid, client_id=c.id).first_or_404()
    # Seules les interventions planifiées peuvent être reportées
    if inter.statut not in ('planifiee', 'en_cours'):
        flash('Cette intervention ne peut plus être reportée.', 'warning')
        return redirect(url_for('portail_dashboard', token=token))
    # Une demande déjà en attente → pas de doublon
    if inter.demande_report_statut == 'en_attente':
        flash('Une demande de report est déjà en cours pour cette intervention.', 'info')
        return redirect(url_for('portail_dashboard', token=token))

    if request.method == 'POST':
        date_str = request.form.get('date_souhaitee', '').strip()
        message  = request.form.get('message', '').strip()
        try:
            date_souhaitee = datetime.strptime(date_str, '%Y-%m-%d')
        except ValueError:
            flash('Date invalide.', 'danger')
            return redirect(url_for('portail_reporter', token=token, iid=iid))

        inter.demande_report_date    = date_souhaitee
        inter.demande_report_statut  = 'en_attente'
        inter.demande_report_message = message
        inter.demande_report_at      = datetime.utcnow()
        db.session.commit()

        # Notifier l'admin par email
        def _notif_admin():
            try:
                with app.app_context():
                    api_key = ''.join(os.environ.get('APP_BREVO_API_KEY', '').split())
                    email_admin = get_param('email')
                    soc = get_param('societe', 'HPS')
                    if not api_key or not email_admin:
                        return
                    lien_admin = url_for('intervention_detail', id=inter.id, _external=True)
                    html = f"""
                    <div style="font-family:Arial,sans-serif;max-width:560px;margin:auto">
                      <div style="background:#1e293b;padding:16px 24px;border-radius:8px 8px 0 0">
                        <h3 style="color:#fff;margin:0">📅 Demande de report — {soc}</h3>
                      </div>
                      <div style="background:#fff;padding:24px;border:1px solid #e2e8f0;border-top:none">
                        <p>Le client <strong>{c.nom_affichage}</strong> souhaite reporter son intervention.</p>
                        <table style="width:100%;border-collapse:collapse;font-size:14px">
                          <tr><td style="padding:6px 0;color:#64748b">Intervention :</td>
                              <td><strong>{inter.titre}</strong> ({inter.reference})</td></tr>
                          <tr><td style="padding:6px 0;color:#64748b">Date actuelle :</td>
                              <td>{inter.date_planifiee.strftime('%d/%m/%Y à %H:%M')}</td></tr>
                          <tr><td style="padding:6px 0;color:#64748b">Date souhaitée :</td>
                              <td><strong style="color:#1aabe3">{date_souhaitee.strftime('%d/%m/%Y')}</strong></td></tr>
                          {"<tr><td style='padding:6px 0;color:#64748b'>Message :</td><td><em>" + message + "</em></td></tr>" if message else ""}
                        </table>
                        <div style="margin-top:20px;text-align:center">
                          <a href="{lien_admin}" style="background:#1aabe3;color:#fff;padding:11px 28px;
                             border-radius:8px;text-decoration:none;font-weight:600;display:inline-block">
                            Voir l'intervention et répondre
                          </a>
                        </div>
                      </div>
                    </div>"""
                    payload = json.dumps({
                        "subject": f"[{soc}] Demande de report — {c.nom_affichage}",
                        "htmlContent": html,
                        "sender": {"name": soc, "email": email_admin},
                        "to": [{"email": email_admin}],
                    }).encode('utf-8')
                    req = urllib.request.Request(
                        'https://api.brevo.com/v3/smtp/email', data=payload,
                        headers={'api-key': api_key, 'Content-Type': 'application/json'}, method='POST')
                    urllib.request.urlopen(req, timeout=10)
            except Exception:
                pass
        threading.Thread(target=_notif_admin, daemon=True).start()

        flash('Votre demande de report a été envoyée. Nous vous confirmerons la nouvelle date rapidement.', 'success')
        return redirect(url_for('portail_dashboard', token=token))

    suggestions = _suggerer_dates(c)
    return render_template('portal/reporter.html',
                           client=c, token=token, inter=inter, suggestions=suggestions)


# ─── ADMIN : TRAITEMENT DES DEMANDES DE REPORT ───────────────────────────────

@app.route('/interventions/<int:id>/reporter/approuver', methods=['POST'])
@login_required
def intervention_reporter_approuver(id):
    inter = Intervention.query.get_or_404(id)
    if inter.demande_report_statut != 'en_attente':
        flash('Aucune demande en attente.', 'warning')
        return redirect(url_for('intervention_detail', id=id))
    # Nouvelle date = date souhaitée, en conservant l'heure d'origine
    heure_orig = inter.date_planifiee.time()
    nouvelle_date = datetime.combine(inter.demande_report_date.date(), heure_orig)
    inter.date_planifiee       = nouvelle_date
    inter.demande_report_statut = 'approuvee'
    db.session.commit()
    # Notifier le client
    soc = get_param('societe', 'HPS')
    lien_p = url_for('portail_access', token=inter.client.access_token, _external=True)
    _notif_async(
        inter.client_id,
        sujet=f"Votre rendez-vous a été reporté au {nouvelle_date.strftime('%d/%m/%Y')}",
        titre="Changement de date confirmé ✅",
        corps=(f"Votre demande de report a été acceptée.\n"
               f"Votre nouveau rendez-vous est fixé au "
               f"{nouvelle_date.strftime('%d/%m/%Y à %H:%M')}."),
        lien=lien_p,
        sms_court=f"RDV reporté au {nouvelle_date.strftime('%d/%m/%Y')}. Accès : {lien_p}"
    )
    flash(f'Demande approuvée — intervention déplacée au {nouvelle_date.strftime("%d/%m/%Y à %H:%M")}.', 'success')
    return redirect(url_for('intervention_detail', id=id))


@app.route('/interventions/<int:id>/reporter/refuser', methods=['POST'])
@login_required
def intervention_reporter_refuser(id):
    inter = Intervention.query.get_or_404(id)
    if inter.demande_report_statut != 'en_attente':
        flash('Aucune demande en attente.', 'warning')
        return redirect(url_for('intervention_detail', id=id))
    motif = request.form.get('motif', '').strip()
    inter.demande_report_statut = 'refusee'
    db.session.commit()
    # Notifier le client
    soc = get_param('societe', 'HPS')
    lien_p = url_for('portail_access', token=inter.client.access_token, _external=True)
    corps = "Votre demande de report n'a pas pu être acceptée."
    if motif:
        corps += f"\n\nMotif : {motif}"
    corps += f"\n\nVotre rendez-vous reste fixé au {inter.date_planifiee.strftime('%d/%m/%Y à %H:%M')}.\nN'hésitez pas à nous contacter si vous souhaitez en discuter."
    _notif_async(
        inter.client_id,
        sujet="Votre demande de report n'a pas pu être acceptée",
        titre="Demande de report — Réponse",
        corps=corps,
        lien=lien_p,
    )
    flash('Demande refusée. Le client a été notifié.', 'info')
    return redirect(url_for('intervention_detail', id=id))

# ─── PARAMÈTRES ───────────────────────────────────────────────────────────────

@app.route('/parametres', methods=['GET', 'POST'])
@login_required
def parametres():
    if request.method == 'POST':
        for k in ['societe','adresse','telephone','email','siret',
                  'mail_server','mail_port','mail_username','mail_password',
                  'mail_use_tls','base_url','techniciens','types_intervention',
                  'adresse_depart','outlook_mon_technicien']:
            if k in request.form:
                if k == 'mail_password' and not request.form[k]:
                    continue  # champ laissé vide = ne pas écraser le mot de passe SMTP existant
                set_param(k, request.form[k])
        if request.form.get('nouveau_mdp'):
            if len(request.form['nouveau_mdp']) < 8:
                flash('Mot de passe trop court (8 caractères minimum).', 'danger')
            elif request.form['nouveau_mdp'] == request.form.get('confirm_mdp',''):
                current_user.set_password(request.form['nouveau_mdp'])
                db.session.commit()
                flash('Mot de passe mis à jour.', 'success')
            else:
                flash('Les mots de passe ne correspondent pas.', 'danger')
        flash('Paramètres enregistrés.', 'success')
        return redirect(url_for('parametres'))
    params = {p.cle: p.valeur for p in Parametre.query.all()}
    mail_password_configure = bool(params.pop('mail_password', ''))
    # Stats photos (agrégat SQL — ne charge pas les photos elles-mêmes en mémoire)
    nb_photos, octets_photos = db.session.query(
        db.func.count(BonPhoto.id), db.func.coalesce(db.func.sum(db.func.length(BonPhoto.data)), 0)
    ).first()
    return render_template('parametres.html', params=params, mail_password_configure=mail_password_configure,
                           outlook_configure=outlook_configure(), outlook_connecte=outlook_connecte(),
                           outlook_email=get_param('outlook_email', ''),
                           techniciens_liste=[t.strip() for t in get_param('techniciens','').split(',') if t.strip()],
                           nb_photos=nb_photos, mo_photos=round(octets_photos / (1024*1024), 1),
                           photos_compression_derniere=get_param('photos_compression_retro_derniere', ''))

@app.route('/parametres/compresser-photos', methods=['POST'])
@login_required
def compresser_photos_existantes():
    if not PILLOW_OK:
        flash("Pillow n'est pas installé sur le serveur — compression impossible.", 'danger')
        return redirect(url_for('parametres'))
    threading.Thread(target=_compresser_photos_existantes_async, daemon=True).start()
    flash("Compression des photos existantes lancée en arrière-plan — un email de confirmation "
          "vous sera envoyé une fois terminé (ça peut prendre plusieurs minutes selon le nombre de photos).", 'success')
    return redirect(url_for('parametres'))

@app.route('/parametres/maintenance/programmer', methods=['POST'])
@login_required
def maintenance_programmer():
    debut = request.form.get('maintenance_debut', '').strip()
    message = request.form.get('maintenance_message', '').strip()
    if not debut:
        flash('Indiquez une date/heure de maintenance.', 'warning')
        return redirect(url_for('parametres'))
    set_param('maintenance_debut', debut)
    set_param('maintenance_message', message)
    set_param('maintenance_alerte_envoyee', '')
    try:
        dt = datetime.strptime(debut, '%Y-%m-%dT%H:%M')
        dt_label = dt.strftime('%d/%m/%Y à %H:%M')
    except ValueError:
        dt_label = debut
    ok, msg = envoyer_email_admin(
        f"[{get_param('societe','HPS')}] Maintenance programmée le {dt_label}",
        f"""<div style="font-family:Arial,sans-serif;max-width:560px;margin:auto">
              <p>Maintenance programmée le <strong>{dt_label}</strong>.</p>
              {f'<p>{message}</p>' if message else ''}
              <p style="color:#64748b;font-size:13px">Un rappel vous sera envoyé avant le début si l'échéance approche.</p>
            </div>""")
    if ok:
        flash('Maintenance programmée. Un email de confirmation a été envoyé.', 'success')
    else:
        flash(f'Maintenance enregistrée, mais l\'email de confirmation a échoué : {msg}', 'warning')
    return redirect(url_for('parametres'))

@app.route('/parametres/maintenance/annuler', methods=['POST'])
@login_required
def maintenance_annuler():
    set_param('maintenance_debut', '')
    set_param('maintenance_message', '')
    set_param('maintenance_alerte_envoyee', '')
    flash('Maintenance programmée annulée.', 'info')
    return redirect(url_for('parametres'))

# ─── OUTLOOK — connexion / déconnexion ────────────────────────────────────────

@app.route('/outlook/connecter')
@login_required
def outlook_connecter():
    if not outlook_configure():
        flash("L'application Outlook n'est pas encore déclarée côté serveur "
              "(variables APP_OUTLOOK_CLIENT_ID / APP_OUTLOOK_CLIENT_SECRET manquantes).", 'warning')
        return redirect(url_for('parametres'))
    state = secrets.token_urlsafe(24)
    flask_session['outlook_oauth_state'] = state
    redirect_uri = url_for('outlook_callback', _external=True)
    auth_url = _outlook_msal_app().get_authorization_request_url(
        OUTLOOK_SCOPES, redirect_uri=redirect_uri, state=state)
    return redirect(auth_url)

@app.route('/outlook/callback')
@login_required
def outlook_callback():
    if not outlook_configure():
        abort(404)
    state = request.args.get('state', '')
    if not state or state != flask_session.pop('outlook_oauth_state', None):
        flash("Connexion Outlook annulée (état invalide) — réessayez.", 'danger')
        return redirect(url_for('parametres'))
    error = request.args.get('error')
    if error:
        flash(f"Connexion Outlook refusée : {request.args.get('error_description', error)}", 'danger')
        return redirect(url_for('parametres'))
    code = request.args.get('code')
    if not code:
        flash("Connexion Outlook incomplète — réessayez.", 'danger')
        return redirect(url_for('parametres'))
    redirect_uri = url_for('outlook_callback', _external=True)
    result = _outlook_msal_app().acquire_token_by_authorization_code(
        code, scopes=OUTLOOK_SCOPES, redirect_uri=redirect_uri)
    if 'access_token' not in result:
        flash(f"Échec de connexion Outlook : {result.get('error_description', 'erreur inconnue')}", 'danger')
        return redirect(url_for('parametres'))
    set_param('outlook_refresh_token', result.get('refresh_token', ''))
    email = (result.get('id_token_claims') or {}).get('preferred_username', '')
    set_param('outlook_email', email)
    flash(f"Compte Outlook connecté{' (' + email + ')' if email else ''} !", 'success')
    ok, msg = outlook_synchroniser_pull()
    if not ok:
        flash(f"Connexion réussie, mais la première synchronisation a échoué : {msg}", 'warning')
    return redirect(url_for('parametres'))

@app.route('/outlook/deconnecter', methods=['POST'])
@login_required
def outlook_deconnecter():
    set_param('outlook_refresh_token', '')
    set_param('outlook_email', '')
    OutlookEvent.query.delete()
    db.session.commit()
    flash('Compte Outlook déconnecté.', 'info')
    return redirect(url_for('parametres'))

@app.route('/outlook/synchroniser', methods=['POST'])
@login_required
def outlook_synchroniser():
    ok, msg = outlook_synchroniser_pull()
    flash(msg, 'success' if ok else 'danger')
    return redirect(request.referrer or url_for('parametres'))

# ─── DIAGNOSTIC ──────────────────────────────────────────────────────────────

@app.route('/healthz')
def healthz():
    """Point de contrôle minimal — ne divulgue aucune information sensible."""
    try:
        db.session.execute(db.text('SELECT 1'))
        return jsonify({'status': 'ok'}), 200
    except Exception:
        return jsonify({'status': 'error'}), 503

# ── Gestionnaires d'erreur personnalisés ──
@app.errorhandler(404)
def not_found(e):
    return render_template('errors/404.html'), 404

@app.errorhandler(500)
def server_error(e):
    return render_template('errors/500.html'), 500

@app.errorhandler(429)
def too_many_requests(e):
    flash('Trop de tentatives. Veuillez patienter une minute avant de réessayer.', 'warning')
    ref = request.referrer
    return redirect(ref if ref and _is_safe_redirect_url(ref) else url_for('login'))

# ─── INIT ─────────────────────────────────────────────────────────────────────

def _importer_patrimoine_csv(csv_path, nom_client, force=False):
    """Importe le CSV patrimoine d'un bailleur (une seule fois — ne réimporte
    pas si des logements existent déjà pour ce client, sauf si force=True,
    auquel cas les anciennes lignes sont supprimées avant réimport)."""
    if not os.path.exists(csv_path):
        print(f"  [patrimoine] Fichier introuvable : {csv_path}")
        return

    client = Client.query.filter(
        db.or_(Client.societe == nom_client, Client.nom == nom_client)
    ).first()
    if not client:
        client = Client(nom=nom_client, societe=nom_client, type_client='professionnel', actif=True)
        db.session.add(client)
        db.session.commit()
        print(f"  [patrimoine] Client cree : #{client.id} — {nom_client}")

    deja = PatrimoineLogement.query.filter_by(client_id=client.id).count()
    if deja > 0:
        if not force:
            print(f"  [patrimoine] Deja {deja} logement(s) pour {nom_client} — import ignore.")
            return
        PatrimoineLogement.query.filter_by(client_id=client.id).delete()
        db.session.commit()
        print(f"  [patrimoine] {deja} ancienne(s) ligne(s) supprimee(s) pour {nom_client} (reimport force).")

    try:
        with open(csv_path, encoding='utf-8', newline='') as f:
            raw_lines = f.readlines()
    except UnicodeDecodeError:
        with open(csv_path, encoding='latin-1', newline='') as f:
            raw_lines = f.readlines()
    header_idx = next((i for i, l in enumerate(raw_lines) if l.strip().upper().startswith('SECTEUR')), None)
    if header_idx is None:
        print("  [patrimoine] Ligne d'en-tete (SECTEUR) introuvable dans le CSV.")
        return

    reader = csv.DictReader(io.StringIO(''.join(raw_lines[header_idx:])), delimiter=';')
    count = 0
    batch = []
    for row in reader:
        if not row.get('SECTEUR') and not row.get('BÂTIMENT'):
            continue
        batch.append(PatrimoineLogement(
            client_id=client.id,
            secteur=row.get('SECTEUR'),
            programme=row.get('PROGRAMME'),
            tranche=row.get('TRANCHE'),
            code_batiment=row.get('Code bâtiment'),
            batiment=row.get('BÂTIMENT'),
            code_escalier=row.get('Code Escalier'),
            numero_voirie=row.get('Numéro de Voirie'),
            voirie=row.get('VOIRIE'),
            module=row.get('MODULE'),
            numero_logement=row.get('Numéro du logement'),
            etage=row.get('ETAGE'),
            commune=row.get('COMMUNE'),
            type_logement=row.get('Type'),
            nature_batiment=row.get('Nature Bâtiment'),
        ))
        count += 1
        if len(batch) >= 500:
            db.session.bulk_save_objects(batch)
            db.session.commit()
            batch = []
    if batch:
        db.session.bulk_save_objects(batch)
        db.session.commit()
    print(f"  [patrimoine] Import termine : {count} logement(s) pour {nom_client} (client #{client.id}).")


def init_db():
    with app.app_context():
        db.create_all()
        # ── Migrations manuelles : ajout de colonnes sur tables existantes ──
        migrations = [
            "ALTER TABLE plans_appatage ADD COLUMN IF NOT EXISTS categorie VARCHAR(30) NOT NULL DEFAULT 'plan'",
            "ALTER TABLE clients ADD COLUMN IF NOT EXISTS latitude FLOAT",
            "ALTER TABLE clients ADD COLUMN IF NOT EXISTS longitude FLOAT",
            "ALTER TABLE bons_intervention ADD COLUMN IF NOT EXISTS signature_image TEXT",
            "ALTER TABLE bons_intervention ADD COLUMN IF NOT EXISTS signature_technicien TEXT",
            "ALTER TABLE bons_intervention ADD COLUMN IF NOT EXISTS type_visite VARCHAR(30)",
            "ALTER TABLE bons_intervention ADD COLUMN IF NOT EXISTS efficacite VARCHAR(20)",
            "ALTER TABLE bons_intervention ADD COLUMN IF NOT EXISTS efficacite_commentaire TEXT",
            "ALTER TABLE bons_intervention ADD COLUMN IF NOT EXISTS delai_rentree VARCHAR(20)",
            "ALTER TABLE bons_intervention ADD COLUMN IF NOT EXISTS delai_rentree_detail VARCHAR(150)",
            "ALTER TABLE bons_intervention ADD COLUMN IF NOT EXISTS prochaine_visite DATE",
            "ALTER TABLE bons_intervention ADD COLUMN IF NOT EXISTS postes_json TEXT",
            "ALTER TABLE clients ADD COLUMN IF NOT EXISTS notifs_actives BOOLEAN DEFAULT TRUE",
            "ALTER TABLE clients ADD COLUMN IF NOT EXISTS sms_actif BOOLEAN DEFAULT FALSE",
            "ALTER TABLE clients ADD COLUMN IF NOT EXISTS reset_token VARCHAR(64)",
            "ALTER TABLE clients ADD COLUMN IF NOT EXISTS reset_token_expiry TIMESTAMP",
            "ALTER TABLE users ADD COLUMN IF NOT EXISTS reset_token VARCHAR(64)",
            "ALTER TABLE users ADD COLUMN IF NOT EXISTS reset_token_expiry TIMESTAMP",
            """CREATE TABLE IF NOT EXISTS portal_contacts (
                id SERIAL PRIMARY KEY,
                client_id INTEGER NOT NULL REFERENCES clients(id),
                nom VARCHAR(100) NOT NULL,
                email VARCHAR(120),
                access_token VARCHAR(36) UNIQUE,
                portal_password_hash VARCHAR(256),
                actif BOOLEAN DEFAULT TRUE,
                reset_token VARCHAR(64),
                reset_token_expiry TIMESTAMP,
                created_at TIMESTAMP,
                derniere_connexion TIMESTAMP
            )""",
            """CREATE TABLE IF NOT EXISTS notes_rapides (
                id SERIAL PRIMARY KEY,
                client_texte VARCHAR(200) NOT NULL,
                description TEXT,
                adresse TEXT,
                priorite VARCHAR(20) DEFAULT 'normale',
                statut VARCHAR(20) DEFAULT 'nouvelle',
                intervention_id INTEGER REFERENCES interventions(id),
                created_at TIMESTAMP
            )""",
            "ALTER TABLE audits_clients ADD COLUMN IF NOT EXISTS risque_frequence VARCHAR(30)",
            "ALTER TABLE audits_clients ADD COLUMN IF NOT EXISTS risque_gravite VARCHAR(20)",
            "ALTER TABLE bons_intervention ADD COLUMN IF NOT EXISTS niveau_risque VARCHAR(20)",
            "ALTER TABLE bons_intervention ADD COLUMN IF NOT EXISTS risque_frequence VARCHAR(30)",
            "ALTER TABLE bons_intervention ADD COLUMN IF NOT EXISTS risque_gravite VARCHAR(20)",
            """CREATE TABLE IF NOT EXISTS audits_clients (
                id SERIAL PRIMARY KEY,
                reference VARCHAR(20) UNIQUE,
                client_id INTEGER NOT NULL REFERENCES clients(id),
                date_audit DATE NOT NULL,
                technicien VARCHAR(100),
                type_site VARCHAR(100),
                nuisibles_json TEXT DEFAULT '[]',
                points_entree TEXT,
                facteurs_favorisants TEXT,
                observations TEXT,
                niveau_risque VARCHAR(20),
                conformite_haccp VARCHAR(20) DEFAULT 'na',
                non_conformites TEXT,
                mesures_immediates TEXT,
                traitements_json TEXT DEFAULT '[]',
                mesures_preventives TEXT,
                frequence VARCHAR(50),
                prochaine_visite DATE,
                recommandations TEXT,
                statut VARCHAR(20) DEFAULT 'brouillon',
                date_finalisation TIMESTAMP,
                created_at TIMESTAMP DEFAULT NOW()
            )""",
            """CREATE TABLE IF NOT EXISTS documents_techniques (
                id SERIAL PRIMARY KEY,
                nom VARCHAR(200) NOT NULL,
                type_doc VARCHAR(10) DEFAULT 'ft',
                type_prestation VARCHAR(100),
                produit VARCHAR(100),
                description TEXT,
                filename_orig VARCHAR(200),
                data TEXT NOT NULL,
                mimetype VARCHAR(80) DEFAULT 'application/pdf',
                taille INTEGER,
                created_at TIMESTAMP DEFAULT NOW()
            )""",
            "ALTER TABLE audits_clients ADD COLUMN IF NOT EXISTS batiment VARCHAR(100)",
            "ALTER TABLE audits_clients ADD COLUMN IF NOT EXISTS checklist_json TEXT DEFAULT '{}'",
            "ALTER TABLE audits_clients ADD COLUMN IF NOT EXISTS causes_profondes TEXT",
            "ALTER TABLE audits_clients ADD COLUMN IF NOT EXISTS evaluation_prestations TEXT",
            "ALTER TABLE audits_clients ADD COLUMN IF NOT EXISTS communication_client VARCHAR(50)",
            "ALTER TABLE audits_clients ADD COLUMN IF NOT EXISTS situation_site VARCHAR(30)",
            "ALTER TABLE audits_clients ADD COLUMN IF NOT EXISTS mesures_json TEXT DEFAULT '[]'",
            "ALTER TABLE interventions ADD COLUMN IF NOT EXISTS demande_report_date TIMESTAMP",
            "ALTER TABLE interventions ADD COLUMN IF NOT EXISTS demande_report_statut VARCHAR(20)",
            "ALTER TABLE interventions ADD COLUMN IF NOT EXISTS demande_report_message TEXT",
            "ALTER TABLE interventions ADD COLUMN IF NOT EXISTS demande_report_at TIMESTAMP",
            "ALTER TABLE interventions ADD COLUMN IF NOT EXISTS adresse TEXT",
            "ALTER TABLE interventions ADD COLUMN IF NOT EXISTS numero_bon_commande VARCHAR(50)",
            "ALTER TABLE interventions ADD COLUMN IF NOT EXISTS portal_contact_id INTEGER REFERENCES portal_contacts(id)",
            "ALTER TABLE portal_contacts ADD COLUMN IF NOT EXISTS visible_comme_id INTEGER REFERENCES portal_contacts(id)",
            "ALTER TABLE portal_contacts ADD COLUMN IF NOT EXISTS voit_tout BOOLEAN DEFAULT FALSE",
            "ALTER TABLE interventions ADD COLUMN IF NOT EXISTS numero_passage INTEGER DEFAULT 1",
            "ALTER TABLE interventions ADD COLUMN IF NOT EXISTS intervention_origine_id INTEGER REFERENCES interventions(id)",
            "ALTER TABLE interventions ADD COLUMN IF NOT EXISTS outlook_event_id VARCHAR(300)",
            """CREATE TABLE IF NOT EXISTS outlook_events (
                id SERIAL PRIMARY KEY,
                outlook_id VARCHAR(300) UNIQUE NOT NULL,
                sujet VARCHAR(300),
                lieu VARCHAR(300),
                debut TIMESTAMP NOT NULL,
                fin TIMESTAMP NOT NULL,
                synced_at TIMESTAMP DEFAULT NOW()
            )""",
            """CREATE TABLE IF NOT EXISTS plans_appatage (
                id SERIAL PRIMARY KEY,
                client_id INTEGER NOT NULL REFERENCES clients(id),
                nom VARCHAR(200) DEFAULT 'Plan',
                notes TEXT,
                data TEXT NOT NULL,
                mimetype VARCHAR(80) DEFAULT 'image/jpeg',
                categorie VARCHAR(30) NOT NULL DEFAULT 'plan',
                created_at TIMESTAMP DEFAULT NOW()
            )""",
            """CREATE TABLE IF NOT EXISTS client_documents (
                id SERIAL PRIMARY KEY,
                client_id INTEGER NOT NULL REFERENCES clients(id) ON DELETE CASCADE,
                document_id INTEGER NOT NULL REFERENCES documents_techniques(id) ON DELETE CASCADE,
                created_at TIMESTAMP DEFAULT NOW(),
                UNIQUE(client_id, document_id)
            )""",
            """CREATE TABLE IF NOT EXISTS amdec_fiches (
                id SERIAL PRIMARY KEY,
                reference VARCHAR(20) UNIQUE,
                categorie VARCHAR(20) DEFAULT 'metier',
                client_id INTEGER REFERENCES clients(id),
                audit_id INTEGER REFERENCES audits_clients(id),
                processus VARCHAR(200),
                mode_defaillance TEXT NOT NULL,
                effet TEXT,
                cause TEXT,
                gravite INTEGER DEFAULT 1,
                frequence INTEGER DEFAULT 1,
                detectabilite INTEGER DEFAULT 1,
                actions_correctives TEXT,
                statut VARCHAR(20) DEFAULT 'ouvert',
                created_at TIMESTAMP DEFAULT NOW()
            )""",
            "ALTER TABLE amdec_fiches ADD COLUMN IF NOT EXISTS bon_id INTEGER REFERENCES bons_intervention(id)",
            # Rattrapage ponctuel : les passages de suivi créés avant la correction
            # de _creer_interventions_suivi() n'héritaient pas de l'interlocuteur
            # portail choisi sur l'intervention d'origine (celle où l'on sélectionne
            # la personne ayant envoyé la commande). Sans effet sur les lignes déjà
            # correctes ou sans origine — sûr à rejouer à chaque démarrage.
            """UPDATE interventions AS t
               SET portal_contact_id = o.portal_contact_id
               FROM interventions AS o
               WHERE t.intervention_origine_id = o.id
                 AND t.portal_contact_id IS NULL
                 AND o.portal_contact_id IS NOT NULL""",
        ]
        for sql in migrations:
            try:
                db.session.execute(db.text(sql))
                db.session.commit()
            except Exception:
                db.session.rollback()
        # ── Compte admin par défaut ──────────────────────────────────────────
        if not User.query.filter_by(username='admin').first():
            a = User(username='admin', nom='Administrateur', is_admin=True)
            a.set_password('Admin123!')
            db.session.add(a)
            db.session.commit()
            print("=" * 55)
            print("  Compte admin cree  :  admin / Admin123!")
            print("  !! Changez ce mot de passe dans Parametres !!")
            print("=" * 55)

        # ── Email du compte admin (pour la réinitialisation de mot de passe) ──
        # Définir la variable d'environnement ADMIN_EMAIL sur Render pour que
        # les demandes de "mot de passe oublié" partent vers cette adresse.
        _admin_email = os.environ.get('ADMIN_EMAIL', '').strip()
        if _admin_email:
            admin = User.query.filter_by(username='admin').first()
            if admin and admin.email != _admin_email:
                admin.email = _admin_email
                db.session.commit()
                print(f"  Email admin synchronise : {_admin_email}")

        # ── Import ponctuel du patrimoine (liste de logements d'un bailleur) ──
        # Définir la variable d'environnement IMPORT_PATRIMOINE sur Render :
        #   - "1"     → importe une seule fois (ignore si déjà des logements en base)
        #   - "force" → supprime les logements existants du client puis réimporte
        #               (utile si un import précédent était incomplet/corrompu)
        _import_patrimoine = os.environ.get('IMPORT_PATRIMOINE', '').strip().lower()
        if _import_patrimoine in ('1', 'force'):
            _importer_patrimoine_csv(
                csv_path=os.path.join(os.path.dirname(__file__), 'data', 'patrimoine_amsom.csv'),
                nom_client='AMSOM Habitat',
                force=(_import_patrimoine == 'force'),
            )

# Initialisation automatique au démarrage (local ET production Gunicorn)
init_db()

# Auto-ping toutes les 4 min pour éviter la mise en veille Render (plan gratuit)
# + surveillance santé (DB, Brevo) et rappel de maintenance planifiée
def _keep_alive():
    url = os.environ.get('BASE_URL', '').strip()
    if not url or 'localhost' in url:
        return  # Désactivé en local
    db_down = False
    brevo_down = False
    cycle = 0
    while True:
        time.sleep(240)  # 4 minutes (Render dort après 15 min sans requête)
        cycle += 1
        try:
            urllib.request.urlopen(url + '/healthz', timeout=10)
        except Exception:
            pass

        # ── Surveillance base de données (chaque cycle) ──
        try:
            with app.app_context():
                db.session.execute(db.text('SELECT 1'))
            if db_down:
                db_down = False
                envoyer_email_admin(
                    "✅ Base de données rétablie",
                    "<p>La connexion à la base de données a été rétablie après une coupure.</p>")
        except Exception as e:
            if not db_down:
                db_down = True
                try:
                    envoyer_email_admin(
                        "⚠️ Problème d'accès à la base de données",
                        f"<p>Le site ne parvient plus à accéder à la base de données "
                        f"depuis {datetime.now().strftime('%d/%m/%Y %H:%M')}.</p>"
                        f"<p style='color:#64748b;font-size:13px'>Détail technique : {e}</p>")
                except Exception:
                    pass

        # ── Surveillance Brevo (environ une fois par heure) ──
        if cycle % 15 == 0:
            try:
                api_key = ''.join(os.environ.get('APP_BREVO_API_KEY', '').split())
                if api_key:
                    req = urllib.request.Request('https://api.brevo.com/v3/account',
                                                 headers={'api-key': api_key})
                    urllib.request.urlopen(req, timeout=10)
                    if brevo_down:
                        brevo_down = False
                        envoyer_email_admin(
                            "✅ Connexion Brevo rétablie",
                            "<p>L'envoi d'emails/SMS via Brevo fonctionne de nouveau.</p>")
            except Exception:
                if not brevo_down:
                    brevo_down = True
                    try:
                        envoyer_email_admin(
                            "⚠️ Problème de connexion à Brevo",
                            "<p>Le site n'arrive plus à joindre Brevo — les emails et SMS "
                            "automatiques (confirmations, alertes clients) risquent de ne plus partir.</p>")
                    except Exception:
                        pass

        # ── Rappel de maintenance planifiée ──
        try:
            with app.app_context():
                debut_str = get_param('maintenance_debut', '')
                deja_alerte = get_param('maintenance_alerte_envoyee', '')
                if debut_str and not deja_alerte:
                    debut = datetime.strptime(debut_str, '%Y-%m-%dT%H:%M')
                    if datetime.now() >= debut - timedelta(hours=24):
                        message = get_param('maintenance_message', '')
                        envoyer_email_admin(
                            f"⏰ Rappel : maintenance le {debut.strftime('%d/%m/%Y à %H:%M')}",
                            f"<p>Rappel : la maintenance programmée commence le "
                            f"<strong>{debut.strftime('%d/%m/%Y à %H:%M')}</strong>.</p>"
                            + (f"<p>{message}</p>" if message else ""))
                        set_param('maintenance_alerte_envoyee', '1')
        except Exception:
            pass

        # ── Sauvegarde mensuelle par e-mail (CEPA 6.4) ──
        if cycle % 15 == 5:
            try:
                with app.app_context():
                    sauvegarde_mensuelle_si_due()
            except Exception:
                pass

        # ── Synchronisation Outlook (environ toutes les 12 minutes) ──
        if cycle % 3 == 0:
            try:
                with app.app_context():
                    if outlook_connecte():
                        outlook_synchroniser_pull()
            except Exception:
                pass

_t = threading.Thread(target=_keep_alive, daemon=True)
_t.start()

if __name__ == '__main__':
    init_db()
    print("\n  Agenda & Bons d'Intervention")
    print("  http://localhost:5000")
    print()
    app.run(debug=False, host='0.0.0.0', port=5000)
