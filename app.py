import os
import pandas as pd
from datetime import datetime
from flask import Flask, render_template, request, redirect, url_for, flash, jsonify, send_file
from flask_sqlalchemy import SQLAlchemy
from flask_login import LoginManager, UserMixin, login_user, login_required, logout_user, current_user
from werkzeug.security import generate_password_hash, check_password_hash
from sqlalchemy.exc import IntegrityError

app = Flask(__name__)
app.config['SECRET_KEY'] = 'cle_secrete_ilvm_finale_2025_v17'
app.config['SQLALCHEMY_DATABASE_URI'] = 'sqlite:///support.db'
app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False

if not os.path.exists('static'):
    os.makedirs('static')

db = SQLAlchemy(app)
login_manager = LoginManager()
login_manager.init_app(app)
login_manager.login_view = 'login'

# --- MODÈLES ---
class User(UserMixin, db.Model):
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(100), unique=True, nullable=False)
    fullname = db.Column(db.String(100))
    job_title = db.Column(db.String(100))
    password_hash = db.Column(db.String(200), nullable=False)
    role = db.Column(db.String(20), default='technicien')
    force_password_change = db.Column(db.Boolean, default=True)

class Ticket(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    nom = db.Column(db.String(100))
    prenom = db.Column(db.String(100))
    service = db.Column(db.String(100))
    canal = db.Column(db.String(50))
    description = db.Column(db.Text)
    statut = db.Column(db.String(50), default='Pas commencé')
    date_creation = db.Column(db.DateTime, default=datetime.now)
    technicien_id = db.Column(db.Integer, db.ForeignKey('user.id'))
    technicien = db.relationship('User', backref='tickets')

# --- NOUVEAUX MODÈLES ---
class DemandeNouvelUtilisateur(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    statut = db.Column(db.String(50), default='Pas commencé')
    service_installation = db.Column(db.String(100))
    utilisateur = db.Column(db.String(150))
    service_destination = db.Column(db.String(100))
    date_demande = db.Column(db.DateTime, default=datetime.now)
    date_installation = db.Column(db.DateTime)
    technicien_id = db.Column(db.Integer, db.ForeignKey('user.id'))
    technicien = db.relationship('User', backref='demandes_utilisateurs')

class DemandeMateriel(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    statut = db.Column(db.String(50), default='Pas commencé')
    utilisateur = db.Column(db.String(150))
    service = db.Column(db.String(100))
    destinataire = db.Column(db.String(150))
    service_installation = db.Column(db.String(100))
    date_demande = db.Column(db.DateTime, default=datetime.now)
    technicien_id = db.Column(db.Integer, db.ForeignKey('user.id'))
    technicien = db.relationship('User', backref='demandes_materiel')

class Materiel(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    categorie = db.Column(db.String(50))
    modele = db.Column(db.String(100))
    sn = db.Column(db.String(100), unique=True)
    hostname = db.Column(db.String(100))
    imei = db.Column(db.String(100))
    statut = db.Column(db.String(50), default='Disponible')
    
class Pret(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    materiel_id = db.Column(db.Integer, db.ForeignKey('materiel.id'))
    materiel = db.relationship('Materiel')
    technicien_id = db.Column(db.Integer, db.ForeignKey('user.id'))
    technicien = db.relationship('User', backref='prets_geres')
    nom_emprunteur = db.Column(db.String(100))
    prenom_emprunteur = db.Column(db.String(100))
    fonction_emprunteur = db.Column(db.String(100))
    service_emprunteur = db.Column(db.String(100))
    tel_emprunteur = db.Column(db.String(20))
    mail_emprunteur = db.Column(db.String(150))
    type_pret = db.Column(db.String(50))
    accessoires = db.Column(db.String(200))
    etat_ecran_sortie = db.Column(db.String(50))
    etat_clavier_sortie = db.Column(db.String(50))
    etat_coque_sortie = db.Column(db.String(50))
    date_sortie = db.Column(db.DateTime, default=datetime.now)
    date_retour_prevue = db.Column(db.DateTime, nullable=True)
    date_retour_reelle = db.Column(db.DateTime, nullable=True)
    etat_ecran_retour = db.Column(db.String(50))
    etat_clavier_retour = db.Column(db.String(50))
    etat_coque_retour = db.Column(db.String(50))
    statut_dossier = db.Column(db.String(20), default='En cours')

class Message(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey('user.id'))
    user = db.relationship('User')
    content = db.Column(db.Text, nullable=False)
    timestamp = db.Column(db.DateTime, default=datetime.now)

@login_manager.user_loader
def load_user(user_id):
    return User.query.get(int(user_id))

@app.before_request
def check_password_change():
    if current_user.is_authenticated and current_user.force_password_change:
        if request.endpoint not in ['change_password', 'logout', 'static']:
            return redirect(url_for('change_password'))

# --- AUTH ---
@app.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        user = User.query.filter_by(username=request.form.get('username')).first()
        if user and check_password_hash(user.password_hash, request.form.get('password')):
            login_user(user)
            return redirect(url_for('dashboard'))
        flash('Identifiants invalides', 'error')
    return render_template('login.html')

@app.route('/logout')
@login_required
def logout():
    logout_user()
    return redirect(url_for('login'))

@app.route('/change_password', methods=['GET', 'POST'])
@login_required
def change_password():
    if request.method == 'POST':
        if request.form.get('new_password') != request.form.get('confirm_password'):
            flash('Mots de passe différents.', 'error')
        elif len(request.form.get('new_password')) < 6:
            flash('Trop court.', 'error')
        else:
            current_user.password_hash = generate_password_hash(request.form.get('new_password'), method='pbkdf2:sha256')
            current_user.force_password_change = False
            db.session.commit()
            return redirect(url_for('dashboard'))
    return render_template('change_password.html')

@app.route('/admin/users', methods=['GET', 'POST'])
@login_required
def admin_users():
    if current_user.role != 'admin': return redirect(url_for('dashboard'))
    if request.method == 'POST':
        u = User.query.get(request.form.get('user_id'))
        if u:
            u.password_hash = generate_password_hash('bonjour2025!', method='pbkdf2:sha256')
            u.force_password_change = True
            db.session.commit()
            flash(f'MDP réinitialisé pour {u.fullname}', 'success')
    return render_template('admin_users.html', users=User.query.all())

# --- DASHBOARD ---
@app.route('/')
@login_required
def dashboard():
    stats = {
        'stock': Materiel.query.filter_by(statut='Disponible').count(),
        'prets': Pret.query.filter_by(statut_dossier='En cours').count(),
        'nouveau': Ticket.query.filter_by(statut='Pas commencé').count(),
        'encours': Ticket.query.filter_by(statut='En cours').count(),
        'fini': Ticket.query.filter_by(statut='Fini').count(),
        'refuse': Ticket.query.filter_by(statut='Refusé').count()
    }
    return render_template('dashboard.html', 
                           stats=stats, 
                           tickets=Ticket.query.order_by(Ticket.date_creation.desc()).limit(5).all(), 
                           prets=Pret.query.order_by(Pret.date_sortie.desc()).limit(5).all())

@app.route('/api/messages', methods=['GET', 'POST'])
@login_required
def api_messages():
    if request.method == 'POST':
        if request.json.get('content'):
            db.session.add(Message(user_id=current_user.id, content=request.json.get('content')))
            db.session.commit()
            return jsonify({'status': 'ok'})
    msgs = Message.query.order_by(Message.timestamp.desc()).limit(50).all()
    return jsonify([{'user': m.user.fullname, 'content': m.content, 'time': m.timestamp.strftime('%d/%m %H:%M'), 'is_me': m.user_id == current_user.id} for m in reversed(msgs)])

# --- TICKETS ---
@app.route('/tickets', methods=['GET', 'POST'])
@login_required
def tickets():
    if request.method == 'POST':
        d = datetime.now()
        if request.form.get('custom_date'):
            try: d = datetime.strptime(request.form.get('custom_date'), '%Y-%m-%dT%H:%M')
            except: pass
        db.session.add(Ticket(
            nom=request.form.get('nom'), prenom=request.form.get('prenom'),
            service=request.form.get('service'), canal=request.form.get('canal'),
            description=request.form.get('description'), technicien=current_user, date_creation=d
        ))
        db.session.commit()
        return redirect(url_for('tickets'))
    return render_template('tickets.html', tickets=Ticket.query.order_by(Ticket.date_creation.desc()).all())

@app.route('/ticket/<int:id>/update', methods=['POST'])
@login_required
def edit_ticket(id):
    t = Ticket.query.get_or_404(id)
    if request.form.get('new_statut'): t.statut = request.form.get('new_statut')
    if request.form.get('description'): t.description = request.form.get('description')
    db.session.commit()
    return redirect(url_for('tickets'))

@app.route('/ticket/<int:id>/delete')
@login_required
def delete_ticket(id):
    db.session.delete(Ticket.query.get_or_404(id))
    db.session.commit()
    return redirect(url_for('tickets'))

@app.route('/ticket/<int:id>/status/<statut>')
@login_required
def update_ticket_status(id, statut):
    t = Ticket.query.get_or_404(id)
    t.statut = statut
    db.session.commit()
    return redirect(url_for('tickets'))

# --- DEMANDES NOUVEL UTILISATEUR ---
@app.route('/demandes/nouvel-utilisateur', methods=['GET', 'POST'])
@login_required
def demandes_utilisateurs():
    if request.method == 'POST':
        date_i = None
        if request.form.get('date_installation'):
            try: date_i = datetime.strptime(request.form.get('date_installation'), '%Y-%m-%d')
            except: pass
        db.session.add(DemandeNouvelUtilisateur(
            utilisateur=request.form.get('utilisateur'),
            service_installation=request.form.get('service_installation'),
            service_destination=request.form.get('service_destination'),
            date_installation=date_i,
            technicien=current_user
        ))
        db.session.commit()
        flash('Demande utilisateur créée.', 'success')
        return redirect(url_for('demandes_utilisateurs'))
    
    demandes = DemandeNouvelUtilisateur.query.order_by(DemandeNouvelUtilisateur.date_demande.desc()).all()
    return render_template('demandes_utilisateurs.html', demandes=demandes)

@app.route('/demande-user/<int:id>/status/<statut>')
@login_required
def update_user_request_status(id, statut):
    d = DemandeNouvelUtilisateur.query.get_or_404(id)
    d.statut = statut
    db.session.commit()
    return redirect(url_for('demandes_utilisateurs'))

# --- DEMANDES MATERIEL ---
@app.route('/demandes/materiel', methods=['GET', 'POST'])
@login_required
def demandes_materiel():
    if request.method == 'POST':
        db.session.add(DemandeMateriel(
            utilisateur=request.form.get('utilisateur'),
            service=request.form.get('service'),
            destinataire=request.form.get('destinataire'),
            service_installation=request.form.get('service_installation'),
            technicien=current_user
        ))
        db.session.commit()
        flash('Demande matériel créée.', 'success')
        return redirect(url_for('demandes_materiel'))
    
    demandes = DemandeMateriel.query.order_by(DemandeMateriel.date_demande.desc()).all()
    return render_template('demandes_materiel.html', demandes=demandes)

@app.route('/demande-mat/<int:id>/status/<statut>')
@login_required
def update_mat_request_status(id, statut):
    d = DemandeMateriel.query.get_or_404(id)
    d.statut = statut
    db.session.commit()
    return redirect(url_for('demandes_materiel'))

# --- INVENTAIRE ---
@app.route('/inventaire', methods=['GET', 'POST'])
@login_required
def inventaire():
    if request.method == 'POST':
        try:
            sn_check = request.form.get('sn')
            if Materiel.query.filter_by(sn=sn_check).first():
                flash(f'ERREUR : Le S/N "{sn_check}" existe déjà !', 'error')
            else:
                m = Materiel(
                    categorie=request.form.get('categorie'), modele=request.form.get('modele'),
                    sn=sn_check, hostname=request.form.get('hostname'),
                    imei=request.form.get('imei'), statut='Disponible'
                )
                db.session.add(m)
                db.session.commit()
                flash('Matériel ajouté.', 'success')
        except IntegrityError:
            db.session.rollback()
            flash('Erreur doublon.', 'error')
        except Exception as e:
            db.session.rollback()
            flash(f'Erreur : {str(e)}', 'error')
            
    stock = Materiel.query.all()
    return render_template('inventaire.html', stock=stock)

@app.route('/materiel/<int:id>/update', methods=['POST'])
@login_required
def edit_materiel(id):
    m = Materiel.query.get_or_404(id)
    m.modele = request.form.get('modele')
    m.sn = request.form.get('sn')
    m.hostname = request.form.get('hostname')
    m.imei = request.form.get('imei')
    m.categorie = request.form.get('categorie')
    try:
        db.session.commit()
        flash('Mis à jour.', 'success')
    except:
        db.session.rollback()
        flash('Erreur S/N doublon.', 'error')
    return redirect(url_for('inventaire'))

@app.route('/materiel/<int:id>/delete')
@login_required
def delete_materiel(id):
    if Pret.query.filter_by(materiel_id=id).first():
        flash('Impossible : lié à un historique.', 'error')
    else:
        db.session.delete(Materiel.query.get_or_404(id))
        db.session.commit()
        flash('Supprimé.', 'success')
    return redirect(url_for('inventaire'))

# --- EXPORTS ---
@app.route('/export/stock')
@login_required
def export_stock():
    df = pd.DataFrame([{'Categorie': m.categorie, 'Modele': m.modele, 'SN': m.sn, 'Hostname': m.hostname, 'IMEI': m.imei, 'Statut': m.statut} for m in Materiel.query.all()])
    path = os.path.join('static', f'Export_Stock_{datetime.now().strftime("%Y%m%d")}.xlsx')
    df.to_excel(path, index=False)
    return send_file(path, as_attachment=True)

@app.route('/import/stock', methods=['POST'])
@login_required
def import_stock():
    if 'file' not in request.files: return redirect(url_for('inventaire'))
    file = request.files['file']
    if file.filename == '': return redirect(url_for('inventaire'))
    try:
        df = pd.read_excel(file)
        c = 0
        if 'SN' not in df.columns:
            flash('Erreur: Colonne "SN" manquante.', 'error')
            return redirect(url_for('inventaire'))
        for _, row in df.iterrows():
            if not Materiel.query.filter_by(sn=str(row['SN'])).first():
                db.session.add(Materiel(categorie=row.get('Categorie','Autre'), modele=row.get('Modele','Inconnu'), sn=str(row['SN']), hostname=row.get('Hostname',''), imei=str(row.get('IMEI','')), statut='Disponible'))
                c += 1
        db.session.commit()
        flash(f'{c} matériels importés.', 'success')
    except Exception as e: flash(f'Erreur: {str(e)}', 'error')
    return redirect(url_for('inventaire'))


@app.route('/export/prets')
@login_required
def export_prets():
    df = pd.DataFrame([{'Sortie': p.date_sortie, 'Emprunteur': p.nom_emprunteur, 'Materiel': p.materiel.modele if p.materiel else '?', 'SN': p.materiel.sn if p.materiel else '?', 'Statut': p.statut_dossier} for p in Pret.query.all()])
    path = os.path.join('static', f'Export_Prets_{datetime.now().strftime("%Y%m%d")}.xlsx')
    df.to_excel(path, index=False)
    return send_file(path, as_attachment=True)

@app.route('/import/prets', methods=['POST'])
@login_required
def import_prets():
    file = request.files['file']
    if file.filename == '': return redirect(url_for('prets'))
    try:
        df = pd.read_excel(file)
        if 'SN' not in df.columns:
            flash('Erreur: Colonne "SN" manquante.', 'error')
            return redirect(url_for('prets'))
        c_ok = 0
        for _, row in df.iterrows():
            mat = Materiel.query.filter_by(sn=str(row['SN'])).first()
            if mat:
                d_out = row.get('Date_Sortie', datetime.now())
                try: d_out = pd.to_datetime(d_out).to_pydatetime()
                except: d_out = datetime.now()
                db.session.add(Pret(
                    materiel_id=mat.id, technicien_id=current_user.id,
                    nom_emprunteur=row.get('Nom', 'Import'), prenom_emprunteur=row.get('Prenom', ''),
                    service_emprunteur=row.get('Service', ''), type_pret='Importé',
                    date_sortie=d_out, statut_dossier='En cours'
                ))
                mat.statut = 'Prêté'
                c_ok += 1
        db.session.commit()
        flash(f'{c_ok} prêts importés.', 'success')
    except Exception as e: flash(f'Erreur import: {str(e)}', 'error')
    return redirect(url_for('prets'))

# --- PRETS ---
@app.route('/prets', methods=['GET', 'POST'])
@login_required
def prets():
    if request.method == 'POST':
        if 'action_pret' in request.form:
            mat = Materiel.query.get(request.form.get('materiel_id'))
            if mat and mat.statut == 'Disponible':
                d_out = datetime.now()
                if request.form.get('custom_date_sortie'):
                    try: d_out = datetime.strptime(request.form.get('custom_date_sortie'), '%Y-%m-%dT%H:%M')
                    except: pass
                d_prev = None
                if request.form.get('date_retour_prevue'):
                    try: d_prev = datetime.strptime(request.form.get('date_retour_prevue'), '%Y-%m-%d')
                    except: pass
                accs = ", ".join(request.form.getlist('accessoires'))
                
                db.session.add(Pret(
                    materiel_id=mat.id, technicien_id=current_user.id,
                    nom_emprunteur=request.form.get('nom'), prenom_emprunteur=request.form.get('prenom'),
                    fonction_emprunteur=request.form.get('fonction'), service_emprunteur=request.form.get('service'),
                    tel_emprunteur=request.form.get('tel'), mail_emprunteur=request.form.get('mail'),
                    type_pret=request.form.get('type_pret'), accessoires=accs,
                    etat_ecran_sortie=request.form.get('etat_ecran'), etat_clavier_sortie=request.form.get('etat_clavier'),
                    etat_coque_sortie=request.form.get('etat_coque'), date_sortie=d_out, date_retour_prevue=d_prev
                ))
                mat.statut = 'Prêté'
                db.session.commit()
                flash('Prêt validé.', 'success')
            else: flash('Matériel non dispo.', 'error')
        elif 'edit_pret' in request.form:
            p = Pret.query.get(request.form.get('pret_id'))
            if p:
                p.nom_emprunteur = request.form.get('nom')
                db.session.commit()
                flash('Mis à jour.', 'success')
    return render_template('prets.html', materiels=Materiel.query.filter_by(statut='Disponible').all(), prets=Pret.query.order_by(Pret.statut_dossier.asc(), Pret.date_sortie.desc()).all())

@app.route('/pret/<int:id>/delete')
@login_required
def delete_pret(id):
    p = Pret.query.get_or_404(id)
    if p.statut_dossier == 'En cours' and p.materiel: p.materiel.statut = 'Disponible'
    db.session.delete(p)
    db.session.commit()
    flash('Supprimé.', 'success')
    return redirect(url_for('prets'))
@app.route('/retour_materiel/<int:pret_id>', methods=['POST'])
@login_required
def valider_retour(pret_id):
    p = Pret.query.get_or_404(pret_id)
    if p.statut_dossier == 'En cours':
        d_ret = datetime.now()
        if request.form.get('custom_date_retour'):
            try: d_ret = datetime.strptime(request.form.get('custom_date_retour'), '%Y-%m-%dT%H:%M')
            except: pass
        p.date_retour_reelle = d_ret
        p.etat_ecran_retour = request.form.get('etat_ecran_retour')
        p.etat_clavier_retour = request.form.get('etat_clavier_retour')
        p.etat_coque_retour = request.form.get('etat_coque_retour')
        p.statut_dossier = 'Terminé'
        if p.materiel: p.materiel.statut = 'Disponible'
        db.session.commit()
        flash('Retour validé.', 'success')
    return redirect(url_for('prets'))

def init_db():
    with app.app_context():
        db.create_all()
        users = [
            {'u': 'admin', 'n': 'Administrateur', 'j': 'Admin'},
            {'u': 'atraore', 'n': 'Assane Traore', 'j': 'Tech Support'},
            {'u': 'emevrel', 'n': 'Edwyn Mevrel', 'j': 'Tech Support'},
            {'u': 'xrichard', 'n': 'Xavier Richard', 'j': 'RSI'},
            {'u': 'mbriois', 'n': 'Marine Briois', 'j': 'DSI'},
            {'u': 'crenault', 'n': 'Christen Renault', 'j': 'Tech Support'}
        ]
        hp = generate_password_hash('bonjour2025!', method='pbkdf2:sha256')
        for u in users:
            if not User.query.filter_by(username=u['u']).first():
                db.session.add(User(username=u['u'], fullname=u['n'], job_title=u['j'], password_hash=hp, force_password_change=True, role='admin' if u['u'] in ['admin','xrichard','mbriois'] else 'technicien'))
        db.session.commit()

if __name__ == '__main__':
    init_db()
    app.run(debug=True, host='0.0.0.0', port=5000)