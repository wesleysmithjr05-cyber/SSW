import os
from datetime import datetime, timezone
from functools import wraps

from flask import Flask, render_template, redirect, url_for, flash, abort
from flask_sqlalchemy import SQLAlchemy
from flask_login import (
    LoginManager, UserMixin, login_user,
    login_required, logout_user, current_user
)
from flask_wtf import FlaskForm
from wtforms import StringField, PasswordField, SelectField, TextAreaField
from wtforms.validators import DataRequired, Length
from flask_wtf.csrf import CSRFProtect
from werkzeug.security import generate_password_hash, check_password_hash
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
from cryptography.fernet import Fernet, InvalidToken
from email.message import EmailMessage
import smtplib


# ==========================================
# 1. CONFIGURAÇÃO DA APLICAÇÃO
# ==========================================

app = Flask(__name__)

app.config["SECRET_KEY"] = os.environ.get("FLASK_SECRET_KEY", "")

app.config["SQLALCHEMY_DATABASE_URI"] = os.environ.get(
    "DATABASE_URL",
    "sqlite:///family_vault.db"
)

app.config["SQLALCHEMY_TRACK_MODIFICATIONS"] = False

app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"

app.config["SESSION_COOKIE_SECURE"] = (
    os.environ.get("COOKIE_SECURE", "0") == "1"
)

if not app.config["SECRET_KEY"]:
    raise RuntimeError(
        "Configure FLASK_SECRET_KEY antes de iniciar a aplicação."
    )

db = SQLAlchemy(app)

login_manager = LoginManager(app)
login_manager.login_view = "login"

csrf = CSRFProtect(app)

limiter = Limiter(
    get_remote_address,
    app=app,
    default_limits=["200 per day", "50 per hour"]
)


# ==========================================
# 2. SISTEMA DE ENCRIPTAÇÃO
# ==========================================

def get_fernet():
    key = os.environ.get("VAULT_ENCRYPTION_KEY", "")

    if not key:
        raise RuntimeError(
            "Configure VAULT_ENCRYPTION_KEY. "
            "Gere uma chave Fernet e guarde-a fora da base de dados."
        )

    return Fernet(key.encode())


# ==========================================
# 3. MODELO DOS UTILIZADORES
# ==========================================

class User(UserMixin, db.Model):

    id = db.Column(db.Integer, primary_key=True)

    full_name = db.Column(
        db.String(120),
        nullable=False
    )

    email = db.Column(
        db.String(180),
        unique=True,
        nullable=False
    )

    password_hash = db.Column(
        db.String(255),
        nullable=False
    )

    role = db.Column(
        db.String(20),
        default="member",
        nullable=False
    )

    created_at = db.Column(
        db.DateTime,
        default=lambda: datetime.now(timezone.utc)
    )

    def set_password(self, password):
        self.password_hash = generate_password_hash(password)

    def check_password(self, password):
        return check_password_hash(self.password_hash, password)


# ==========================================
# 4. MODELO DAS CONTAS
# ==========================================

class AccountRecord(db.Model):

    id = db.Column(db.Integer, primary_key=True)

    created_by = db.Column(
        db.Integer,
        db.ForeignKey("user.id"),
        nullable=False
    )

    holder_name = db.Column(
        db.String(120),
        nullable=False
    )

    provider = db.Column(
        db.String(60),
        nullable=False
    )

    account_type = db.Column(
        db.String(20),
        nullable=False
    )

    account_reference = db.Column(
        db.String(120),
        nullable=False
    )

    label = db.Column(
        db.String(100),
        nullable=True
    )

    created_at = db.Column(
        db.DateTime,
        default=lambda: datetime.now(timezone.utc)
    )

    creator = db.relationship(
        "User",
        backref="records"
    )

    @property
    def masked_reference(self):
        value = self.account_reference

        return ("•" * max(0, len(value) - 4)) + value[-4:]


# ==========================================
# 5. MODELO DAS NOTAS PRIVADAS
# ==========================================

class SecureNote(db.Model):

    id = db.Column(db.Integer, primary_key=True)

    created_by = db.Column(
        db.Integer,
        db.ForeignKey("user.id"),
        nullable=False
    )

    title = db.Column(
        db.String(100),
        nullable=False
    )

    encrypted_content = db.Column(
        db.LargeBinary,
        nullable=False
    )

    created_at = db.Column(
        db.DateTime,
        default=lambda: datetime.now(timezone.utc)
    )

    creator = db.relationship(
        "User",
        backref="secure_notes"
    )

    def reveal(self):
        try:
            return get_fernet().decrypt(
                self.encrypted_content
            ).decode("utf-8")

        except (InvalidToken, UnicodeDecodeError):
            return "[Não foi possível desencriptar esta nota]"


# ==========================================
# 6. HISTÓRICO DE ACTIVIDADES
# ==========================================

class AuditLog(db.Model):

    id = db.Column(db.Integer, primary_key=True)

    user_id = db.Column(
        db.Integer,
        db.ForeignKey("user.id"),
        nullable=False
    )

    action = db.Column(
        db.String(100),
        nullable=False
    )

    created_at = db.Column(
        db.DateTime,
        default=lambda: datetime.now(timezone.utc)
    )


# ==========================================
# 7. CARREGAMENTO DO UTILIZADOR
# ==========================================

@login_manager.user_loader
def load_user(user_id):
    return db.session.get(User, int(user_id))


# ==========================================
# 8. CONTROLO DE ADMINISTRADOR
# ==========================================

def admin_required(fn):

    @wraps(fn)
    @login_required
    def wrapper(*args, **kwargs):

        if current_user.role != "admin":
            abort(403)

        return fn(*args, **kwargs)

    return wrapper


# ==========================================
# 9. REGISTO DE ACTIVIDADES
# ==========================================

def log_action(action):

    db.session.add(
        AuditLog(
            user_id=current_user.id,
            action=action
        )
    )

    db.session.commit()


# ==========================================
# 10. ENVIO DE RECIBO POR E-MAIL
# ==========================================

def send_receipt(record):

    host = os.environ.get("SMTP_HOST")
    recipient = os.environ.get("NOTIFICATION_EMAIL")

    if not host or not recipient:
        return False

    msg = EmailMessage()

    msg["Subject"] = "Novo registo no cofre familiar"

    msg["From"] = os.environ.get(
        "SMTP_FROM",
        recipient
    )

    msg["To"] = recipient

    msg.set_content(
        f"Foi criado um registo no cofre familiar.\n\n"

        f"Titular: {record.holder_name}\n"

        f"Instituição: {record.provider}\n"

        f"Tipo: {record.account_type}\n"

        f"Número da conta: {record.account_reference}\n"

        f"PIN: {record.label or 'Não indicada'}\n"

        f"Data: {record.created_at.isoformat()}\n\n"

    )

    port = int(os.environ.get("SMTP_PORT", "587"))

    with smtplib.SMTP(host, port, timeout=15) as server:

        server.starttls()

        server.login(
            os.environ["SMTP_USER"],
            os.environ["SMTP_PASSWORD"]
        )

        server.send_message(msg)

    return True


# ==========================================
# 11. FORMULÁRIO DE LOGIN
# ==========================================

class LoginForm(FlaskForm):

    email = StringField(
        "E-mail",
        validators=[
            DataRequired(),
            Length(max=180)
        ]
    )

    password = PasswordField(
        "Palavra-passe",
        validators=[DataRequired()]
    )


# ==========================================
# 12. FORMULÁRIO DE REGISTO
# ==========================================

class RegisterForm(FlaskForm):

    full_name = StringField(
        "Nome completo",
        validators=[
            DataRequired(),
            Length(max=120)
        ]
    )

    email = StringField(
        "E-mail",
        validators=[
            DataRequired(),
            Length(max=180)
        ]
    )

    password = PasswordField(
        "Palavra-passe (mínimo 12 caracteres)",
        validators=[
            DataRequired(),
            Length(min=12, max=128)
        ]
    )

    invite_code = PasswordField(
        "Código de convite",
        validators=[DataRequired()]
    )


# ==========================================
# 13. FORMULÁRIO DE CONTAS
# ==========================================

class RecordForm(FlaskForm):

    holder_name = StringField(
        "Titular",
        validators=[
            DataRequired(),
            Length(max=120)
        ]
    )

    provider = SelectField(
        "Instituição",
        choices=[
            ("BCI", "BCI"),
            ("Millennium BIM", "Millennium BIM"),
            ("Moza Banco", "Moza Banco"),
            ("M-Pesa", "M-Pesa"),
            ("e-Mola", "e-Mola"),
            ("Outra", "Outra")
        ],
        validators=[DataRequired()]
    )

    account_type = SelectField(
        "Tipo",
        choices=[
            ("Banco", "Conta bancária"),
            ("Carteira móvel", "Carteira móvel")
        ]
    )

    account_reference = StringField(
        "Número da conta ou telefone",
        validators=[
            DataRequired(),
            Length(max=120)
        ]
    )

    label = StringField(
        "Descrição (opcional)",
        validators=[Length(max=100)]
    )


# ==========================================
# 14. FORMULÁRIO DE NOTAS PRIVADAS
# ==========================================

class NoteForm(FlaskForm):

    title = StringField(
        "Título",
        validators=[
            DataRequired(),
            Length(max=100)
        ]
    )

    content = TextAreaField(
        "Nota privada (não introduza PINs bancários, "
        "palavras-passe bancárias ou OTPs)",
        validators=[
            DataRequired(),
            Length(max=5000)
        ]
    )


# ==========================================
# 15. PÁGINA INICIAL
# ==========================================

@app.route("/")
def index():

    if current_user.is_authenticated:
        return redirect(url_for("dashboard"))

    return redirect(url_for("login"))


# ==========================================
# 16. REGISTO DE UTILIZADORES
# ==========================================

@app.route("/register", methods=["GET", "POST"])
@limiter.limit("5 per hour")
def register():

    form = RegisterForm()

    if form.validate_on_submit():

        invite_code = os.environ.get(
            "FAMILY_INVITE_CODE",
            "CHANGE-ME"
        )

        if form.invite_code.data != invite_code:

            flash(
                "Código de convite inválido.",
                "error"
            )

        elif User.query.filter_by(
            email=form.email.data.lower().strip()
        ).first():

            flash(
                "Este e-mail já está registado.",
                "error"
            )

        else:

            user = User(
                full_name=form.full_name.data.strip(),
                email=form.email.data.lower().strip()
            )

            user.set_password(form.password.data)

            if User.query.count() == 0:
                user.role = "admin"

            db.session.add(user)
            db.session.commit()

            flash(
                "Conta criada. Já pode iniciar sessão.",
                "success"
            )

            return redirect(url_for("login"))

    return render_template(
        "register.html",
        form=form
    )


# ==========================================
# 17. LOGIN
# ==========================================

@app.route("/login", methods=["GET", "POST"])
@limiter.limit("10 per minute")
def login():

    form = LoginForm()

    if form.validate_on_submit():

        user = User.query.filter_by(
            email=form.email.data.lower().strip()
        ).first()

        if user and user.check_password(form.password.data):

            login_user(user)

            log_action("iniciou sessão")

            return redirect(url_for("dashboard"))

        flash(
            "E-mail ou palavra-passe incorretos.",
            "error"
        )

    return render_template(
        "login.html",
        form=form
    )


# ==========================================
# 18. LOGOUT
# ==========================================

@app.route("/logout")
@login_required
def logout():

    log_action("terminou sessão")

    logout_user()

    return redirect(url_for("login"))


# ==========================================
# 19. PAINEL PRINCIPAL
# ==========================================

@app.route("/dashboard")
@login_required
def dashboard():

    records = AccountRecord.query.order_by(
        AccountRecord.created_at.desc()
    ).all()

    notes = SecureNote.query.filter_by(
        created_by=current_user.id
    ).order_by(
        SecureNote.created_at.desc()
    ).all()

    return render_template(
        "dashboard.html",
        records=records,
        notes=notes
    )


# ==========================================
# 20. ADICIONAR NOVA CONTA
# ==========================================

@app.route("/records/new", methods=["GET", "POST"])
@login_required
def new_record():

    form = RecordForm()

    if form.validate_on_submit():

        record = AccountRecord(

            created_by=current_user.id,

            holder_name=form.holder_name.data.strip(),

            provider=form.provider.data,

            account_type=form.account_type.data,

            account_reference=form.account_reference.data.strip(),

            label=(form.label.data or "").strip()
        )

        db.session.add(record)
        db.session.commit()

        log_action("adicionou registo de conta")

        try:

            sent = send_receipt(record)

        except Exception:

            app.logger.exception(
                "Falha ao enviar notificação de e-mail"
            )

            flash(
                "Registo guardado, mas não foi possível enviar o e-mail.",
                "warning"
            )

        else:

            if sent:

                flash(
                    "Registo guardado e recibo enviado por e-mail.",
                    "success"
                )

            else:

                flash(
                    "Registo guardado, mas o envio de e-mail não está configurado.",
                    "warning"
                )

        return redirect(url_for("dashboard"))

    return render_template(
        "record_form.html",
        form=form
    )


# ==========================================
# 21. CRIAR NOTA PRIVADA
# ==========================================

@app.route("/notes/new", methods=["GET", "POST"])
@login_required
def new_note():

    form = NoteForm()

    if form.validate_on_submit():

        encrypted = get_fernet().encrypt(
            form.content.data.encode("utf-8")
        )

        note = SecureNote(

            created_by=current_user.id,

            title=form.title.data.strip(),

            encrypted_content=encrypted
        )

        db.session.add(note)
        db.session.commit()

        log_action("criou nota privada encriptada")

        flash(
            "Nota encriptada e guardada. "
            "Não use este campo para PINs ou credenciais bancárias.",
            "success"
        )

        return redirect(url_for("dashboard"))

    return render_template(
        "note_form.html",
        form=form
    )


# ==========================================
# 22. VISUALIZAR NOTA PRIVADA
# ==========================================

@app.route("/notes/<int:note_id>")
@login_required
def view_note(note_id):

    note = SecureNote.query.filter_by(
        id=note_id,
        created_by=current_user.id
    ).first_or_404()

    log_action("consultou nota privada")

    return render_template(
        "view_note.html",
        note=note,
        content=note.reveal()
    )


# ==========================================
# 23. HISTÓRICO DE ACTIVIDADES
# ==========================================

@app.route("/history")
@login_required
def history():

    logs = AuditLog.query.order_by(
        AuditLog.created_at.desc()
    ).limit(300).all()

    users = {
        user.id: user
        for user in User.query.all()
    }

    return render_template(
        "history.html",
        logs=logs,
        users=users
    )


# ==========================================
# 24. INICIALIZAR BASE DE DADOS
# ==========================================

@app.cli.command("init-db")
def init_db():

    db.create_all()

    print("Base de dados criada.")


# ==========================================
# 25. GERAR CHAVE DE ENCRIPTAÇÃO
# ==========================================

@app.cli.command("make-encryption-key")
def make_encryption_key():

    print(Fernet.generate_key().decode())


# ==========================================
# 26. EXECUTAR A APLICAÇÃO
# ==========================================

if __name__ == "__main__":

    with app.app_context():
        db.create_all()

    app.run(
        host="127.0.0.1",
        port=5000,
        debug=False
    )
