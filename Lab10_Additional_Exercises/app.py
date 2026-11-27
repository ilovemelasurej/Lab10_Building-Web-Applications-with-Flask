import os
import mimetypes
from werkzeug.utils import secure_filename
from werkzeug.security import generate_password_hash, check_password_hash
from flask import Flask, render_template, redirect, url_for, request, flash
from flask_login import LoginManager, login_user, login_required, logout_user, current_user

from forms import RegisterForm, LoginForm, ProfileForm
from models import db, User, Student

app = Flask(__name__, instance_relative_config=True)

app.config['SECRET_KEY'] = 'my-secret-key'
app.config['SQLALCHEMY_DATABASE_URI'] = 'sqlite:///' + os.path.join(app.instance_path, 'app.db')
app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False
app.config['UPLOAD_FOLDER'] = os.path.join(app.static_folder, 'uploads')
app.config['MAX_CONTENT_LENGTH'] = 2 * 1024 * 1024  # 2 MB

ALLOWED_EXTENSIONS = {'jpg', 'jpeg', 'png'}
ALLOWED_MIME_TYPES = {'image/jpeg', 'image/png'}

db.init_app(app)

login_manager = LoginManager(app)
login_manager.login_view = 'login'


@login_manager.user_loader
def load_user(user_id):
    return User.query.get(int(user_id))


def allowed_file(filename):
    return '.' in filename and filename.rsplit('.', 1)[1].lower() in ALLOWED_EXTENSIONS


def is_valid_image(file_storage):
    if not file_storage or not file_storage.filename:
        return False
    if not allowed_file(file_storage.filename):
        return False

    guessed_mime, _ = mimetypes.guess_type(file_storage.filename)
    header_mime = (file_storage.mimetype or '').lower()

    if header_mime not in ALLOWED_MIME_TYPES:
        return False
    if guessed_mime and guessed_mime not in ALLOWED_MIME_TYPES:
        return False

    stream = file_storage.stream
    pos = stream.tell()
    header = stream.read(8)
    stream.seek(pos)

    is_jpeg = header.startswith(b'\xff\xd8')
    is_png = header.startswith(b'\x89PNG\r\n\x1a\n')
    return is_jpeg or is_png


@app.route('/')
def home():
    return render_template('home.html')


@app.route('/about')
def about():
    return render_template('about.html')


@app.route('/contact')
def contact():
    return render_template('contact.html')


@app.route('/register', methods=['GET', 'POST'])
def register():
    form = RegisterForm()
    if form.validate_on_submit():
        email = form.email.data.strip().lower()
        role = form.role.data if form.role.data in ('admin', 'viewer') else 'viewer'

        existing_user = User.query.filter_by(email=email).first()
        if existing_user:
            flash('Email already registered.')
            return redirect(url_for('register'))

        hashed_pw = generate_password_hash(form.password.data)
        user = User(
            email=email,
            password=hashed_pw,
            role=role,
            display_name=email.split('@')[0]
        )
        db.session.add(user)
        db.session.commit()
        flash(f'Registration successful as {role}. Please log in.')
        return redirect(url_for('login'))
    return render_template('register.html', form=form)


@app.route('/login', methods=['GET', 'POST'])
def login():
    form = LoginForm()
    if form.validate_on_submit():
        email = form.email.data.strip().lower()
        user = User.query.filter_by(email=email).first()
        if user and check_password_hash(user.password, form.password.data):
            login_user(user)
            flash(f'Logged in successfully as {user.role}.')
            return redirect(url_for('students'))
        flash('Invalid email or password.')
    return render_template('login.html', form=form)


@app.route('/logout')
@login_required
def logout():
    logout_user()
    flash('You have been logged out.')
    return redirect(url_for('home'))


@app.route('/students')
@login_required
def students():
    student_list = Student.query.order_by(Student.full_name).all()
    return render_template('students.html', students=student_list)


@app.route('/add-student', methods=['POST'])
@login_required
def add_student():
    if current_user.role != 'admin':
        flash('Permission denied: Only admin users can add student records.')
        return redirect(url_for('students'))

    name = request.form.get('name', '').strip()
    email = request.form.get('email', '').strip().lower()
    if not name or not email:
        flash('Full name and email are required.')
        return redirect(url_for('students'))

    if Student.query.filter_by(email=email).first():
        flash('Student email already exists.')
        return redirect(url_for('students'))

    student = Student(full_name=name, email=email)
    db.session.add(student)
    db.session.commit()
    flash('Student added successfully.')
    return redirect(url_for('students'))


@app.route('/delete-student/<int:id>', methods=['GET', 'POST'])
@login_required
def delete_student(id):
    if current_user.role != 'admin':
        flash('Permission denied: Only admin users can delete student records.')
        return redirect(url_for('students'))

    student = Student.query.get_or_404(id)
    db.session.delete(student)
    db.session.commit()
    flash('Student deleted successfully.')
    return redirect(url_for('students'))


@app.route('/profile', methods=['GET', 'POST'])
@login_required
def profile():
    user = User.query.get_or_404(current_user.id)
    form = ProfileForm(obj=user)

    if form.validate_on_submit():
        user.display_name = (form.display_name.data or '').strip() or user.email.split('@')[0]

        file = form.profile_pic.data
        if file and file.filename:
            if not is_valid_image(file):
                flash('Invalid image file. Only .jpg, .jpeg, and .png images are allowed.')
                return redirect(url_for('profile'))

            os.makedirs(app.config['UPLOAD_FOLDER'], exist_ok=True)
            safe_name = secure_filename(file.filename)
            stored_filename = f'user_{user.id}_{safe_name}'
            save_path = os.path.join(app.config['UPLOAD_FOLDER'], stored_filename)
            file.save(save_path)
            user.image_filename = stored_filename

        db.session.commit()
        flash('Profile updated successfully.')
        return redirect(url_for('profile'))

    return render_template('profile.html', form=form, user=user)


if __name__ == '__main__':
    os.makedirs(app.instance_path, exist_ok=True)
    os.makedirs(app.config['UPLOAD_FOLDER'], exist_ok=True)
    with app.app_context():
        db.create_all()
    app.run(debug=True)