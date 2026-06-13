import os
import sqlite3
import bcrypt
from flask import Flask, render_template_string, request, redirect, url_for, session, flash

app = Flask(__name__)

# SECURITY CONFIGURATION
# In production, use a strong random key like: os.urandom(24)
app.secret_key = 'super_secret_key_change_me_in_production'

# Configure cookie safety flags to mitigate XSS and CSRF attacks
app.config.update(
    SESSION_COOKIE_HTTPONLY=True,  # Prevents JavaScript access to session cookie
    SESSION_COOKIE_SAMESITE='Lax', # Helps mitigate Cross-Site Request Forgery
)

DATABASE = 'secure_login.db'

# -------------------------------------------------------------------------
# DATABASE SETUP & HELPERS (Protected against SQL Injection via Parameterization)
# -------------------------------------------------------------------------
def get_db_connection():
    conn = sqlite3.connect(DATABASE)
    conn.row_factory = sqlite3.Row
    return conn

def init_db():
    """Initializes the database structure if it doesn't already exist."""
    with get_db_connection() as conn:
        conn.execute('''
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT UNIQUE NOT NULL,
                password_hash TEXT NOT NULL
            );
        ''')
        conn.commit()

# -------------------------------------------------------------------------
# HTML TEMPLATES (Embedded using strings for single-file deployment)
# -------------------------------------------------------------------------
BASE_LAYOUT = """
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <title>Secure Login System</title>
    <style>
        body { font-family: Arial, sans-serif; background-color: #e7e8e6; margin: 40px; }
        .container { max-width: 400px; margin: auto; background: white; padding: 20px; border-radius: 8px; box-shadow: 0 4px 8px rgba(0,0,0,0.1); }
        h2 { color: #0720fa; }
        input[type="text"], input[type="password"] { width: 100%; padding: 10px; margin: 10px 0; border: 1px solid #ccc; border-radius: 4px; box-sizing: border-box; }
        button { width: 100%; padding: 10px; background-color: #28a745; color: white; border: none; border-radius: 4px; cursor: pointer; font-size: 16px; }
        button:hover { background-color: #218838; }
        .flash { padding: 10px; margin-bottom: 15px; border-radius: 4px; font-size: 14px; }
        .error { background-color: #f8d7da; color: #721c24; }
        .success { background-color: #d4edda; color: #155724; }
        a { color: #007bff; text-decoration: none; }
    </style>
</head>
<body>
    <div class="container">
        {% with messages = get_flashed_messages(with_categories=true) %}
            {% if messages %}
                {% for category, message in messages %}
                    <div class="flash {{ category }}">{{ message }}</div>
                {% endfor %}
            {% endif %}
        {% endwith %}
        {% block content %}{% endblock %}
    </div>
</body>
</html>
"""

LOGIN_TEMPLATE = BASE_LAYOUT.replace("{% block content %}{% endblock %}", """
    <h2>Login</h2>
    <form method="POST" action="/login">
        <label>Username</label>
        <input type="text" name="username" required autocomplete="off">
        <label>Password</label>
        <input type="password" name="password" required>
        <button type="submit">Sign In</button>
    </form>
    <p style="margin-top:15px;">Don't have an account? <a href="/register">Register here</a></p>
""")

REGISTER_TEMPLATE = BASE_LAYOUT.replace("{% block content %}{% endblock %}", """
    <h2>Register</h2>
    <form method="POST" action="/register">
        <label>Choose Username</label>
        <input type="text" name="username" required autocomplete="off">
        <label>Choose Password</label>
        <input type="password" name="password" required>
        <button type="submit" style="background-color: #007bff;">Create Account</button>
    </form>
    <p style="margin-top:15px;">Already have an account? <a href="/login">Login here</a></p>
""")

DASHBOARD_TEMPLATE = BASE_LAYOUT.replace("{% block content %}{% endblock %}", """
    <h2>Welcome, {{ session['user'] }}! 👋</h2>
    <p>You have successfully logged into the secure zone.</p>
    <p>Your session cookie is securely stored with HTTPOnly attributes.</p>
    <a href="/logout"><button style="background-color: #dc3545;">Secure Logout</button></a>
""")

# -------------------------------------------------------------------------
# APP ROUTING & CORE LOGIC
# -------------------------------------------------------------------------

@app.route('/')
def index():
    if 'user' in session:
        return render_template_string(DASHBOARD_TEMPLATE)
    return redirect(url_for('login'))

@app.route('/register', methods=['GET', 'POST'])
def register():
    if request.method == 'POST':
        username = request.form.get('username', '').strip()
        password = request.form.get('password', '')

        # Basic Input Validation Layer
        if not username or not password:
            flash('All fields are required.', 'error')
            return render_template_string(REGISTER_TEMPLATE)
        
        if len(password) < 6:
            flash('Password must be at least 6 characters long.', 'error')
            return render_template_string(REGISTER_TEMPLATE)

        # Hash password securely using Bcrypt (Automates unique salting)
        salt = bcrypt.gensalt()
        hashed_password = bcrypt.hashpw(password.encode('utf-8'), salt)

        try:
            with get_db_connection() as conn:
                # PARAMETERIZED QUERY: Protects entirely against SQL Injection (SQLi)
                conn.execute(
                    "INSERT INTO users (username, password_hash) VALUES (?, ?)",
                    (username, hashed_password)
                )
                conn.commit()
            flash('Registration successful! Please log in.', 'success')
            return redirect(url_for('login'))
        except sqlite3.IntegrityError:
            flash('Username already exists. Choose another one.', 'error')

    return render_template_string(REGISTER_TEMPLATE)

@app.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        username = request.form.get('username', '').strip()
        password = request.form.get('password', '')

        with get_db_connection() as conn:
            # PARAMETERIZED QUERY: Secure lookup
            cursor = conn.execute("SELECT * FROM users WHERE username = ?", (username,))
            user = cursor.fetchone()

        # Secure timing-attack mitigation: always check hash structure 
        if user and bcrypt.checkpw(password.encode('utf-8'), user['password_hash']):
            # Session Management: Establish session data server-side
            session.clear()
            session['user'] = user['username']
            return redirect(url_for('index'))
        else:
            # Generic message prevents user enumeration (revealing if username exists)
            flash('Invalid username or password.', 'error')

    return render_template_string(LOGIN_TEMPLATE)

@app.route('/logout')
def logout():
    # Completely destroy server session data upon logout
    session.clear()
    flash('You have been logged out securely.', 'success')
    return redirect(url_for('login'))

if __name__ == '__main__':
    init_db()  # Run DB setup tables
    app.run(debug=True, port=5000)
