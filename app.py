
import streamlit as st
import sqlite3
import hashlib
import secrets
import hmac
from pathlib import Path

# =====================================================
# PAGE CONFIGURATION
# =====================================================

st.set_page_config(
    page_title="EduScope | Login",
    page_icon="🎓",
    layout="centered"
)

DB_FILE = Path(__file__).parent / "eduscope.db"
PBKDF2_ITERATIONS = 310000


# =====================================================
# DATABASE CONNECTION
# =====================================================

def connect_db():
    conn = sqlite3.connect(str(DB_FILE), timeout=30)
    conn.row_factory = sqlite3.Row
    return conn


# =====================================================
# SAFE DATABASE INITIALIZATION AND MIGRATION
# =====================================================

def initialize_database():

    conn = connect_db()

    try:
        cursor = conn.cursor()

        cursor.execute("""
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT,
                email TEXT,
                password_hash TEXT,
                salt TEXT,
                role TEXT,
                is_active INTEGER DEFAULT 1,
                created_at TEXT DEFAULT CURRENT_TIMESTAMP
            )
        """)

        cursor.execute("PRAGMA table_info(users)")
        existing_columns = {
            row["name"] for row in cursor.fetchall()
        }

        required_columns = {
            "id": "INTEGER",
            "name": "TEXT",
            "email": "TEXT",
            "password_hash": "TEXT",
            "salt": "TEXT",
            "role": "TEXT",
            "is_active": "INTEGER DEFAULT 1",
            "created_at": "TEXT"
        }

        for column, column_type in required_columns.items():

            if column not in existing_columns:
                cursor.execute(
                    f"ALTER TABLE users ADD COLUMN {column} {column_type}"
                )

        conn.commit()

    finally:
        conn.close()


# =====================================================
# PASSWORD SECURITY
# =====================================================

def hash_password(password, salt):

    return hashlib.pbkdf2_hmac(
        "sha256",
        password.encode("utf-8"),
        salt.encode("utf-8"),
        PBKDF2_ITERATIONS
    ).hex()


def verify_password(password, stored_hash, salt):

    if not stored_hash or not salt:
        return False

    entered_hash = hash_password(password, salt)

    return hmac.compare_digest(
        entered_hash,
        stored_hash
    )


# =====================================================
# USER FUNCTIONS
# =====================================================

def get_admin_count():

    conn = connect_db()

    try:
        cursor = conn.cursor()

        cursor.execute("""
            SELECT COUNT(*)
            FROM users
            WHERE LOWER(TRIM(COALESCE(role, ''))) = 'admin'
            AND COALESCE(password_hash, '') != ''
            AND COALESCE(salt, '') != ''
        """)

        return cursor.fetchone()[0]

    finally:
        conn.close()


def get_user(email):

    conn = connect_db()

    try:
        cursor = conn.cursor()

        cursor.execute("""
            SELECT id, name, email, password_hash,
                   salt, role, is_active
            FROM users
            WHERE LOWER(TRIM(email)) = ?
            LIMIT 1
        """, (email.strip().lower(),))

        return cursor.fetchone()

    finally:
        conn.close()


def create_admin(name, email, password):

    salt = secrets.token_hex(32)
    password_hash = hash_password(password, salt)

    conn = connect_db()

    try:
        cursor = conn.cursor()

        cursor.execute("""
            INSERT INTO users
            (name, email, password_hash, salt, role, is_active)
            VALUES (?, ?, ?, ?, ?, ?)
        """, (
            name.strip(),
            email.strip().lower(),
            password_hash,
            salt,
            "Admin",
            1
        ))

        conn.commit()
        return True

    finally:
        conn.close()


# =====================================================
# LIGHT THEME CSS
# =====================================================

st.markdown("""
<style>

/* Main background */
.stApp {
    background: #F3F7FD !important;
    color: #183B5B !important;
}

/* Header */
[data-testid="stHeader"] {
    background: transparent !important;
}

/* Headings */
h1, h2, h3, h4 {
    color: #183B5B !important;
    font-weight: 800 !important;
}

/* Normal text */
p, label, li, .stMarkdown,
[data-testid="stWidgetLabel"] {
    color: #263F59 !important;
    font-weight: 700 !important;
}

/* White cards */
[data-testid="stVerticalBlockBorderWrapper"] {
    background: #FFFFFF !important;
    border: 1px solid #C5D7EA !important;
    border-radius: 18px !important;
    padding: 22px;
    box-shadow: 0 4px 18px rgba(80, 110, 150, 0.07);
}

/* Input fields */
.stTextInput input {
    background: #FFFFFF !important;
    color: #183B5B !important;
    border: 1.5px solid #8CAAC9 !important;
    border-radius: 9px !important;
    font-weight: 700 !important;
}

.stTextInput input::placeholder {
    color: #526A82 !important;
    opacity: 1 !important;
}

/* Buttons */
.stButton > button,
.stFormSubmitButton > button {
    background: #C8DDF7 !important;
    color: #173B5C !important;
    border: 1.5px solid #8EAFD3 !important;
    border-radius: 10px !important;
    font-weight: 800 !important;
    min-height: 42px;
}

.stButton > button:hover,
.stFormSubmitButton > button:hover {
    background: #B4D0F2 !important;
    color: #102F4D !important;
}

/* =================================================
   FIX WELCOME AND INFORMATION MESSAGE BACKGROUNDS
   ================================================= */

/* Main alert container */
[data-testid="stAlert"],
[data-testid="stAlert"] > div,
[data-testid="stAlert"] [role="alert"],
[data-baseweb="notification"] {
    background: #F1F4F8 !important;
    background-color: #F1F4F8 !important;
    background-image: none !important;
    color: #354052 !important;
    border: 1px solid #DCE4ED !important;
    border-radius: 10px !important;
    box-shadow: none !important;
}

/* All text inside messages */
[data-testid="stAlert"] *,
[data-testid="stAlert"] p,
[data-testid="stAlert"] span,
[data-testid="stAlert"] div,
[data-testid="stAlert"] strong,
[data-baseweb="notification"] * {
    color: #354052 !important;
    -webkit-text-fill-color: #354052 !important;
    font-weight: 600 !important;
}

/* Message icons */
[data-testid="stAlert"] svg,
[data-baseweb="notification"] svg {
    color: #718BA8 !important;
}

/* Divider */
hr {
    border-color: #D5E1EF !important;
}

</style>
""", unsafe_allow_html=True)


# =====================================================
# BRAND HEADER
# =====================================================

def show_header():

    st.markdown(
        "<h1 style='text-align:center;'>🎓 EduScope</h1>",
        unsafe_allow_html=True
    )

    st.markdown(
        "<p style='text-align:center;color:#71849A;'>"
        "Student Opportunity Platform"
        "</p>",
        unsafe_allow_html=True
    )

    st.write("")


# =====================================================
# FIRST ADMIN REGISTRATION
# =====================================================

def first_admin_setup():

    show_header()

    with st.container(border=True):

        st.subheader("Create Administrator Account")

        st.write(
            "Welcome to EduScope. Create the first Admin account "
            "to start using the platform."
        )

        with st.form("admin_registration_form"):

            name = st.text_input(
                "Full Name",
                placeholder="Enter your name"
            )

            email = st.text_input(
                "Email Address",
                placeholder="Enter your email"
            )

            password = st.text_input(
                "Password",
                type="password",
                placeholder="Create a password"
            )

            confirm_password = st.text_input(
                "Confirm Password",
                type="password",
                placeholder="Re-enter your password"
            )

            submitted = st.form_submit_button(
                "Create Admin Account",
                use_container_width=True
            )

            if submitted:

                if not name.strip() or not email.strip():
                    st.error("Please enter your name and email.")

                elif "@" not in email or "." not in email:
                    st.error("Please enter a valid email address.")

                elif len(password) < 8:
                    st.error("Password must contain at least 8 characters.")

                elif password != confirm_password:
                    st.error("Passwords do not match.")

                else:
                    try:
                        create_admin(name, email, password)

                        st.success(
                            "Admin account created successfully!"
                        )

                        st.session_state.admin_created = True
                        st.rerun()

                    except sqlite3.IntegrityError:
                        st.error(
                            "This email already exists in the database. "
                            "Please use another email address."
                        )

                    except sqlite3.Error as error:
                        st.error("Database error: " + str(error))


# =====================================================
# LOGIN PAGE
# =====================================================

def login_page():

    show_header()

    with st.container(border=True):

        st.subheader("Welcome Back")

        st.write("Please log in to continue.")

        with st.form("login_form"):

            email = st.text_input(
                "Email Address",
                placeholder="Enter your registered email"
            )

            password = st.text_input(
                "Password",
                type="password",
                placeholder="Enter your password"
            )

            submitted = st.form_submit_button(
                "Login",
                use_container_width=True
            )

            if submitted:

                if not email.strip() or not password:
                    st.error("Please enter your email and password.")

                else:

                    try:
                        user = get_user(email)

                        if user is None:
                            st.error("Account not found.")

                        elif not user["is_active"]:
                            st.error(
                                "Your account is inactive. Contact Admin."
                            )

                        elif verify_password(
                            password,
                            user["password_hash"],
                            user["salt"]
                        ):

                            st.session_state.logged_in = True
                            st.session_state.user_id = user["id"]
                            st.session_state.user_name = user["name"]
                            st.session_state.user_role = user["role"]

                            st.rerun()

                        else:
                            st.error("Incorrect email or password.")

                    except sqlite3.Error as error:
                        st.error("Database error: " + str(error))


# =====================================================
# DASHBOARD PLACEHOLDER
# =====================================================

def dashboard():

    show_header()

    st.success(
        f"Welcome, {st.session_state.user_name}!"
    )

    st.subheader("Dashboard")

    st.write(
        f"Logged in as: **{st.session_state.user_role}**"
    )

    st.info(
        "Your EduScope login is working. "
        "The dashboard features will be added in the next sessions."
    )

    if st.button("Logout", use_container_width=True):

        for key in [
            "logged_in",
            "user_id",
            "user_name",
            "user_role"
        ]:
            st.session_state.pop(key, None)

        st.rerun()


# =====================================================
# MAIN APPLICATION
# =====================================================

def main():

    try:
        initialize_database()

        if st.session_state.get("logged_in", False):
            dashboard()

        elif get_admin_count() == 0:
            first_admin_setup()

        else:
            login_page()

    except sqlite3.Error as error:

        st.error("Unable to connect to the database.")

        st.code(str(error))

        st.warning(
            "Your existing database has not been intentionally deleted. "
            "Please share this error before making further changes."
        )

    except Exception as error:

        st.error("Application error.")

        st.code(str(error))


if __name__ == "__main__":
    main()
