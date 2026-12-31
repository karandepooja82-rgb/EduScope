
import streamlit as st
import sqlite3
import hashlib
import secrets
import hmac
import re
from pathlib import Path
from contextlib import closing

# =====================================================
# 1. APPLICATION CONFIGURATION
# =====================================================

st.set_page_config(
    page_title="EduScope | Student Opportunity Platform",
    page_icon="🎓",
    layout="centered",
    initial_sidebar_state="collapsed"
)

DB_FILE = Path(__file__).parent / "eduscope.db"

PBKDF2_ITERATIONS = 310000


# =====================================================
# 2. DATABASE CONNECTION
# =====================================================

def connect_db():
    """Create a connection to the SQLite database."""

    conn = sqlite3.connect(
        str(DB_FILE),
        timeout=20
    )

    conn.row_factory = sqlite3.Row
    return conn


def initialize_database():
    """Create the users table if it does not exist."""

    with closing(connect_db()) as conn:

        conn.execute("""
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL,
                email TEXT UNIQUE NOT NULL,
                password_hash TEXT NOT NULL,
                salt TEXT NOT NULL,
                role TEXT NOT NULL DEFAULT 'Counsellor',
                is_active INTEGER NOT NULL DEFAULT 1,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
        """)

        conn.commit()

        # Check that the database has the required columns.
        cursor = conn.execute("PRAGMA table_info(users)")
        existing_columns = {
            row["name"] for row in cursor.fetchall()
        }

        required_columns = {
            "id",
            "name",
            "email",
            "password_hash",
            "salt",
            "role",
            "is_active",
            "created_at"
        }

        missing_columns = required_columns - existing_columns

        if missing_columns:
            raise RuntimeError(
                "The existing users table is missing required columns: "
                + ", ".join(sorted(missing_columns))
                + ". The database has not been reset or deleted."
            )


# =====================================================
# 3. PASSWORD SECURITY
# =====================================================

def hash_password(password, salt):

    password_bytes = hashlib.pbkdf2_hmac(
        "sha256",
        password.encode("utf-8"),
        salt.encode("utf-8"),
        PBKDF2_ITERATIONS
    )

    return password_bytes.hex()


def verify_password(password, stored_hash, salt):

    entered_hash = hash_password(password, salt)

    return hmac.compare_digest(
        entered_hash,
        stored_hash
    )


# =====================================================
# 4. DATABASE USER FUNCTIONS
# =====================================================

def get_admin_count():

    with closing(connect_db()) as conn:

        result = conn.execute("""
            SELECT COUNT(*)
            FROM users
            WHERE role = 'Admin'
        """).fetchone()

        return result[0]


def create_admin(name, email, password):

    salt = secrets.token_hex(32)

    password_hash = hash_password(
        password,
        salt
    )

    with closing(connect_db()) as conn:

        conn.execute("""
            INSERT INTO users (
                name,
                email,
                password_hash,
                salt,
                role,
                is_active
            )
            VALUES (?, ?, ?, ?, 'Admin', 1)
        """, (
            name.strip(),
            email.strip().lower(),
            password_hash,
            salt
        ))

        conn.commit()


def get_user(email):

    with closing(connect_db()) as conn:

        user = conn.execute("""
            SELECT
                id,
                name,
                email,
                password_hash,
                salt,
                role,
                is_active
            FROM users
            WHERE email = ?
        """, (
            email.strip().lower(),
        )).fetchone()

        return user


# =====================================================
# 5. EMAIL VALIDATION
# =====================================================

def valid_email(email):

    pattern = r"^[^@\s]+@[^@\s]+\.[^@\s]+$"

    return re.match(pattern, email.strip()) is not None


# =====================================================
# 6. LIGHT THEME CSS
# =====================================================

st.markdown("""
<style>

/* Main application background */

.stApp {
    background: #F1F7FD;
    color: #30465D;
}

/* Main content */

.block-container {
    max-width: 760px;
    padding-top: 2rem;
    padding-bottom: 3rem;
}

/* General text */

.stApp p,
.stApp label,
.stApp li,
.stApp span,
.stApp div[data-testid="stMarkdownContainer"] {
    color: #344B63;
}

/* Headings */

.stApp h1,
.stApp h2,
.stApp h3 {
    color: #315E85 !important;
    font-weight: 700 !important;
}

/* Captions */

[data-testid="stCaptionContainer"] {
    color: #536B82 !important;
}

/* Input fields */

.stTextInput input {
    background-color: #FFFFFF !important;
    color: #263D53 !important;
    border: 1px solid #A7BED3 !important;
    border-radius: 10px !important;
    min-height: 46px !important;
}

/* Input placeholders */

.stTextInput input::placeholder {
    color: #657C92 !important;
    opacity: 1 !important;
}

/* Input labels */

.stTextInput label {
    color: #304B65 !important;
    font-weight: 600 !important;
}

/* Main buttons */

.stButton button,
.stFormSubmitButton button {

    background-color: #D6E9FA !important;
    color: #214D75 !important;

    border: 1px solid #A2C2DF !important;
    border-radius: 10px !important;

    font-weight: 700 !important;
    min-height: 46px !important;

    transition: 0.2s ease;
}

/* Button hover */

.stButton button:hover,
.stFormSubmitButton button:hover {

    background-color: #BEDCF5 !important;
    color: #183F63 !important;

    border-color: #83ADD1 !important;
}

/* Login card */

.login-card {

    background-color: #FFFFFF;

    border: 1px solid #D6E2EE;
    border-radius: 20px;

    padding: 28px;

    box-shadow:
        0 6px 25px rgba(76, 112, 148, 0.09);
}

/* Divider */

.stApp hr {
    border-color: #D6E2ED;
}

/* Alerts */

[data-testid="stAlert"] {
    border-radius: 10px;
}

/* Form */

[data-testid="stForm"] {
    border: none;
    padding: 0;
}

/* Mobile responsiveness */

@media (max-width: 640px) {

    .block-container {
        padding: 1rem 1rem 2rem 1rem;
    }

    .login-card {
        padding: 20px;
    }

}

</style>
""", unsafe_allow_html=True)


# =====================================================
# 7. SESSION STATE
# =====================================================

if "logged_in" not in st.session_state:
    st.session_state.logged_in = False

if "user_id" not in st.session_state:
    st.session_state.user_id = None

if "user_name" not in st.session_state:
    st.session_state.user_name = ""

if "user_email" not in st.session_state:
    st.session_state.user_email = ""

if "user_role" not in st.session_state:
    st.session_state.user_role = ""


def logout():

    st.session_state.logged_in = False
    st.session_state.user_id = None
    st.session_state.user_name = ""
    st.session_state.user_email = ""
    st.session_state.user_role = ""

    st.rerun()


# =====================================================
# 8. APPLICATION HEADER
# =====================================================

def application_header():

    st.markdown("""
    <div style="text-align:center; padding:15px 0 25px 0;">

        <div style="font-size:58px;">🎓</div>

        <h1 style="
            color:#315E85;
            font-size:38px;
            margin-bottom:5px;
        ">
            EduScope
        </h1>

        <p style="
            color:#536F89;
            font-size:13px;
            font-weight:600;
            letter-spacing:2px;
        ">
            STUDENT OPPORTUNITY PLATFORM
        </p>

    </div>
    """, unsafe_allow_html=True)


# =====================================================
# 9. FIRST ADMIN REGISTRATION
# =====================================================

def first_admin_setup():

    application_header()

    st.markdown('<div class="login-card">', unsafe_allow_html=True)

    st.markdown("## Create Your Admin Account")

    st.caption(
        "Welcome to EduScope. Set up your first administrator account."
    )

    st.info(
        "This registration is available only until the first Admin "
        "account has been created."
    )

    with st.form("first_admin_form"):

        name = st.text_input(
            "Full Name",
            placeholder="Enter your name"
        )

        email = st.text_input(
            "Email Address",
            placeholder="Enter your email"
        )

        password = st.text_input(
            "Create Password",
            type="password",
            placeholder="Minimum 8 characters"
        )

        confirm_password = st.text_input(
            "Confirm Password",
            type="password",
            placeholder="Enter your password again"
        )

        submitted = st.form_submit_button(
            "Create Admin Account",
            use_container_width=True
        )

        if submitted:

            if not name.strip() or not email.strip():
                st.warning("Please complete all required fields.")

            elif not valid_email(email):
                st.warning("Please enter a valid email address.")

            elif len(password) < 8:
                st.warning(
                    "Password must contain at least 8 characters."
                )

            elif password != confirm_password:
                st.error("Passwords do not match.")

            else:

                try:

                    create_admin(
                        name,
                        email,
                        password
                    )

                    st.success(
                        "Your Admin account has been created successfully!"
                    )

                    st.session_state.setup_success = True
                    st.rerun()

                except sqlite3.IntegrityError:
                    st.error("This email address is already registered.")

                except Exception as error:
                    st.error(
                        "Unable to create the Admin account. "
                        "Please check the application logs."
                    )
                    print("Admin creation error:", repr(error))

    st.markdown('</div>', unsafe_allow_html=True)


# =====================================================
# 10. LOGIN PAGE
# =====================================================

def login_page():

    application_header()

    st.markdown('<div class="login-card">', unsafe_allow_html=True)

    st.markdown("## Welcome Back!")

    st.caption(
        "Log in to access the EduScope student opportunity platform."
    )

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
                st.warning(
                    "Please enter your email address and password."
                )

            else:

                try:

                    user = get_user(email)

                    if user is None:

                        st.error(
                            "Incorrect email address or password."
                        )

                    elif not user["is_active"]:

                        st.error(
                            "Your account is disabled. "
                            "Please contact your Admin."
                        )

                    elif verify_password(
                        password,
                        user["password_hash"],
                        user["salt"]
                    ):

                        st.session_state.logged_in = True
                        st.session_state.user_id = user["id"]
                        st.session_state.user_name = user["name"]
                        st.session_state.user_email = user["email"]
                        st.session_state.user_role = user["role"]

                        st.rerun()

                    else:

                        st.error(
                            "Incorrect email address or password."
                        )

                except sqlite3.Error as error:

                    st.error(
                        "Unable to access the login database. "
                        "Please contact the administrator."
                    )

                    print("Login database error:", repr(error))

                except Exception as error:

                    st.error(
                        "An unexpected login error occurred."
                    )

                    print("Login error:", repr(error))

    st.divider()

    st.caption(
        "Don't have an account? Contact your Admin."
    )

    st.markdown('</div>', unsafe_allow_html=True)


# =====================================================
# 11. DASHBOARD PLACEHOLDER
# =====================================================

def dashboard():

    st.markdown("""
    <div style="padding:10px 0;">
        <h1>🎓 EduScope</h1>
        <p style="color:#536F89;">
            Student Opportunity Platform
        </p>
    </div>
    """, unsafe_allow_html=True)

    st.divider()

    st.success(
        f"Welcome, {st.session_state.user_name}!"
    )

    st.markdown("### Account Information")

    col1, col2 = st.columns(2)

    with col1:
        st.markdown("**Name**")
        st.write(st.session_state.user_name)

    with col2:
        st.markdown("**Role**")
        st.write(st.session_state.user_role)

    st.markdown("**Email Address**")
    st.write(st.session_state.user_email)

    st.divider()

    st.info(
        "Your EduScope dashboard and opportunity databases "
        "will be added in the upcoming development sessions."
    )

    if st.button(
        "Logout",
        use_container_width=True
    ):
        logout()


# =====================================================
# 12. MAIN APPLICATION
# =====================================================

def main():

    try:

        initialize_database()

        admin_count = get_admin_count()

        if st.session_state.get("setup_success", False):

            st.session_state.setup_success = False
            login_page()

        elif admin_count == 0 and not st.session_state.logged_in:

            first_admin_setup()

        elif not st.session_state.logged_in:

            login_page()

        else:

            # Recheck the account against the database on every rerun.
            with closing(connect_db()) as conn:

                current_user = conn.execute("""
                    SELECT id, name, email, role, is_active
                    FROM users
                    WHERE id = ?
                """, (
                    st.session_state.user_id,
                )).fetchone()

            if (
                current_user is None
                or not current_user["is_active"]
            ):

                logout()

            else:

                # Refresh role and name from the database.
                st.session_state.user_name = current_user["name"]
                st.session_state.user_email = current_user["email"]
                st.session_state.user_role = current_user["role"]

                dashboard()

    except sqlite3.Error as error:

        st.error(
            "EduScope could not access its database. "
            "Please check the application logs."
        )

        print("Database error:", repr(error))

    except Exception as error:

        st.error(
            "EduScope encountered an application error."
        )

        print("Application error:", repr(error))


# =====================================================
# 13. RUN APPLICATION
# =====================================================

if __name__ == "__main__":
    main()

