import streamlit as st
import sqlite3
import hashlib
import secrets
import hmac
import pandas as pd
import io
from pathlib import Path
from datetime import datetime

# =========================================================
# PAGE CONFIGURATION
# =========================================================

st.set_page_config(
    page_title="EduScope",
    page_icon="🎓",
    layout="wide"
)

DB_FILE = Path(__file__).parent / "eduscope.db"
PBKDF2_ITERATIONS = 310000

SECTIONS = [
    "Competitions",
    "Summer Programs",
    "Extracurricular Activities",
    "Resume"
]


# =========================================================
# DATABASE CONNECTION AND SAFE INITIALIZATION
# =========================================================

def connect_db():
    conn = sqlite3.connect(str(DB_FILE), timeout=30)
    conn.row_factory = sqlite3.Row
    return conn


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
        existing_columns = {row["name"] for row in cursor.fetchall()}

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

        cursor.execute("""
            CREATE TABLE IF NOT EXISTS opportunity_files (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                category TEXT NOT NULL,
                filename TEXT NOT NULL,
                file_data BLOB NOT NULL,
                uploaded_by TEXT,
                uploaded_at TEXT
            )
        """)

        conn.commit()
    finally:
        conn.close()


# =========================================================
# PASSWORD SECURITY AND USER FUNCTIONS
# =========================================================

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
    return hmac.compare_digest(entered_hash, stored_hash)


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
            SELECT id, name, email, password_hash, salt, role, is_active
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
    finally:
        conn.close()


def update_user_details(user_id, name, email, new_password=None):
    conn = connect_db()
    try:
        cursor = conn.cursor()

        cursor.execute("""
            SELECT id FROM users
            WHERE LOWER(TRIM(email)) = ? AND id != ?
            LIMIT 1
        """, (email.strip().lower(), user_id))

        if cursor.fetchone():
            return False, "That email address is already used by another account."

        if new_password:
            salt = secrets.token_hex(32)
            password_hash = hash_password(new_password, salt)
            cursor.execute("""
                UPDATE users
                SET name = ?, email = ?, password_hash = ?, salt = ?
                WHERE id = ?
            """, (
                name.strip(),
                email.strip().lower(),
                password_hash,
                salt,
                user_id
            ))
        else:
            cursor.execute("""
                UPDATE users
                SET name = ?, email = ?
                WHERE id = ?
            """, (
                name.strip(),
                email.strip().lower(),
                user_id
            ))

        conn.commit()
        return True, "Login details updated successfully."
    finally:
        conn.close()


# =========================================================
# OPPORTUNITY FILE FUNCTIONS
# =========================================================

def save_uploaded_file(category, uploaded_file, uploaded_by):
    file_bytes = uploaded_file.getvalue()

    conn = connect_db()
    try:
        conn.execute("""
            INSERT INTO opportunity_files
            (category, filename, file_data, uploaded_by, uploaded_at)
            VALUES (?, ?, ?, ?, ?)
        """, (
            category,
            uploaded_file.name,
            sqlite3.Binary(file_bytes),
            uploaded_by,
            datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        ))
        conn.commit()
    finally:
        conn.close()


def get_uploaded_files(category):
    conn = connect_db()
    try:
        cursor = conn.cursor()
        cursor.execute("""
            SELECT id, filename, uploaded_by, uploaded_at
            FROM opportunity_files
            WHERE category = ?
            ORDER BY id DESC
        """, (category,))
        return cursor.fetchall()
    finally:
        conn.close()


def get_file_data(file_id):
    conn = connect_db()
    try:
        cursor = conn.cursor()
        cursor.execute("""
            SELECT filename, file_data
            FROM opportunity_files
            WHERE id = ?
        """, (file_id,))
        return cursor.fetchone()
    finally:
        conn.close()


def delete_uploaded_file(file_id):
    conn = connect_db()
    try:
        conn.execute(
            "DELETE FROM opportunity_files WHERE id = ?",
            (file_id,)
        )
        conn.commit()
    finally:
        conn.close()


def read_workbook(file_name, file_bytes, sheet_name=None):
    if file_name.lower().endswith(".csv"):
        return pd.read_csv(io.BytesIO(file_bytes))

    excel_file = pd.ExcelFile(
        io.BytesIO(file_bytes),
        engine="openpyxl"
    )

    if sheet_name is None:
        return excel_file.sheet_names

    return pd.read_excel(
        io.BytesIO(file_bytes),
        sheet_name=sheet_name,
        engine="openpyxl"
    )


# =========================================================
# LIGHT THEME
# =========================================================

st.markdown("""
<style>

.stApp {
    background: #F4F7FB;
    color: #34495E;
}

[data-testid="stHeader"] {
    background: transparent;
}

h1, h2, h3, h4 {
    color: #354D66 !important;
    font-weight: 650 !important;
}

p, label, li, .stMarkdown,
[data-testid="stWidgetLabel"] {
    color: #40566D !important;
    font-weight: 400 !important;
}

[data-testid="stVerticalBlockBorderWrapper"] {
    background: #FFFFFF !important;
    border: 1px solid #E0E7EF;
    border-radius: 14px;
}

.stTextInput input,
.stTextArea textarea {
    background: #FFFFFF !important;
    color: #34495E !important;
    border: 1px solid #C9D5E2 !important;
}

.stTextInput input::placeholder {
    color: #718096 !important;
}

.stButton > button,
.stFormSubmitButton > button,
.stDownloadButton > button {
    background: #E5EDF5 !important;
    color: #354D66 !important;
    border: 1px solid #C8D5E3 !important;
    border-radius: 9px !important;
    font-weight: 600 !important;
}

.stButton > button:hover,
.stFormSubmitButton > button:hover,
.stDownloadButton > button:hover {
    background: #D9E5F0 !important;
    color: #2F465D !important;
    border-color: #AFC1D3 !important;
}

[data-baseweb="select"] > div {
    background: #FFFFFF !important;
    color: #34495E !important;
    border-color: #C9D5E2 !important;
}

[data-baseweb="popover"],
[role="listbox"],
[role="option"] {
    background: #FFFFFF !important;
    color: #34495E !important;
}

[data-testid="stDataFrame"] {
    background: #FFFFFF;
}

hr {
    border-color: #E0E7EF;
}

/* White and bold text only on green primary buttons */
.stButton > button[kind="primary"],
.stFormSubmitButton > button[kind="primary"],
[data-testid="stBaseButton-primary"] {
    color: #FFFFFF !important;
    font-weight: 700 !important;
}

.stButton > button[kind="primary"] *,
.stFormSubmitButton > button[kind="primary"] *,
[data-testid="stBaseButton-primary"] * {
    color: #FFFFFF !important;
    font-weight: 700 !important;
}

</style>
""", unsafe_allow_html=True)


# =========================================================
# HEADER AND AUTHENTICATION PAGES
# =========================================================

def show_header():
    st.markdown(
        "<h1 style='text-align:center; margin-bottom:0;'>🎓 EduScope</h1>",
        unsafe_allow_html=True
    )
    st.markdown(
        "<p style='text-align:center; color:#718096;'>Student Admission Abroad</p>",
        unsafe_allow_html=True
    )


def first_admin_setup():
    show_header()
    st.subheader("Create Administrator Account")
    st.write("Create the first Admin account to start using EduScope.")

    with st.form("admin_registration_form"):
        name = st.text_input("Full Name", placeholder="Enter your name")
        email = st.text_input("Email Address", placeholder="Enter your email")
        password = st.text_input("Password", type="password")
        confirm_password = st.text_input("Confirm Password", type="password")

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
                st.success("Admin account created successfully. Please log in.")
                st.rerun()
            except sqlite3.IntegrityError:
                st.error("This email already exists. Please use another email.")
            except sqlite3.Error as error:
                st.error(f"Database error: {error}")


def login_page():
    show_header()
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
            return

        try:
            user = get_user(email)

            if user is None:
                st.error("Account not found.")

            elif not user["is_active"]:
                st.error("Your account is inactive. Contact Admin.")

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
                st.error("Incorrect email or password.")

        except sqlite3.Error as error:
            st.error(f"Database error: {error}")


# =========================================================
# OPPORTUNITY SECTIONS
# =========================================================

def opportunity_section(category):

    st.title(category)

    st.caption(
        "Choose a database, worksheet and columns, "
        "then filter and download the records."
    )

    files = get_uploaded_files(category)

    if not files:
        st.info(
            f"No database has been uploaded under {category} yet. "
            "Open Database Management to add one."
        )
        return

    file_options = {
        f'{row["filename"]}  |  Uploaded: {row["uploaded_at"]}  |  ID: {row["id"]}':
        row["id"]
        for row in files
    }

    st.subheader("1. Select Database")

    selected_file_label = st.selectbox(
        "Choose an uploaded workbook",
        list(file_options.keys()),
        key=f"file_select_{category}"
    )

    selected_file_id = file_options[selected_file_label]
    file_record = get_file_data(selected_file_id)

    if file_record is None:
        st.error("The selected file could not be found.")
        return

    filename = file_record["filename"]
    file_bytes = file_record["file_data"]

    try:

        if filename.lower().endswith(".csv"):
            sheet_names = ["CSV Data"]
        else:
            sheet_names = read_workbook(filename, file_bytes)

        st.subheader("2. Select Worksheet")

        selected_sheet = st.selectbox(
            "Choose a worksheet",
            sheet_names,
            key=f"sheet_{category}_{selected_file_id}"
        )

        if filename.lower().endswith(".csv"):
            dataframe = read_workbook(filename, file_bytes)
        else:
            dataframe = read_workbook(
                filename,
                file_bytes,
                selected_sheet
            )

        if dataframe.empty:
            st.warning("This worksheet does not contain any records.")
            return

        dataframe.columns = [
            str(column) for column in dataframe.columns
        ]

        st.subheader("3. Select Columns")

        selected_columns = st.multiselect(
            "Choose the columns you want to download",
            options=list(dataframe.columns),
            default=list(dataframe.columns),
            key=f"columns_{category}_{selected_file_id}_{selected_sheet}"
        )

        if not selected_columns:
            st.warning("Please select at least one column.")
            return

        filtered_df = dataframe.copy()

        st.subheader("4. Search and Filter")

        search_text = st.text_input(
            "Search this worksheet",
            placeholder="Enter a name, keyword or other text...",
            key=f"search_{category}_{selected_file_id}_{selected_sheet}"
        )

        if search_text.strip():

            search_mask = filtered_df.astype(str).apply(
                lambda column: column.str.contains(
                    search_text,
                    case=False,
                    na=False,
                    regex=False
                )
            ).any(axis=1)

            filtered_df = filtered_df[search_mask]

        filter_column = st.selectbox(
            "Optional: Filter by a column value",
            ["No additional filter"] + list(dataframe.columns),
            key=f"value_filter_column_{category}_{selected_file_id}_{selected_sheet}"
        )

        if filter_column != "No additional filter":

            values = (
                dataframe[filter_column]
                .dropna()
                .astype(str)
                .unique()
                .tolist()
            )

            chosen_values = st.multiselect(
                f"Choose {filter_column}",
                values,
                key=f"value_filter_{category}_{selected_file_id}_{selected_sheet}"
            )

            if chosen_values:
                filtered_df = filtered_df[
                    filtered_df[filter_column].astype(str).isin(chosen_values)
                ]

        output_df = filtered_df[selected_columns]

        st.caption(
            f"{len(output_df)} matching record(s) ready to download. "
            "No preview table is displayed."
        )

        st.subheader("5. Download")

        csv_data = output_df.to_csv(
            index=False
        ).encode("utf-8-sig")

        excel_buffer = io.BytesIO()

        with pd.ExcelWriter(
            excel_buffer,
            engine="openpyxl"
        ) as writer:

            output_df.to_excel(
                writer,
                index=False,
                sheet_name="Selected Data"
            )

        excel_data = excel_buffer.getvalue()

        download_col1, download_col2 = st.columns(2)

        with download_col1:

            st.download_button(
                "⬇️ Download Excel",
                data=excel_data,
                file_name=f"{category.replace(' ', '_')}_selected_data.xlsx",
                mime="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
                use_container_width=True
            )

        with download_col2:

            st.download_button(
                "⬇️ Download CSV",
                data=csv_data,
                file_name=f"{category.replace(' ', '_')}_selected_data.csv",
                mime="text/csv",
                use_container_width=True
            )

    except Exception as error:
        st.error(f"Unable to open this database: {error}")


# =========================================================
# CENTRAL DATABASE MANAGEMENT
# =========================================================

def database_management_page():

    st.title("Database Management")

    st.caption(
        "Upload and manage the Excel or CSV databases used in EduScope."
    )

    st.subheader("Upload a Database")

    with st.container(border=True):

        category = st.selectbox(
            "Choose the section",
            SECTIONS,
            key="central_upload_category"
        )

        uploaded_file = st.file_uploader(
            "Choose an Excel workbook (.xlsx) or CSV file",
            type=["xlsx", "csv"],
            key="central_database_upload"
        )

        if uploaded_file is not None:

            st.caption(f"Selected file: {uploaded_file.name}")

            if st.button(
                "＋ Add Database",
                type="primary",
                use_container_width=True
            ):

                try:

                    if uploaded_file.name.lower().endswith(".xlsx"):

                        pd.ExcelFile(
                            io.BytesIO(uploaded_file.getvalue()),
                            engine="openpyxl"
                        )

                    else:

                        pd.read_csv(
                            io.BytesIO(uploaded_file.getvalue())
                        )

                    save_uploaded_file(
                        category,
                        uploaded_file,
                        st.session_state.user_name
                    )

                    st.success(
                        f"Database added to {category} successfully."
                    )

                    st.rerun()

                except Exception as error:
                    st.error(f"Could not read this file: {error}")

    st.subheader("Uploaded Databases")

    all_files = []

    for section in SECTIONS:

        for row in get_uploaded_files(section):
            all_files.append((section, row))

    if not all_files:
        st.info("No databases have been uploaded yet.")
        return

    for section in SECTIONS:

        section_files = get_uploaded_files(section)

        if section_files:

            with st.expander(
                f"📁 {section} · {len(section_files)} file(s)",
                expanded=True
            ):

                for row in section_files:

                    st.markdown(f"**{row['filename']}**")

                    st.caption(
                        f"Uploaded by {row['uploaded_by'] or 'Unknown'} "
                        f"· {row['uploaded_at'] or 'Date unavailable'} "
                        f"· File ID {row['id']}"
                    )

                    st.divider()

    st.subheader("Remove a Database")

    delete_options = {
        f"{section} — {row['filename']} (ID: {row['id']})": row["id"]
        for section, row in all_files
    }

    selected_delete = st.selectbox(
        "Choose a file to delete",
        list(delete_options.keys()),
        key="central_delete_file"
    )

    confirm_delete = st.checkbox(
        "I understand that this will permanently delete the selected uploaded file."
    )

    if st.button(
        "Delete Selected Database",
        disabled=not confirm_delete,
        use_container_width=True
    ):

        delete_uploaded_file(delete_options[selected_delete])

        st.success("Database deleted.")
        st.rerun()


# =========================================================
# LOGIN DETAILS
# =========================================================

def login_details_page():

    st.title("Login Details")

    st.caption(
        "Update the name, email address or password for your account."
    )

    with st.form("update_login_details"):

        name = st.text_input(
            "Full Name",
            value=st.session_state.get("user_name", "")
        )

        email = st.text_input(
            "Email Address",
            value=st.session_state.get("user_email", "")
        )

        st.write(
            "Leave the password fields blank if you do not want to change it."
        )

        new_password = st.text_input(
            "New Password",
            type="password"
        )

        confirm_password = st.text_input(
            "Confirm New Password",
            type="password"
        )

        submitted = st.form_submit_button(
            "Update Login Details",
            use_container_width=True
        )

    if submitted:

        if not name.strip() or not email.strip():
            st.error("Name and email cannot be blank.")

        elif "@" not in email or "." not in email:
            st.error("Please enter a valid email address.")

        elif new_password and len(new_password) < 8:
            st.error("New password must contain at least 8 characters.")

        elif new_password != confirm_password:
            st.error("New passwords do not match.")

        else:

            try:

                success, message = update_user_details(
                    st.session_state.user_id,
                    name,
                    email,
                    new_password if new_password else None
                )

                if success:

                    st.session_state.user_name = name.strip()
                    st.session_state.user_email = email.strip().lower()

                    st.success(message)

                else:
                    st.error(message)

            except sqlite3.Error as error:
                st.error(f"Could not update login details: {error}")


# =========================================================
# INTERACTIVE DASHBOARD
# =========================================================

def dashboard():

    st.markdown("""
    <style>

    .welcome-card {
        background: linear-gradient(110deg, #E8F1FC, #F7FAFE);
        border: 1px solid #D8E4F1;
        border-radius: 16px;
        padding: 20px 22px;
        margin: 8px 0 22px 0;
    }

    .welcome-card h2 {
        margin: 0 0 5px 0;
        color: #294967 !important;
    }

    .welcome-card p {
        margin: 0;
        color: #536B84 !important;
    }

    div.stButton > button[kind="secondary"] {
        min-height: 118px;
        white-space: normal;
        text-align: left;
        background: #FFFFFF !important;
        border: 1px solid #DCE5EF !important;
        border-radius: 14px !important;
        padding: 15px !important;
        box-shadow: 0 2px 7px rgba(44, 69, 96, 0.04);
    }

    div.stButton > button[kind="secondary"]:hover {
        border: 1px solid #91ACCA !important;
        background: #F5F9FE !important;
        transform: translateY(-1px);
    }

    </style>
    """, unsafe_allow_html=True)

    st.markdown(
        "<h1 style='margin-bottom:0;'>🎓 EduScope</h1>",
        unsafe_allow_html=True
    )

    st.caption("Student Admission Abroad")

    st.markdown(
        f"""
        <div class='welcome-card'>
            <h2>Welcome back, {st.session_state.get('user_name', 'Admin')}!</h2>
            <p>Manage student opportunities and databases from one place.</p>
        </div>
        """,
        unsafe_allow_html=True
    )

    pages = [
        ("🏆", "Competitions", "Explore competition databases"),
        ("☀️", "Summer Programs", "Browse summer opportunities"),
        ("📚", "Extracurricular Activities", "Explore student activities"),
        ("📄", "Resume", "Manage student resumes"),
        ("🗂️", "Database Management", "Upload and manage databases"),
        ("⚙️", "Login Details", "Update your account details")
    ]

    if "active_page" not in st.session_state:
        st.session_state.active_page = "Dashboard"

    if st.session_state.active_page == "Dashboard":

        st.subheader("Choose a Section")

        cols = st.columns(3)

        for index, (emoji, page, description) in enumerate(pages):

            with cols[index % 3]:

                with st.container(border=True):

                    st.markdown(
                        f"""
                        <div style='font-size:30px; margin-bottom:4px'>
                            {emoji}
                        </div>
                        """,
                        unsafe_allow_html=True
                    )

                    st.markdown(f"**{page}**")

                    st.caption(description)

                    if st.button(
                        "Open Section →",
                        key=f"open_{page}",
                        use_container_width=True
                    ):

                        st.session_state.active_page = page
                        st.rerun()

    else:

        top_left, top_right = st.columns([4, 1])

        with top_left:
            st.markdown(f"### {st.session_state.active_page}")

        with top_right:

            if st.button(
                "← Dashboard",
                use_container_width=True
            ):

                st.session_state.active_page = "Dashboard"
                st.rerun()

        selected_page = st.session_state.active_page

        if selected_page in SECTIONS:
            opportunity_section(selected_page)

        elif selected_page == "Database Management":
            database_management_page()

        elif selected_page == "Login Details":
            login_details_page()

    st.divider()

    left, right = st.columns([4, 1])

    with left:

        st.caption(
            f"Signed in as {st.session_state.get('user_role', 'User')}"
        )

    with right:

        if st.button(
            "Logout",
            use_container_width=True
        ):

            for key in [
                "logged_in",
                "user_id",
                "user_name",
                "user_email",
                "user_role",
                "active_page"
            ]:

                st.session_state.pop(key, None)

            st.rerun()


# =========================================================
# MAIN APPLICATION
# =========================================================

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
            "The app did not intentionally delete your existing database. "
            "Please share this error before making further changes."
        )

    except Exception as error:

        st.error("Application error.")
        st.code(str(error))


if __name__ == "__main__":
    main()
