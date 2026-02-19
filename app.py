from flask import Flask, request, session, redirect, url_for, render_template
import sqlite3
import bcrypt
from encryption import encrypt_data, decrypt_data
from audit import log_action
from digital_signature import sign_data, verify_signature

app = Flask(__name__)
app.secret_key = "supersecretkey123"


# ---------------- DATABASE HELPER ----------------
def get_db_connection():
    conn = sqlite3.connect("database.db")
    conn.row_factory = sqlite3.Row
    return conn


# ---------------- HOME ----------------
@app.route("/")
def home():
    return render_template("home.html")


# ---------------- REGISTER ----------------
@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        username = request.form["username"]
        password = request.form["password"]
        role = request.form["role"]

        hashed = bcrypt.hashpw(password.encode(), bcrypt.gensalt())

        conn = get_db_connection()
        try:
            conn.execute(
                "INSERT INTO users (username,password,role) VALUES (?,?,?)",
                (username, hashed, role)
            )
            conn.commit()
        except sqlite3.IntegrityError:
            conn.close()
            return "Username already exists"

        conn.close()
        return redirect(url_for("login"))

    return render_template("register.html")


# ---------------- LOGIN ----------------
@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        username = request.form["username"]
        password = request.form["password"]

        conn = get_db_connection()
        user = conn.execute(
            "SELECT password, role FROM users WHERE username=?",
            (username,)
        ).fetchone()
        conn.close()

        if user and bcrypt.checkpw(password.encode(), user["password"]):
            session["username"] = username
            session["role"] = user["role"]
            return redirect(url_for("dashboard"))
        else:
            return "Invalid Credentials"

    return render_template("login.html")


# ---------------- DASHBOARD ----------------
@app.route("/dashboard")
def dashboard():
    if "username" not in session:
        return redirect(url_for("login"))

    conn = get_db_connection()
    total_patients = conn.execute(
        "SELECT COUNT(*) FROM patients"
    ).fetchone()[0]
    conn.close()

    return render_template(
        "dashboard.html",
        user=session["username"],
        role=session["role"],
        total_patients=total_patients
    )


# ---------------- LOGOUT ----------------
@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("login"))


# ---------------- ADD PATIENT ----------------
@app.route("/add_patient", methods=["GET", "POST"])
def add_patient():

    if "username" not in session:
        return redirect(url_for("login"))

    if session["role"] != "doctor":
        return "Access Denied - Only Doctor Allowed"

    if request.method == "POST":
        name = request.form["name"]
        age = request.form["age"]
        diagnosis_plain = request.form["diagnosis"]
        prescription_plain = request.form["prescription"]

        diagnosis = encrypt_data(diagnosis_plain)
        prescription = encrypt_data(prescription_plain)

        record_data = name + age + diagnosis_plain + prescription_plain
        signature = sign_data(record_data)

        conn = get_db_connection()
        conn.execute("""
            INSERT INTO patients
            (name, age, diagnosis, prescription, last_modified_by, signature)
            VALUES (?, ?, ?, ?, ?, ?)
        """, (name, age, diagnosis, prescription,
              session["username"], signature))
        conn.commit()
        conn.close()

        log_action(session["username"], "Added Patient")

        return redirect(url_for("patients"))

    return render_template("add_patient.html")


# ---------------- LIST PATIENTS ----------------
@app.route("/patients")
def patients():

    if "username" not in session:
        return redirect(url_for("login"))

    conn = get_db_connection()
    patients = conn.execute(
        "SELECT id, name, age FROM patients"
    ).fetchall()
    conn.close()

    return render_template(
        "patients.html",
        patients=patients,
        role=session["role"]
    )


# ---------------- VIEW PATIENT ----------------
@app.route("/view_patient/<int:id>")
def view_patient(id):

    if "username" not in session:
        return redirect(url_for("login"))

    conn = get_db_connection()
    patient = conn.execute(
        "SELECT * FROM patients WHERE id=?",
        (id,)
    ).fetchone()
    conn.close()

    if not patient:
        return "Patient Not Found"

    diagnosis = decrypt_data(patient["diagnosis"])
    prescription = decrypt_data(patient["prescription"])

    record_data = (
        patient["name"] +
        str(patient["age"]) +
        diagnosis +
        prescription
    )

    valid = verify_signature(record_data, patient["signature"])

    log_action(session["username"], f"Viewed Patient {id}")

    return render_template(
        "view_patient.html",
        patient=patient,
        diagnosis=diagnosis,
        prescription=prescription,
        valid=valid
    )


# ---------------- UPDATE PATIENT ----------------
@app.route("/update_patient/<int:id>", methods=["GET", "POST"])
def update_patient(id):

    if "username" not in session:
        return redirect(url_for("login"))

    if session["role"] != "doctor":
        return "Access Denied - Only Doctor Allowed"

    conn = get_db_connection()

    if request.method == "POST":
        name = request.form["name"]
        age = request.form["age"]
        diagnosis_plain = request.form["diagnosis"]
        prescription_plain = request.form["prescription"]

        diagnosis = encrypt_data(diagnosis_plain)
        prescription = encrypt_data(prescription_plain)

        record_data = name + age + diagnosis_plain + prescription_plain
        signature = sign_data(record_data)

        conn.execute("""
            UPDATE patients
            SET name=?, age=?, diagnosis=?, prescription=?,
                last_modified_by=?, signature=?
            WHERE id=?
        """, (name, age, diagnosis, prescription,
              session["username"], signature, id))

        conn.commit()
        conn.close()

        log_action(session["username"], f"Updated Patient {id}")

        return redirect(url_for("patients"))

    patient = conn.execute(
        "SELECT * FROM patients WHERE id=?",
        (id,)
    ).fetchone()
    conn.close()

    diagnosis = decrypt_data(patient["diagnosis"])
    prescription = decrypt_data(patient["prescription"])

    return render_template(
        "update_patient.html",
        patient=patient,
        diagnosis=diagnosis,
        prescription=prescription
    )


# ---------------- AUDIT LOG VIEWER ----------------
@app.route("/audit_logs")
def audit_logs():

    if "username" not in session:
        return redirect(url_for("login"))

    try:
        with open("audit_log.txt", "r") as f:
            logs = f.readlines()
    except FileNotFoundError:
        logs = ["No logs available yet."]

    return render_template("audit_logs.html", logs=logs)


if __name__ == "__main__":
    app.run(debug=True)
