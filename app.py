import csv
import io
import os
from datetime import date, datetime
from functools import wraps
from typing import Any

from flask import (
    Flask,
    Response,
    flash,
    redirect,
    render_template,
    request,
    session,
    url_for,
)
from werkzeug.security import check_password_hash, generate_password_hash

from database import get_connection

app = Flask(__name__)
app.secret_key = os.environ.get("SECRET_KEY", "ait-attendance-tracker-dev-key")

BRANCHES = ["CSE", "Electrical", "Civil", "ME(Auto)", "ME(Production)"]
YEARS = ["1 Year", "2 Year", "3 Year"]


@app.context_processor
def inject_globals():
    """Expose shared navigation constants and current year to all templates."""
    return {
        "branches": BRANCHES,
        "years": YEARS,
        "current_year": date.today().year,
    }


def ensure_admins_table(cursor, conn):
    """Create the admins table if missing and seed a default admin account."""
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS admins (
            id INT AUTO_INCREMENT PRIMARY KEY,
            username VARCHAR(100) NOT NULL UNIQUE,
            email VARCHAR(150) NOT NULL UNIQUE,
            password_hash VARCHAR(255) NOT NULL,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
    """)
    cursor.execute("SELECT COUNT(*) AS total FROM admins")
    row = cursor.fetchone()
    if row is None:
        total = 0
    elif isinstance(row, dict):
        total = int(row.get("total") or 0)
    else:
        total = int(row[0] or 0)
    if total == 0:
        default_hash = generate_password_hash("admin123")
        cursor.execute(
            "INSERT INTO admins (username, email, password_hash) VALUES (%s, %s, %s)",
            ("admin", "admin@ait.edu", default_hash),
        )
    conn.commit()


def login_required(view):
    """Redirect unauthenticated users to the admin login page."""
    @wraps(view)
    def wrapped(*args, **kwargs):
        if "admin_id" not in session:
            flash("Please log in as Admin to access this page.", "info")
            return redirect(url_for("login", next=request.full_path.rstrip("?")))
        return view(*args, **kwargs)
    return wrapped


def safe_next_url(target):
    """Allow redirects only to local relative paths."""
    if target and target.startswith("/") and not target.startswith("//"):
        return target
    return url_for("attendance_records")


def parse_valid_date(raw_date):
    """Return a valid YYYY-MM-DD date string, falling back to today."""
    if raw_date:
        try:
            return datetime.strptime(raw_date, "%Y-%m-%d").date().isoformat()
        except ValueError:
            pass
    return date.today().isoformat()


def dict_cursor(conn) -> Any:
    """Return a dictionary cursor typed as Any for clean static analysis."""
    return conn.cursor(dictionary=True)


def build_student_filters(branch, year, alias="s"):
    """Build parameterized SQL WHERE conditions for branch and year."""
    clauses = []
    params = []
    if branch and branch in BRANCHES:
        clauses.append(f"{alias}.branch = %s")
        params.append(branch)
    if year and year in YEARS:
        clauses.append(f"{alias}.year = %s")
        params.append(year)
    return clauses, params


@app.route("/")
def home():
    return render_template("index.html")


@app.route("/admin")
def admin():
    return render_template("admin.html")


# =================================Admin Auth==========================================
@app.route("/login", methods=["GET", "POST"])
def login():
    if "admin_id" in session:
        return redirect(url_for("attendance_records"))

    next_url = request.args.get("next") or request.form.get("next") or ""

    if request.method == "POST":
        identifier = request.form.get("username", "").strip()
        password = request.form.get("password", "")

        if not identifier or not password:
            flash("Username/email and password are required.", "error")
            return render_template("login.html", next_url=next_url, username=identifier)

        conn = None
        cursor = None
        try:
            conn = get_connection()
            cursor = dict_cursor(conn)
            ensure_admins_table(cursor, conn)

            cursor.execute(
                "SELECT * FROM admins WHERE username = %s OR email = %s",
                (identifier, identifier),
            )
            admin_user = cursor.fetchone()

            if admin_user and check_password_hash(admin_user["password_hash"], password):
                session["admin_id"] = admin_user["id"]
                session["admin_user"] = admin_user["username"]
                session["admin_email"] = admin_user["email"]
                flash(f"Welcome back, {admin_user['username']}!", "success")
                return redirect(safe_next_url(next_url))

            flash("Invalid username/email or password.", "error")
            return render_template("login.html", next_url=next_url, username=identifier)

        except Exception as e:
            flash(f"Database Error: {e}", "error")
            return render_template("login.html", next_url=next_url, username=identifier)

        finally:
            if cursor:
                cursor.close()
            if conn:
                conn.close()

    return render_template("login.html", next_url=next_url, username="")


@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        email = request.form.get("email", "").strip()
        password = request.form.get("password", "")
        confirm_password = request.form.get("confirm_password", "")

        if not username or not email or not password:
            flash("All fields are required.", "error")
            return render_template("register.html", username=username, email=email)

        if len(password) < 6:
            flash("Password must be at least 6 characters.", "error")
            return render_template("register.html", username=username, email=email)

        if password != confirm_password:
            flash("Passwords do not match.", "error")
            return render_template("register.html", username=username, email=email)

        conn = None
        cursor = None
        try:
            conn = get_connection()
            cursor = dict_cursor(conn)
            ensure_admins_table(cursor, conn)

            cursor.execute(
                "SELECT id FROM admins WHERE username = %s OR email = %s",
                (username, email),
            )
            if cursor.fetchone():
                flash("Username or email is already registered.", "error")
                return render_template("register.html", username=username, email=email)

            cursor.execute(
                "INSERT INTO admins (username, email, password_hash) VALUES (%s, %s, %s)",
                (username, email, generate_password_hash(password)),
            )
            conn.commit()
            flash("Admin account created! You can now log in.", "success")
            return redirect(url_for("login"))

        except Exception as e:
            if conn:
                conn.rollback()
            flash(f"Database Error: {e}", "error")
            return render_template("register.html", username=username, email=email)

        finally:
            if cursor:
                cursor.close()
            if conn:
                conn.close()

    return render_template("register.html", username="", email="")


@app.route("/logout")
def logout():
    session.clear()
    flash("You have been logged out.", "info")
    return redirect(url_for("home"))


# =================================Add Student==========================================
@app.route("/add", methods=["GET", "POST"])
@login_required
def add_student():
    if request.method == "POST":
        name = request.form.get("name", "").strip()
        branch = request.form.get("branch", "").strip()
        year = request.form.get("year", "").strip()
        student_id = request.form.get("student_id", "").strip()
        mobile = request.form.get("mobile", "").strip()
        father_name = request.form.get("father_name", "").strip()
        email = request.form.get("email", "").strip()

        if not name or not branch or not year or not student_id:
            flash("Name, Branch, Year, and Student ID are required.", "error")
            return render_template("add.html", form_data=request.form)

        conn = None
        cursor = None
        try:
            conn = get_connection()
            cursor = conn.cursor()

            query = """
                INSERT INTO students
                (name, branch, year, student_id,
                 mobile, father_name, email)
                VALUES (%s, %s, %s, %s, %s, %s, %s)
            """
            values = (
                name, branch, year, student_id,
                mobile, father_name, email,
            )

            cursor.execute(query, values)
            conn.commit()

            flash(f"Student '{name}' added successfully!", "success")
            return redirect(url_for("students"))

        except Exception as e:
            if conn:
                conn.rollback()
            flash(f"Database Error: {e}", "error")
            return render_template("add.html", form_data=request.form)

        finally:
            if cursor:
                cursor.close()
            if conn:
                conn.close()

    return render_template("add.html", form_data={})


# =================================View Students====================================
@app.route("/students")
@login_required
def students():
    selected_branch = request.args.get("branch", "").strip()
    selected_year = request.args.get("year", "").strip()
    clauses, params = build_student_filters(selected_branch, selected_year, alias="students")

    conn = None
    cursor = None
    try:
        conn = get_connection()
        cursor = dict_cursor(conn)

        sql = "SELECT * FROM students"
        if clauses:
            sql += " WHERE " + " AND ".join(clauses)
        sql += " ORDER BY name"

        cursor.execute(sql, tuple(params))
        data = cursor.fetchall()

        return render_template(
            "student.html",
            students=data,
            selected_branch=selected_branch,
            selected_year=selected_year,
        )

    except Exception as e:
        flash(f"Database Error: {e}", "error")
        return render_template(
            "student.html",
            students=[],
            selected_branch=selected_branch,
            selected_year=selected_year,
        )

    finally:
        if cursor:
            cursor.close()
        if conn:
            conn.close()


@app.route("/edit/<int:id>", methods=["GET", "POST"])
@login_required
def edit_student(id):
    conn = None
    cursor = None
    try:
        conn = get_connection()
        cursor = dict_cursor(conn)

        if request.method == "POST":
            name = request.form.get("name", "").strip()
            branch = request.form.get("branch", "").strip()
            year = request.form.get("year", "").strip()
            student_id = request.form.get("student_id", "").strip()
            mobile = request.form.get("mobile", "").strip()
            father_name = request.form.get("father_name", "").strip()
            email = request.form.get("email", "").strip()

            cursor.execute("""
                UPDATE students
                SET name=%s, branch=%s, year=%s,
                    student_id=%s, mobile=%s,
                    father_name=%s, email=%s
                WHERE id=%s
            """, (name, branch, year, student_id,
                  mobile, father_name, email, id))

            conn.commit()
            flash(f"Updated '{name}' successfully!", "success")
            return redirect(url_for("students"))

        cursor.execute("SELECT * FROM students WHERE id=%s", (id,))
        student = cursor.fetchone()

        if not student:
            flash("Student not found.", "error")
            return redirect(url_for("students"))

        return render_template("edit.html", student=student)

    except Exception as e:
        if conn:
            conn.rollback()
        flash(f"Database Error: {e}", "error")
        return redirect(url_for("students"))

    finally:
        if cursor:
            cursor.close()
        if conn:
            conn.close()


# ================Delete Student===============================
@app.route("/delete/<int:id>", methods=["POST"])
@login_required
def delete_student(id):
    conn = None
    cursor = None
    try:
        conn = get_connection()
        cursor = conn.cursor()

        cursor.execute("DELETE FROM students WHERE id=%s", (id,))
        conn.commit()

        flash("Student deleted successfully.", "success")
        return redirect(url_for("students"))

    except Exception as e:
        if conn:
            conn.rollback()
        flash(f"Database Error: {e}", "error")
        return redirect(url_for("students"))

    finally:
        if cursor:
            cursor.close()
        if conn:
            conn.close()


# =================abs/pre========================
@app.route("/attendance", methods=["GET", "POST"])
@login_required
def attendance():
    conn = None
    cursor = None
    selected_date = parse_valid_date(
        request.form.get("attendance_date") if request.method == "POST" else request.args.get("date")
    )
    selected_branch = (
        request.form.get("branch", "") if request.method == "POST" else request.args.get("branch", "")
    ).strip()
    selected_year = (
        request.form.get("year", "") if request.method == "POST" else request.args.get("year", "")
    ).strip()

    try:
        conn = get_connection()
        cursor = dict_cursor(conn)

        message = ""

        if request.method == "POST":
            saved_count = 0
            for key, value in request.form.items():
                if key.startswith("status_") and value in ["Present", "Absent"]:
                    try:
                        student_pk = int(key.replace("status_", ""))
                    except ValueError:
                        continue
                    cursor.execute("""
                        INSERT INTO attendance
                        (student_id, attendance_date, status)
                        VALUES (%s, %s, %s)
                        ON DUPLICATE KEY UPDATE
                        status = VALUES(status)
                    """, (student_pk, selected_date, value))
                    saved_count += 1

            conn.commit()
            message = f"Attendance saved for {saved_count} student(s) on {selected_date}!"
            flash(message, "success")

        clauses, filter_params = build_student_filters(selected_branch, selected_year, alias="s")
        sql = """
            SELECT s.*, a.status
            FROM students s
            LEFT JOIN attendance a
                ON s.id = a.student_id
                AND a.attendance_date = %s
        """
        params = [selected_date] + filter_params
        if clauses:
            sql += " WHERE " + " AND ".join(clauses)
        sql += " ORDER BY s.name"

        cursor.execute(sql, tuple(params))
        data = cursor.fetchall()

        return render_template(
            "attendance.html",
            students=data,
            attendance_date=selected_date,
            selected_branch=selected_branch,
            selected_year=selected_year,
            message=message,
        )

    except Exception as e:
        if conn:
            conn.rollback()
        flash(f"Database Error: {e}", "error")
        return render_template(
            "attendance.html",
            students=[],
            attendance_date=selected_date,
            selected_branch=selected_branch,
            selected_year=selected_year,
            message="",
        )

    finally:
        if cursor:
            cursor.close()
        if conn:
            conn.close()


# =============record view================
@app.route("/attendance-records")
@login_required
def attendance_records():
    selected_date = parse_valid_date(request.args.get("date"))
    selected_branch = request.args.get("branch", "").strip()
    selected_year = request.args.get("year", "").strip()

    clauses, filter_params = build_student_filters(selected_branch, selected_year, alias="s")

    conn = None
    cursor = None
    try:
        conn = get_connection()
        cursor = dict_cursor(conn)

        records_sql = """
            SELECT s.name, s.student_id, s.branch, s.year,
                   a.attendance_date, a.status
            FROM attendance a
            JOIN students s ON s.id = a.student_id
            WHERE a.attendance_date = %s
        """
        records_params = [selected_date] + filter_params
        if clauses:
            records_sql += " AND " + " AND ".join(clauses)
        records_sql += " ORDER BY s.name"

        cursor.execute(records_sql, tuple(records_params))
        records = cursor.fetchall()

        total_sql = "SELECT COUNT(*) AS total FROM students s"
        if clauses:
            total_sql += " WHERE " + " AND ".join(clauses)
        cursor.execute(total_sql, tuple(filter_params))
        total_row = cursor.fetchone()
        total_students = int(total_row["total"] or 0) if total_row else 0

        summary_sql = """
            SELECT
                COUNT(CASE WHEN a.status = 'Present' THEN 1 END) AS present,
                COUNT(CASE WHEN a.status = 'Absent' THEN 1 END) AS absent
            FROM attendance a
            JOIN students s ON s.id = a.student_id
            WHERE a.attendance_date = %s
        """
        if clauses:
            summary_sql += " AND " + " AND ".join(clauses)
        cursor.execute(summary_sql, tuple(records_params))
        summary = cursor.fetchone() or {}

        present = int(summary.get("present") or 0)
        absent = int(summary.get("absent") or 0)
        marked = present + absent
        percentage = round((present / marked) * 100, 2) if marked else 0

        return render_template(
            "attendance_records.html",
            records=records,
            total_students=total_students,
            present=present,
            absent=absent,
            percentage=percentage,
            selected_date=selected_date,
            selected_branch=selected_branch,
            selected_year=selected_year,
        )

    except Exception as e:
        flash(f"Database Error: {e}", "error")
        return render_template(
            "attendance_records.html",
            records=[],
            total_students=0,
            present=0,
            absent=0,
            percentage=0,
            selected_date=selected_date,
            selected_branch=selected_branch,
            selected_year=selected_year,
        )

    finally:
        if cursor:
            cursor.close()
        if conn:
            conn.close()


# ==================monthly attendance===============
@app.route("/attendance-charts")
@login_required
def attendance_charts():
    selected_branch = request.args.get("branch", "").strip()
    selected_year = request.args.get("year", "").strip()
    clauses, filter_params = build_student_filters(selected_branch, selected_year, alias="s")

    conn = None
    cursor = None
    try:
        conn = get_connection()
        cursor = dict_cursor(conn)

        sql = """
            SELECT
                MONTH(a.attendance_date) AS month,
                SUM(CASE WHEN a.status = 'Present' THEN 1 ELSE 0 END) AS present,
                SUM(CASE WHEN a.status = 'Absent' THEN 1 ELSE 0 END) AS absent
            FROM attendance a
            JOIN students s ON s.id = a.student_id
            WHERE YEAR(a.attendance_date) = YEAR(CURDATE())
        """
        if clauses:
            sql += " AND " + " AND ".join(clauses)
        sql += " GROUP BY MONTH(a.attendance_date) ORDER BY MONTH(a.attendance_date)"

        cursor.execute(sql, tuple(filter_params))
        data = cursor.fetchall()

        months = [
            "Jan", "Feb", "Mar", "Apr",
            "May", "Jun", "Jul", "Aug",
            "Sep", "Oct", "Nov", "Dec",
        ]

        labels = [months[row["month"] - 1] for row in data]
        present = [int(row["present"] or 0) for row in data]
        absent = [int(row["absent"] or 0) for row in data]

        return render_template(
            "attendance_charts.html",
            labels=labels,
            present=present,
            absent=absent,
            selected_branch=selected_branch,
            selected_year=selected_year,
        )

    except Exception as e:
        flash(f"Database Error: {e}", "error")
        return render_template(
            "attendance_charts.html",
            labels=[],
            present=[],
            absent=[],
            selected_branch=selected_branch,
            selected_year=selected_year,
        )

    finally:
        if cursor:
            cursor.close()
        if conn:
            conn.close()


# =====================attendance percent=======================
def fetch_student_attendance_summary(cursor, branch="", year="", below_75=False):
    """Query per-student attendance counts and percentages with optional filters."""
    clauses, filter_params = build_student_filters(branch, year, alias="s")
    sql = """
        SELECT
            s.id,
            s.name,
            s.student_id,
            s.branch,
            s.year,
            COUNT(a.id) AS total_days,
            SUM(CASE WHEN a.status = 'Present' THEN 1 ELSE 0 END) AS present_days,
            SUM(CASE WHEN a.status = 'Absent' THEN 1 ELSE 0 END) AS absent_days
        FROM students s
        LEFT JOIN attendance a ON s.id = a.student_id
    """
    if clauses:
        sql += " WHERE " + " AND ".join(clauses)
    sql += " GROUP BY s.id, s.name, s.student_id, s.branch, s.year ORDER BY s.name"

    cursor.execute(sql, tuple(filter_params))
    rows = cursor.fetchall()

    results = []
    for s in rows:
        total = int(s["total_days"] or 0)
        present = int(s["present_days"] or 0)
        absent = int(s["absent_days"] or 0)
        pct = round((present / total) * 100, 2) if total else 0.0
        s["total_days"] = total
        s["present_days"] = present
        s["absent_days"] = absent
        s["percentage"] = pct
        if below_75 and (total == 0 or pct >= 75):
            continue
        results.append(s)
    return results


@app.route("/student-attendance")
@login_required
def student_attendance():
    selected_branch = request.args.get("branch", "").strip()
    selected_year = request.args.get("year", "").strip()
    below_75 = request.args.get("below_75") == "1"

    conn = None
    cursor = None
    try:
        conn = get_connection()
        cursor = dict_cursor(conn)

        students_data = fetch_student_attendance_summary(
            cursor,
            branch=selected_branch,
            year=selected_year,
            below_75=below_75,
        )

        return render_template(
            "student_attendance.html",
            students=students_data,
            selected_branch=selected_branch,
            selected_year=selected_year,
            below_75=below_75,
        )

    except Exception as e:
        flash(f"Database Error: {e}", "error")
        return render_template(
            "student_attendance.html",
            students=[],
            selected_branch=selected_branch,
            selected_year=selected_year,
            below_75=below_75,
        )

    finally:
        if cursor:
            cursor.close()
        if conn:
            conn.close()


# =====================CSV Export=======================
@app.route("/export-attendance")
@login_required
def export_attendance():
    report_type = request.args.get("type", "daily")
    selected_date = parse_valid_date(request.args.get("date"))
    selected_branch = request.args.get("branch", "").strip()
    selected_year = request.args.get("year", "").strip()
    below_75 = request.args.get("below_75") == "1"

    conn = None
    cursor = None
    try:
        conn = get_connection()
        cursor = dict_cursor(conn)

        output = io.StringIO()
        writer = csv.writer(output)

        if report_type == "summary":
            rows = fetch_student_attendance_summary(
                cursor,
                branch=selected_branch,
                year=selected_year,
                below_75=below_75,
            )
            writer.writerow([
                "Name", "Student ID", "Branch", "Year",
                "Total Days", "Present", "Absent", "Percentage (%)",
            ])
            for r in rows:
                writer.writerow([
                    r["name"], r["student_id"], r["branch"], r["year"],
                    r["total_days"], r["present_days"], r["absent_days"], r["percentage"],
                ])
            filename = "student_attendance_summary.csv"
        else:
            clauses, filter_params = build_student_filters(selected_branch, selected_year, alias="s")
            sql = """
                SELECT s.name, s.student_id, s.branch, s.year,
                       a.attendance_date, a.status
                FROM attendance a
                JOIN students s ON s.id = a.student_id
                WHERE a.attendance_date = %s
            """
            params = [selected_date] + filter_params
            if clauses:
                sql += " AND " + " AND ".join(clauses)
            sql += " ORDER BY s.name"
            cursor.execute(sql, tuple(params))
            rows = cursor.fetchall()

            writer.writerow(["Name", "Student ID", "Branch", "Year", "Date", "Status"])
            for r in rows:
                writer.writerow([
                    r["name"], r["student_id"], r["branch"], r["year"],
                    r["attendance_date"], r["status"],
                ])
            filename = f"attendance_{selected_date}.csv"

        return Response(
            output.getvalue(),
            mimetype="text/csv",
            headers={"Content-Disposition": f"attachment; filename={filename}"},
        )

    except Exception as e:
        flash(f"Export Error: {e}", "error")
        return redirect(url_for("attendance_records"))

    finally:
        if cursor:
            cursor.close()
        if conn:
            conn.close()


if __name__ == "__main__":
    app.run(debug=True)
