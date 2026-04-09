"""
app.py - Flask Web Interface for the Data Lakehouse
Provides a modern web dashboard for browsing data with IAM access control.
Run: python app.py
"""

import os
import json
from datetime import datetime
from flask import Flask, render_template, request, redirect, url_for, session, flash, jsonify

from security import get_secured_data, load_policies, get_available_roles, get_available_tables
from logger import log_access, log_session_start, log_session_end, get_recent_logs

app = Flask(__name__)
app.secret_key = "lakehouse-secret-key-2024"


def get_policies():
    try:
        return load_policies()
    except FileNotFoundError:
        return {"roles": {}, "table_registry": {}}


# ─────────────────────────────────────────────
#  ROUTES
# ─────────────────────────────────────────────

@app.route("/")
def index():
    """Redirect to login or dashboard."""
    if "role" in session:
        return redirect(url_for("dashboard"))
    return redirect(url_for("login"))


@app.route("/login", methods=["GET", "POST"])
def login():
    policies = get_policies()
    roles = get_available_roles(policies)
    role_descriptions = {
        r: policies["roles"][r].get("description", "")
        for r in roles
    }

    if request.method == "POST":
        selected_role = request.form.get("role")
        if selected_role in roles:
            session["role"] = selected_role
            log_session_start(selected_role)
            flash(f"Welcome! Authenticated as {selected_role.upper()}.", "success")
            return redirect(url_for("dashboard"))
        else:
            flash("Invalid role selected. Please try again.", "danger")

    return render_template("login.html", roles=roles, role_descriptions=role_descriptions)


@app.route("/dashboard")
def dashboard():
    if "role" not in session:
        return redirect(url_for("login"))

    role = session["role"]
    policies = get_policies()
    tables = get_available_tables(policies)

    # Build accessible tables summary for the dashboard
    table_info = []
    for t in tables:
        table_policy = policies["roles"].get(role, {}).get("tables", {}).get(t, {})
        accessible = table_policy.get("access", False)
        classification = policies["table_registry"].get(t, {}).get("classification", "UNKNOWN")
        description = policies["table_registry"].get(t, {}).get("description", "")
        table_info.append({
            "name": t,
            "accessible": accessible,
            "classification": classification,
            "description": description
        })

    return render_template(
        "dashboard.html",
        role=role,
        table_info=table_info,
        policies=policies
    )


@app.route("/query", methods=["GET", "POST"])
def query():
    if "role" not in session:
        return redirect(url_for("login"))

    role = session["role"]
    policies = get_policies()
    tables = get_available_tables(policies)
    selected_table = request.args.get("table") or request.form.get("table")
    result_data = None
    error_msg = None
    metadata = None

    if selected_table:
        result = get_secured_data(role, selected_table)
        if result["success"]:
            result_data = result["data"].to_dict(orient="records")
            columns = result["metadata"]["columns_visible"]
            metadata = result["metadata"]
            metadata["row_filter"] = result["row_filter"]

            log_access(
                role=role, table=selected_table, action="READ", status="SUCCESS",
                columns=metadata["columns_visible"], row_count=metadata["rows_visible"]
            )
        else:
            error_msg = result["message"]
            log_access(
                role=role, table=selected_table, action="READ", status="DENIED",
                details=error_msg
            )

    return render_template(
        "query.html",
        role=role,
        tables=tables,
        selected_table=selected_table,
        result_data=result_data,
        error_msg=error_msg,
        metadata=metadata
    )


@app.route("/audit")
def audit():
    if "role" not in session:
        return redirect(url_for("login"))

    role = session["role"]
    logs = get_recent_logs(50)
    # Reverse so newest is first
    logs_reversed = list(reversed(logs))

    return render_template("audit.html", role=role, logs=logs_reversed)


@app.route("/api/query")
def api_query():
    """JSON API endpoint for table queries."""
    if "role" not in session:
        return jsonify({"error": "Not authenticated"}), 401

    role = session["role"]
    table = request.args.get("table")
    if not table:
        return jsonify({"error": "No table specified"}), 400

    result = get_secured_data(role, table)
    if result["success"]:
        return jsonify({
            "success": True,
            "data": result["data"].to_dict(orient="records"),
            "metadata": {
                **result["metadata"],
                "row_filter": result["row_filter"]
            }
        })
    else:
        return jsonify({"success": False, "message": result["message"]}), 403


@app.route("/logout")
def logout():
    role = session.get("role", "unknown")
    log_session_end(role)
    session.clear()
    flash("You have been logged out successfully.", "info")
    return redirect(url_for("login"))


if __name__ == "__main__":
    app.run(debug=True, port=5000)
