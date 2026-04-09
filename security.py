"""
security.py - Fine-Grained Access Control Engine for Data Lakehouse
Enforces Table-Level, Column-Level, and Row-Level Security
based on IAM role policies loaded from policies/access_policies.json.
"""

import json
import os
import pandas as pd

POLICIES_FILE = "policies/access_policies.json"


def load_policies() -> dict:
    """Load and return the full IAM access policies."""
    if not os.path.exists(POLICIES_FILE):
        raise FileNotFoundError(
            f"Policy file not found: {POLICIES_FILE}. "
            "Ensure the project structure is intact."
        )
    with open(POLICIES_FILE, "r", encoding="utf-8") as f:
        return json.load(f)


def get_available_tables(policies: dict) -> list:
    """Return the list of registered table names."""
    return list(policies.get("table_registry", {}).keys())


def get_available_roles(policies: dict) -> list:
    """Return the list of defined IAM roles."""
    return list(policies.get("roles", {}).keys())


# ─────────────────────────────────────────────
# LEVEL 1: TABLE-LEVEL SECURITY
# ─────────────────────────────────────────────
def check_table_access(role: str, table: str, policies: dict) -> tuple[bool, str]:
    """
    Verify if a role has access rights to a specific table.

    Returns:
        (True, "")           – access granted
        (False, "<reason>")  – access denied with reason
    """
    roles = policies.get("roles", {})

    if role not in roles:
        return False, f"Unknown role '{role}'. Valid roles: {', '.join(roles.keys())}."

    role_policy = roles[role]
    table_policies = role_policy.get("tables", {})

    if table not in table_policies:
        return False, f"Table '{table}' is not defined in policies for role '{role}'."

    if not table_policies[table].get("access", False):
        return False, (
            f"[ACCESS DENIED] Role '{role}' does not have permission to access "
            f"the '{table}' table. Contact your administrator."
        )

    return True, ""


# ─────────────────────────────────────────────
# LEVEL 2: COLUMN-LEVEL SECURITY
# ─────────────────────────────────────────────
def apply_column_security(df: pd.DataFrame, role: str, table: str,
                          policies: dict) -> pd.DataFrame:
    """
    Strip columns that the role is not permitted to see.

    Returns:
        A new DataFrame with only the allowed columns.
    """
    allowed_cols = policies["roles"][role]["tables"][table]["allowed_columns"]

    # Only keep columns that both exist in the DataFrame AND are allowed
    visible_cols = [col for col in allowed_cols if col in df.columns]
    hidden_cols = [col for col in df.columns if col not in visible_cols]

    filtered_df = df[visible_cols].copy()
    return filtered_df, hidden_cols


# ─────────────────────────────────────────────
# LEVEL 3: ROW-LEVEL SECURITY
# ─────────────────────────────────────────────
def apply_row_security(df: pd.DataFrame, role: str, table: str,
                       policies: dict) -> pd.DataFrame:
    """
    Apply dynamic row filtering based on the role's row_filter policy.

    Supported operators: 'equals', 'not_equals', 'contains', 'greater_than', 'less_than'

    Returns:
        Filtered DataFrame.
    """
    row_filter = policies["roles"][role]["tables"][table].get("row_filter")

    if row_filter is None:
        # No row filter: full access to all rows
        return df, None

    col = row_filter.get("column")
    op = row_filter.get("operator")
    val = row_filter.get("value")

    if col not in df.columns:
        return df, None

    # Apply the correct filter operation
    if op == "equals":
        filtered = df[df[col].astype(str).str.strip() == str(val)]
    elif op == "not_equals":
        filtered = df[df[col].astype(str).str.strip() != str(val)]
    elif op == "contains":
        filtered = df[df[col].astype(str).str.contains(str(val), case=False)]
    elif op == "greater_than":
        filtered = df[pd.to_numeric(df[col], errors="coerce") > float(val)]
    elif op == "less_than":
        filtered = df[pd.to_numeric(df[col], errors="coerce") < float(val)]
    else:
        filtered = df

    filter_desc = f"{col} {op} '{val}'"
    return filtered.reset_index(drop=True), filter_desc


# ─────────────────────────────────────────────
# MAIN ACCESS PIPELINE
# ─────────────────────────────────────────────
def get_secured_data(role: str, table: str) -> dict:
    """
    Full access control pipeline for a role querying a table.

    Steps:
      1. Load policies
      2. Table-level check
      3. Load raw CSV
      4. Apply column-level security
      5. Apply row-level security

    Returns:
        dict with keys: success, data (DataFrame), hidden_cols, row_filter, message, metadata
    """
    try:
        policies = load_policies()
    except FileNotFoundError as e:
        return {"success": False, "message": str(e), "data": None}

    # ── Step 1: Table-Level Security ──
    allowed, denial_msg = check_table_access(role, table, policies)
    if not allowed:
        return {
            "success": False,
            "message": denial_msg,
            "data": None,
            "hidden_cols": [],
            "row_filter": None
        }

    # ── Step 2: Load Raw Data ──
    table_meta = policies["table_registry"].get(table, {})
    file_path = table_meta.get("file_path", f"data/{table}.csv")

    if not os.path.exists(file_path):
        return {
            "success": False,
            "message": f"Data file not found: '{file_path}'.",
            "data": None,
            "hidden_cols": [],
            "row_filter": None
        }

    raw_df = pd.read_csv(file_path)
    total_rows = len(raw_df)

    # ── Step 3: Column-Level Security ──
    col_secured_df, hidden_cols = apply_column_security(raw_df, role, table, policies)

    # ── Step 4: Row-Level Security ──
    final_df, row_filter_applied = apply_row_security(col_secured_df, role, table, policies)

    return {
        "success": True,
        "data": final_df,
        "hidden_cols": hidden_cols,
        "row_filter": row_filter_applied,
        "message": "Access granted.",
        "metadata": {
            "table": table,
            "classification": table_meta.get("classification", "UNKNOWN"),
            "total_rows_in_table": total_rows,
            "rows_visible": len(final_df),
            "columns_visible": list(final_df.columns),
            "columns_hidden": hidden_cols
        }
    }
