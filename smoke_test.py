"""smoke_test.py — quick non-interactive validation of the security engine."""
from security import get_secured_data

print("=== SMOKE TEST: Data Lakehouse Security Engine ===\n")

scenarios = [
    ("admin",   "employees"),
    ("admin",   "sales"),
    ("manager", "employees"),
    ("manager", "sales"),
    ("intern",  "employees"),
    ("intern",  "sales"),
]

for role, table in scenarios:
    result = get_secured_data(role, table)
    if result["success"]:
        m = result["metadata"]
        tag  = "[OK]    "
        rows = f"{m['rows_visible']}/{m['total_rows_in_table']}"
        cols = str(m["columns_visible"])
        hid  = str(m["columns_hidden"])
        flt  = str(result["row_filter"])
        print(f"{tag} {role:<10} -> {table:<12} | rows={rows} | cols={cols} | hidden={hid} | filter={flt}")
    else:
        print(f"[DENIED] {role:<10} -> {table:<12} | {result['message']}")

print("\nAll scenarios tested. Check logs/audit_log.txt for events.")
