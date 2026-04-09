"""
main.py - CLI Interface for the Data Lakehouse with Fine-Grained Access Control
Run: python main.py
"""

import os
import sys
import json
from datetime import datetime

import pandas as pd

# ── Attempt to use tabulate for pretty output ──
try:
    from tabulate import tabulate
    TABULATE_AVAILABLE = True
except ImportError:
    TABULATE_AVAILABLE = False

from security import get_secured_data, load_policies, get_available_roles, get_available_tables
from logger import log_access, log_session_start, log_session_end, get_recent_logs

# ─────────────────────────────────────────────
#  TERMINAL COLORS (cross-platform via ANSI)
# ─────────────────────────────────────────────
class C:
    RESET   = "\033[0m"
    BOLD    = "\033[1m"
    RED     = "\033[91m"
    GREEN   = "\033[92m"
    YELLOW  = "\033[93m"
    BLUE    = "\033[94m"
    MAGENTA = "\033[95m"
    CYAN    = "\033[96m"
    WHITE   = "\033[97m"
    DIM     = "\033[2m"

# Enable ANSI codes on Windows
if sys.platform == "win32":
    os.system("color")


def banner():
    print(f"""
{C.CYAN}{C.BOLD}
╔══════════════════════════════════════════════════════════════════╗
║       🏛️  MINI DATA LAKEHOUSE  — SECURE ACCESS SYSTEM           ║
║         Fine-Grained Access Control  |  IAM Role Simulation      ║
╚══════════════════════════════════════════════════════════════════╝
{C.RESET}""")


def divider(char="─", width=68):
    print(f"{C.DIM}{char * width}{C.RESET}")


def print_metadata(meta: dict, role: str, row_filter):
    """Print the access summary block."""
    divider()
    print(f"  {C.YELLOW}📋 ACCESS SUMMARY{C.RESET}")
    divider()
    print(f"  Role            : {C.CYAN}{role.upper()}{C.RESET}")
    print(f"  Table           : {C.CYAN}{meta['table'].upper()}{C.RESET}")
    print(f"  Classification  : {C.MAGENTA}{meta['classification']}{C.RESET}")
    print(f"  Total Rows      : {meta['total_rows_in_table']}")
    print(f"  Visible Rows    : {C.GREEN}{meta['rows_visible']}{C.RESET}")
    print(f"  Visible Columns : {C.GREEN}{', '.join(meta['columns_visible'])}{C.RESET}")

    if meta['columns_hidden']:
        print(f"  Hidden Columns  : {C.RED}{'🔒 ' + ', '.join(meta['columns_hidden'])}{C.RESET}")
    else:
        print(f"  Hidden Columns  : {C.DIM}None (full access){C.RESET}")

    if row_filter:
        print(f"  Row Filter      : {C.YELLOW}⚙  {row_filter}{C.RESET}")
    else:
        print(f"  Row Filter      : {C.DIM}None (all rows visible){C.RESET}")

    divider()


def print_dataframe(df: pd.DataFrame):
    """Display the DataFrame in a formatted table."""
    print()
    if df.empty:
        print(f"  {C.YELLOW}⚠  No rows match your access policy.{C.RESET}")
        return

    if TABULATE_AVAILABLE:
        table_str = tabulate(df, headers="keys", tablefmt="rounded_outline",
                             showindex=False, numalign="right")
    else:
        # Fallback: use pandas built-in string rendering
        pd.set_option("display.max_columns", None)
        pd.set_option("display.width", 120)
        pd.set_option("display.colheader_justify", "left")
        table_str = df.to_string(index=False)

    # Indent each line for a clean look
    for line in table_str.splitlines():
        print(f"  {line}")
    print()


def choose_from_menu(prompt: str, options: list, color=C.CYAN) -> str:
    """Display an interactive numbered menu and return the selected value."""
    print(f"\n{C.BOLD}{prompt}{C.RESET}")
    for i, option in enumerate(options, 1):
        print(f"  {color}[{i}]{C.RESET} {option}")
    print(f"  {C.DIM}[q]{C.RESET} Quit\n")

    while True:
        choice = input(f"  {C.BOLD}→ Enter your choice: {C.RESET}").strip().lower()
        if choice == "q":
            return None
        try:
            idx = int(choice) - 1
            if 0 <= idx < len(options):
                return options[idx]
            else:
                print(f"  {C.RED}Invalid selection. Choose between 1 and {len(options)}.{C.RESET}")
        except ValueError:
            print(f"  {C.RED}Please enter a number or 'q' to quit.{C.RESET}")


def show_audit_log():
    """Display the last 20 audit log entries."""
    logs = get_recent_logs(30)
    print(f"\n{C.BOLD}{C.YELLOW}📜  RECENT AUDIT LOG (last {len(logs)} entries){C.RESET}")
    divider()
    if not logs:
        print(f"  {C.DIM}No audit log entries found.{C.RESET}")
    else:
        for line in logs:
            print(f"  {C.DIM}{line.rstrip()}{C.RESET}")
    divider()
    print()


def show_role_descriptions(policies: dict):
    """Show what each IAM role is allowed to do."""
    print(f"\n{C.BOLD}{C.CYAN}🔐  IAM ROLE DESCRIPTIONS{C.RESET}")
    divider()
    for role, data in policies["roles"].items():
        print(f"  {C.BOLD}{role.upper():<12}{C.RESET} — {data.get('description', '')}")
    divider()
    print()


# ─────────────────────────────────────────────
#  MAIN CLI FLOW
# ─────────────────────────────────────────────
def main():
    banner()

    try:
        policies = load_policies()
    except FileNotFoundError as e:
        print(f"  {C.RED}❌ Fatal: {e}{C.RESET}")
        sys.exit(1)

    available_roles = get_available_roles(policies)
    available_tables = get_available_tables(policies)

    show_role_descriptions(policies)

    while True:
        # ── Role Selection ──
        role = choose_from_menu(
            "🧑  Select your IAM Role:", available_roles, color=C.CYAN
        )
        if role is None:
            print(f"\n  {C.YELLOW}Goodbye! Session terminated.{C.RESET}\n")
            break

        log_session_start(role)
        print(f"\n  ✅  Authenticated as: {C.BOLD}{C.GREEN}{role.upper()}{C.RESET}\n")

        while True:
            # ── Action Menu ──
            action = choose_from_menu(
                "📂  What would you like to do?",
                ["Query a table", "View audit log", "Switch role"],
                color=C.MAGENTA
            )

            if action is None or action == "Switch role":
                log_session_end(role)
                break

            elif action == "View audit log":
                show_audit_log()

            elif action == "Query a table":
                # ── Table Selection ──
                table = choose_from_menu(
                    "📊  Select a Table to Query:", available_tables, color=C.YELLOW
                )
                if table is None:
                    continue

                print(f"\n  🔍  Querying table '{table}' as role '{role}'...\n")

                result = get_secured_data(role, table)

                if not result["success"]:
                    # Access Denied
                    print(f"  {C.RED}{'─'*60}")
                    print(f"  ❌  {result['message']}")
                    print(f"  {'─'*60}{C.RESET}\n")
                    log_access(
                        role=role,
                        table=table,
                        action="READ",
                        status="DENIED",
                        details=result["message"]
                    )
                else:
                    # Access Granted — display metadata + data
                    print_metadata(result["metadata"], role, result["row_filter"])
                    print(f"  {C.GREEN}✅  Access Granted — Displaying secured data:{C.RESET}")
                    print_dataframe(result["data"])

                    log_access(
                        role=role,
                        table=table,
                        action="READ",
                        status="SUCCESS",
                        columns=result["metadata"]["columns_visible"],
                        row_count=result["metadata"]["rows_visible"]
                    )

                input(f"  {C.DIM}Press Enter to continue...{C.RESET}")

    print(f"\n  {C.DIM}All session events have been recorded in logs/audit_log.txt{C.RESET}\n")


if __name__ == "__main__":
    main()
