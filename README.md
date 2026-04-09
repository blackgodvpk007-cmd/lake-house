# 🏛️ Mini Data Lakehouse — Fine-Grained Access Control System

[![Python](https://img.shields.io/badge/Python-3.10+-blue?style=flat-square&logo=python)](https://python.org)
[![Pandas](https://img.shields.io/badge/Pandas-2.0+-green?style=flat-square&logo=pandas)](https://pandas.pydata.org)
[![Flask](https://img.shields.io/badge/Flask-3.0+-orange?style=flat-square&logo=flask)](https://flask.palletsprojects.com)
[![License](https://img.shields.io/badge/License-MIT-purple?style=flat-square)](LICENSE)

---

## 📌 Problem Statement

Modern data platforms store vast amounts of sensitive information across departments. Without proper access control, any employee — an intern, a manager, or a data analyst — can view confidential records like salary data, PII, or revenue figures they are not authorized to see.

Traditional **all-or-nothing** permissions are insufficient. Organizations need **fine-grained access control** that restricts access at the table, column, and row levels simultaneously — the same way cloud-native data warehouses like Google BigQuery, AWS Lake Formation, or Snowflake work.

---

## 💡 Solution Approach

This project implements a **mini Data Lakehouse** prototype that simulates secure, role-based access to structured datasets. It uses:

- **CSV/Pandas** as the open-table format (simulating Delta Lake/Iceberg)
- **JSON-based IAM policies** to define role permissions
- **A Python security engine** that enforces 3 layers of access control before returning data
- **An audit logging system** to track every data access event
- **A CLI interface** + **Flask web dashboard** for interaction

---

## 🏗️ Architecture Overview

```
┌──────────────────────────────────────────────────────────┐
│                    Data Lakehouse                        │
│                                                          │
│  ┌─────────┐    ┌──────────────┐    ┌──────────────┐    │
│  │  User   │───▶│  IAM Policy  │───▶│  Security    │    │
│  │  Role   │    │  Engine      │    │  Enforcer    │    │
│  └─────────┘    └──────────────┘    └──────┬───────┘    │
│                                            │            │
│              ┌─────────────────────────────┤            │
│              │         3 Layers            │            │
│         ┌────▼────┐  ┌────────┐  ┌────────▼───┐        │
│         │ Table   │  │ Column │  │ Row        │        │
│         │ Level   │  │ Level  │  │ Level      │        │
│         └────┬────┘  └────┬───┘  └────┬───────┘        │
│              └────────────┴───────────┘                 │
│                           │                             │
│                   ┌───────▼────────┐                    │
│                   │  Data Layer    │                    │
│                   │  (CSV Tables)  │                    │
│                   └───────┬────────┘                    │
│                           │                             │
│              ┌────────────▼──────────────┐              │
│              │    Audit Logger            │              │
│              │    (logs/audit_log.txt)    │              │
│              └───────────────────────────┘              │
└──────────────────────────────────────────────────────────┘
```

---

## ✨ Features

### 🔐 Fine-Grained Access Control

| Feature | Description |
|---|---|
| **Table-Level Security** | Restricts which tables a role can access entirely |
| **Column-Level Security** | Hides sensitive columns (e.g., `salary`, `email`) from non-admin roles |
| **Row-Level Security** | Dynamically filters rows so users only see their authorized data |

### 👥 IAM Role Simulation

| Role | Tables | Column Restrictions | Row Restrictions |
|---|---|---|---|
| `admin` | employees, sales | None — full access | None — all rows |
| `manager` | employees, sales | salary, email hidden | Only Engineering dept |
| `intern` | employees only | Only id, name, dept | Only Engineering dept |

### 📜 Audit Logging
Every data access event is logged to `logs/audit_log.txt` with:
- Timestamp
- User role
- Table accessed
- Action (READ / DENIED)
- Columns returned
- Row count

### 🖥️ Dual Interface
- **CLI Mode** — Interactive terminal with colored output and menus
- **Web Dashboard** — Premium dark-themed Flask web UI

---

## 🛠️ Tech Stack

| Layer | Technology |
|---|---|
| Language | Python 3.10+ |
| Data Handling | Pandas |
| Query Engine | Pandas (simulates DuckDB/Iceberg) |
| Access Policies | JSON |
| CLI Formatting | Tabulate |
| Web Interface | Flask |
| Styling | Vanilla CSS (Dark Glassmorphism) |

---

## 📂 Project Structure

```
Data-lakehouse/
│
├── data/
│   ├── employees.csv       # Employee master table
│   └── sales.csv           # Sales transaction table
│
├── policies/
│   └── access_policies.json  # IAM roles + table/column/row policies
│
├── logs/
│   └── audit_log.txt       # Auto-generated access event log
│
├── templates/              # Flask HTML templates
│   ├── login.html
│   ├── dashboard.html
│   ├── query.html
│   └── audit.html
│
├── static/
│   └── style.css           # Premium dark UI stylesheet
│
├── main.py                 # CLI entry point
├── app.py                  # Flask web app entry point
├── security.py             # Access control engine (3-layer security)
├── logger.py               # Audit logging system
├── requirements.txt        # Python dependencies
└── README.md
```

---

## 🚀 How to Run

### 1. Install Dependencies
```bash
pip install -r requirements.txt
```

### 2. Run the CLI Interface
```bash
python main.py
```
You'll be prompted to:
- Select an IAM role (admin / manager / intern)
- Select a table to query
- View the filtered data based on your policy

### 3. Run the Web Dashboard
```bash
python app.py
```
Then open `http://localhost:5000` in your browser.

---

## 🧪 Demo Scenarios

### Scenario 1 — Admin queries employees
```
Role: admin → Table: employees
Result: All 12 rows, all 5 columns (including salary & email)
```

### Scenario 2 — Manager queries employees
```
Role: manager → Table: employees
Result: 4 rows (Engineering dept only), salary & email hidden
```

### Scenario 3 — Intern queries sales
```
Role: intern → Table: sales
Result: ❌ ACCESS DENIED — logged to audit_log.txt
```

---

## 📄 License

MIT License — Free to use for educational and hackathon purposes.

---

> **Built as a hackathon prototype demonstrating enterprise-grade data security concepts using open-source Python tools.**
