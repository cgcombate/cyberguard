"""
CyberGuard SME - Seed Demo Data
================================
Fills the watched demo folder with a realistic small-store file set:
sales records, invoices, inventory lists, supplier contacts, daily reports.

All files are low-entropy text formats (.csv, .txt, .json) - no compressed
formats (.xlsx, .docx, .jpg, .pdf) that would trip the baseline check.

Usage:
    python seed_demo_data.py [--seed N] [--folder PATH] [--files N]

Safety:
    Only writes inside the configured demo folder. Refuses any path outside
    the project folder. Does not create .locked files.
"""

import argparse
import csv
import io
import json
import os
import random
import sys
from datetime import date, timedelta
from pathlib import Path

# Allow running from any cwd: ensure config resolves.
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from config import BASE_DIR, WATCHED_FOLDER  # noqa: E402

try:
    from canary import is_canary_artifact
except ImportError:  # keep seeding runnable standalone without canaries
    def is_canary_artifact(path):
        return False

PROJECT_ROOT = BASE_DIR.resolve()

# ---------------------------------------------------------------------------
# Content templates
# ---------------------------------------------------------------------------

STORE_NAME = "Mercado General Store"

SALES_HEADER = ["date", "invoice_id", "item", "qty", "unit_price", "total", "payment_method", "cashier"]
SALES_ITEMS = [
    ("Fresh Baguette", 2.50), ("Whole Milk 1L", 1.49), ("Free Range Eggs 12", 3.99),
    ("Sourdough Loaf", 4.25), ("Organic Apples 1kg", 3.20), ("Fairtrade Coffee 250g", 8.50),
    ("Sea Salt Butter", 2.99), ("Honey 500g", 6.75), ("Orange Juice 2L", 4.50),
    ("Basmati Rice 1kg", 2.80), ("Pasta 500g", 1.20), ("Canned Tomatoes", 0.99),
    ("Olive Oil 500ml", 9.50), ("Red Wine 750ml", 12.00), ("Dark Chocolate 100g", 3.50),
]
CASHIERS = ["A. Rivera", "M. Chen", "J. O'Brien", "S. Patel", "L. Dubois"]
PAYMENT_METHODS = ["Cash", "Card", "Mobile"]

INVOICE_TEMPLATE = """INVOICE {invoice_id}
Store: {store_name}
Date: {date}
Customer: {customer}
Customer ID: {customer_id}
Terms: Net 30

{items}

Subtotal: ${subtotal:.2f}
Tax: ${tax:.2f}
Total: ${total:.2f}

Thank you for your business.
{store_name}
"""

INVOICE_ITEMS_TEMPLATE = """{item} x{qty} @ ${unit_price:.2f} = ${line_total:.2f}
"""

INVENTORY_HEADER = ["sku", "item", "category", "quantity_on_hand", "reorder_level", "unit_cost", "selling_price", "supplier", "last_restocked"]
INVENTORY_ITEMS = [
    ("FRU-001", "Organic Apples", "Produce", 48, 15, 0.80, 3.20, "FreshCo Farms", "2026-10-25"),
    ("DAI-002", "Whole Milk 1L", "Dairy", 32, 20, 0.99, 1.49, "Acme Dairy", "2026-10-26"),
    ("BAK-003", "Fresh Baguette", "Bakery", 18, 10, 1.20, 2.50, "City Bakery", "2026-10-27"),
    ("BAK-004", "Sourdough Loaf", "Bakery", 12, 8, 2.10, 4.25, "City Bakery", "2026-10-27"),
    ("PRO-005", "Free Range Eggs 12", "Produce", 24, 12, 1.99, 3.99, "Green Valley", "2026-10-24"),
    ("BEV-006", "Fairtrade Coffee 250g", "Beverages", 36, 15, 4.50, 8.50, "Bean Traders", "2026-10-20"),
    ("DAI-007", "Sea Salt Butter", "Dairy", 20, 8, 1.80, 2.99, "Acme Dairy", "2026-10-25"),
    ("PAN-008", "Honey 500g", "Pantry", 15, 6, 3.50, 6.75, "Local Apiaries", "2026-10-18"),
    ("BEV-009", "Orange Juice 2L", "Beverages", 22, 10, 2.20, 4.50, "Sunshine Co", "2026-10-23"),
    ("PAN-010", "Basmati Rice 1kg", "Pantry", 40, 20, 1.10, 2.80, "Grain Depot", "2026-10-15"),
    ("PAN-011", "Pasta 500g", "Pantry", 55, 30, 0.50, 1.20, "Grain Depot", "2026-10-12"),
    ("PAN-012", "Canned Tomatoes", "Pantry", 60, 25, 0.45, 0.99, "Grain Depot", "2026-10-10"),
    ("PAN-013", "Olive Oil 500ml", "Pantry", 18, 8, 5.00, 9.50, "Mediterranean Foods", "2026-10-08"),
    ("BEV-014", "Red Wine 750ml", "Beverages", 24, 10, 6.00, 12.00, "Vineyard Direct", "2026-10-05"),
    ("CON-015", "Dark Chocolate 100g", "Confectionery", 30, 12, 1.75, 3.50, "Cocoa Imports", "2026-10-22"),
]

SUPPLIERS = [
    {"id": "SUP-001", "name": "Acme Dairy", "contact": "D. Martinez", "phone": "+1-555-0101",
     "email": "orders@acmedairy.example", "address": "100 Industrial Park, Suite 4"},
    {"id": "SUP-002", "name": "FreshCo Farms", "contact": "R. Thompson", "phone": "+1-555-0102",
     "email": "produce@freshcofarms.example", "address": "250 Farm Road, Lot B"},
    {"id": "SUP-003", "name": "City Bakery", "contact": "P. Rossi", "phone": "+1-555-0103",
     "email": "bakery@citybakery.example", "address": "77 Baker Street"},
    {"id": "SUP-004", "name": "Green Valley", "contact": "A. Kim", "phone": "+1-555-0104",
     "email": "eggs@greenvalley.example", "address": "440 Country Lane"},
    {"id": "SUP-005", "name": "Bean Traders", "contact": "J. Williams", "phone": "+1-555-0105",
     "email": "wholesale@beantraders.example", "address": "12 Roastery Way"},
    {"id": "SUP-006", "name": "Grain Depot", "contact": "M. Okafor", "phone": "+1-555-0106",
     "email": "sales@graindepot.example", "address": "88 Silo Avenue"},
    {"id": "SUP-007", "name": "Mediterranean Foods", "contact": "L. Costa", "phone": "+1-555-0107",
     "email": "imports@medfoods.example", "address": "33 Harbor View"},
    {"id": "SUP-008", "name": "Vineyard Direct", "contact": "S. Ivanov", "phone": "+1-555-0108",
     "email": "wine@vineyard.example", "address": "19 Cellar Road"},
    {"id": "SUP-009", "name": "Cocoa Imports", "contact": "T. Dubois", "phone": "+1-555-0109",
     "email": "chocolate@cocoaimports.example", "address": "5 Confection Lane"},
    {"id": "SUP-010", "name": "Local Apiaries", "contact": "K. Singh", "phone": "+1-555-0110",
     "email": "honey@localapiaries.example", "address": "2 Hive Road"},
]

DAILY_REPORT_TEMPLATE = """DAILY SALES REPORT - {date}
Store: {store_name}
Location: Front Street, Main Branch

Summary:
  Total Transactions: {txn_count}
  Total Revenue: ${total_revenue:.2f}
  Average Transaction: ${avg_txn:.2f}
  Cash Sales: ${cash_sales:.2f}
  Card Sales: ${card_sales:.2f}
  Mobile Sales: ${mobile_sales:.2f}

Top Items:
{top_items}

Staff on Duty: {cashiers}
Opening Balance: ${opening:.2f}
Closing Balance: ${closing:.2f}

Notes: {notes}
"""

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _safe_folder(folder: str) -> Path:
    """Resolve and validate that folder is inside the project root."""
    p = Path(folder).resolve()
    try:
        p.relative_to(PROJECT_ROOT)
    except ValueError:
        print(f"ERROR: Folder '{folder}' is outside the project root '{PROJECT_ROOT}'. Refusing.")
        sys.exit(1)
    return p


def _clean_folder(folder: Path) -> int:
    """Remove all files and subfolders inside folder. Returns count removed."""
    if not folder.exists():
        return 0
    removed = 0
    skipped = 0
    for item in folder.rglob("*"):
        if item.is_file():
            if is_canary_artifact(item):
                skipped += 1
                continue
            item.unlink()
            removed += 1
    if skipped:
        print(f"Kept {skipped} canary decoy file(s).")
    # Remove empty subdirectories (bottom-up)
    for item in sorted(folder.rglob("*"), reverse=True):
        if item.is_dir() and not any(item.iterdir()):
            item.rmdir()
    return removed


# ---------------------------------------------------------------------------
# Generators
# ---------------------------------------------------------------------------

def gen_sales_csv(rng, invoice_start: int, days: int) -> str:
    rows = [SALES_HEADER]
    inv_id = invoice_start
    for d in range(days):
        dte = (date(2026, 10, 1) + timedelta(days=d)).isoformat()
        n_txn = rng.randint(8, 25)
        for _ in range(n_txn):
            item, unit_price = rng.choice(SALES_ITEMS)
            qty = rng.randint(1, 5)
            total = round(unit_price * qty, 2)
            rows.append([
                dte, f"INV-{inv_id:04d}", item, qty, f"{unit_price:.2f}",
                f"{total:.2f}", rng.choice(PAYMENT_METHODS), rng.choice(CASHIERS),
            ])
            inv_id += 1
    out = io.StringIO()
    w = csv.writer(out, lineterminator="\n")
    for r in rows:
        w.writerow(r)
    return out.getvalue()
def gen_invoice(rng, inv_id: int) -> str:
    customer = f"Customer {rng.randint(1000, 9999)}"
    items = []
    subtotal = 0.0
    for _ in range(rng.randint(1, 6)):
        item, unit_price = rng.choice(SALES_ITEMS)
        qty = rng.randint(1, 10)
        line_total = round(unit_price * qty, 2)
        subtotal += line_total
        items.append(INVOICE_ITEMS_TEMPLATE.format(
            item=item, qty=qty, unit_price=unit_price, line_total=line_total,
        ))
    tax = round(subtotal * 0.08, 2)
    total = round(subtotal + tax, 2)
    dte = (date(2026, 10, 1) + timedelta(days=rng.randint(0, 30))).isoformat()
    return INVOICE_TEMPLATE.format(
        invoice_id=f"{inv_id:04d}", store_name=STORE_NAME, date=dte,
        customer=customer, customer_id=f"CUST-{rng.randint(100,999)}",
        items="".join(items), subtotal=subtotal, tax=tax, total=total,
    )


def gen_inventory_csv(rng) -> str:
    rows = [INVENTORY_HEADER]
    for sku, item, category, qty, reorder, cost, price, supplier, restocked in INVENTORY_ITEMS:
        # Add some realistic variance
        actual_qty = max(0, qty + rng.randint(-5, 5))
        rows.append([
            sku, item, category, actual_qty, reorder, f"{cost:.2f}", f"{price:.2f}",
            supplier, restocked,
        ])
    out = io.StringIO()
    w = csv.writer(out, lineterminator="\n")
    for r in rows:
        w.writerow(r)
    return out.getvalue()


def gen_daily_report(rng, dte: str) -> str:
    txn_count = rng.randint(40, 120)
    total_revenue = round(rng.uniform(400, 1800), 2)
    avg_txn = round(total_revenue / txn_count, 2)
    cash_pct = rng.uniform(0.25, 0.45)
    cash_sales = round(total_revenue * cash_pct, 2)
    card_sales = round(total_revenue * rng.uniform(0.35, 0.50), 2)
    mobile_sales = round(total_revenue - cash_sales - card_sales, 2)
    top_items = "\n".join(
        f"  {i+1}. {item} - {rng.randint(5, 30)} sold"
        for i, (item, _) in enumerate(rng.sample(SALES_ITEMS, 5))
    )
    cashiers = ", ".join(rng.sample(CASHIERS, rng.randint(2, 4)))
    notes = rng.choice([
        "Steady day, no issues.",
        "Rush during lunch hour.",
        "Supplier delivery arrived late.",
        "Minor POS hiccup, resolved quickly.",
        "Customer feedback: very positive.",
        "Power flicker at 2pm, systems unaffected.",
    ])
    opening = round(total_revenue * rng.uniform(0.4, 0.6), 2)
    closing = round(opening + total_revenue - rng.uniform(50, 200), 2)
    return DAILY_REPORT_TEMPLATE.format(
        date=dte, store_name=STORE_NAME, txn_count=txn_count,
        total_revenue=total_revenue, avg_txn=avg_txn, cash_sales=cash_sales,
        card_sales=card_sales, mobile_sales=mobile_sales, top_items=top_items,
        cashiers=cashiers, opening=opening, closing=closing, notes=notes,
    )


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

def main():
    parser = argparse.ArgumentParser(
        description="Seed the watched demo folder with realistic small-store files."
    )
    parser.add_argument("--seed", type=int, default=42,
                        help="Random seed for reproducible output (default: 42)")
    parser.add_argument("--folder", default=str(WATCHED_FOLDER),
                        help=f"Folder to seed (default: {WATCHED_FOLDER})")
    parser.add_argument("--files", type=int, default=50,
                        help="Approximate number of files to create (default: 50)")
    args = parser.parse_args()

    rng = random.Random(args.seed)
    folder = _safe_folder(args.folder)

    print(f"Seeding demo folder: {folder}")
    print(f"Seed: {args.seed}, Target files: ~{args.files}")

    # Safety: refuse if outside project root
    if not _safe_folder(str(folder)) == folder:
        print(f"ERROR: {folder} resolves outside project root. Aborting.")
        sys.exit(1)

    # Clean existing content
    removed = _clean_folder(folder)
    if removed:
        print(f"Removed {removed} existing file(s).")

    folder.mkdir(parents=True, exist_ok=True)

    subfolders = ["sales", "invoices", "inventory", "suppliers", "reports"]
    for sf in subfolders:
        (folder / sf).mkdir(exist_ok=True)

    created = 0

    # --- Root-level files ---
    root_files = {
        "store_policy.txt": (
            f"{STORE_NAME} - Store Policy\n"
            "========================\n"
            "1. All cashiers must balance till at end of shift.\n"
            "2. Daily sales report must be filed by 10pm.\n"
            "3. Suspicious file activity is monitored automatically.\n"
            "4. Backups run every 5 minutes via CyberGuard SME.\n"
        ),
        "employee_handbook.txt": (
            f"{STORE_NAME} - Employee Handbook\n"
            "================================\n"
            "Welcome to the team. Please read the following policies:\n"
            "- Punctuality: shifts start at 8:00am sharp.\n"
            "- Food safety: gloves required for unpackaged items.\n"
            "- IT: do not install unauthorised software on store terminals.\n"
            "- Report any unusual file changes to the manager immediately.\n"
        ),
        "price_list.csv": (
            "item,category,price_usd,effective_date\n"
            "Fresh Baguette,Bakery,2.50,2026-10-01\n"
            "Whole Milk 1L,Dairy,1.49,2026-10-01\n"
            "Free Range Eggs 12,Produce,3.99,2026-10-01\n"
            "Sourdough Loaf,Bakery,4.25,2026-10-01\n"
            "Organic Apples 1kg,Produce,3.20,2026-10-01\n"
            "Fairtrade Coffee 250g,Beverages,8.50,2026-10-01\n"
            "Sea Salt Butter,Dairy,2.99,2026-10-01\n"
            "Honey 500g,Pantry,6.75,2026-10-01\n"
            "Orange Juice 2L,Beverages,4.50,2026-10-01\n"
            "Basmati Rice 1kg,Pantry,2.80,2026-10-01\n"
            "Dark Chocolate 100g,Confectionery,3.50,2026-10-01\n"
        ),
        "contacts.txt": (
            f"{STORE_NAME} - Emergency Contacts\n"
            "================================\n"
            "Manager: M. Delgado - +1-555-0001\n"
            "Assistant Manager: S. Okafor - +1-555-0002\n"
            "IT Support: help@it.local - +1-555-0003\n"
            "Alarm Co: +1-555-0004\n"
            "Landlord: +1-555-0005\n"
        ),
    }
    for name, content in root_files.items():
        (folder / name).write_text(content, encoding="utf-8")
        created += 1

    # --- Sales CSVs ---
    for i in range(6):
        dte = date(2026, 10, 1) + timedelta(days=i * 5)
        fname = f"sales_{dte.strftime('%Y_%m_%d')}.csv"
        content = gen_sales_csv(rng, invoice_start=1000 + i * 50, days=5)
        (folder / "sales" / fname).write_text(content, encoding="utf-8")
        created += 1

    # --- Invoices ---
    for i in range(12):
        fname = f"invoice_{1001 + i:04d}.txt"
        content = gen_invoice(rng, inv_id=1001 + i)
        (folder / "invoices" / fname).write_text(content, encoding="utf-8")
        created += 1

    # --- Inventory CSVs ---
    for i in range(4):
        q = ["Q1", "Q2", "Q3", "Q4"][i]
        fname = f"inventory_2026_{q}.csv"
        content = gen_inventory_csv(rng)
        (folder / "inventory" / fname).write_text(content, encoding="utf-8")
        created += 1

    # --- Supplier JSONs ---
    for sup in SUPPLIERS:
        fname = f"supplier_{sup['id'].split('-')[1].lower()}.json"
        (folder / "suppliers" / fname).write_text(
            json.dumps(sup, indent=2), encoding="utf-8")
        created += 1

    # --- Daily reports ---
    for i in range(7):
        dte = date(2026, 10, 21) + timedelta(days=i)
        fname = f"daily_{dte.isoformat()}.txt"
        content = gen_daily_report(rng, dte.isoformat())
        (folder / "reports" / fname).write_text(content, encoding="utf-8")
        created += 1

    print(f"Created {created} file(s) across {len(subfolders)} subfolder(s).")
    print("Done. All files are low-entropy text (.csv, .txt, .json).")


if __name__ == "__main__":
    main()
