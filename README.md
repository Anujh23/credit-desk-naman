# CreditDesk — Loan Analysis & Credit Risk Platform

A comprehensive credit assessment tool that combines loan calculations, Account Aggregator (AA) bank statement fetching, credit scoring, and customer insight analysis.

## Project Structure
```
credit_desk/
├── app.py               ← FastAPI backend (all routes)
├── database.py           ← PostgreSQL database operations
├── scoring.py            ← Credit scoring engine
├── payslip_check.py      ← Payslip PDF fraud check (forensics + Gemini)
├── requirements.txt      ← Python dependencies
├── .env                  ← Environment variables
├── test.py               ← AA API test script
└── static/
    └── index.html        ← Frontend SPA
```

## Setup & Run

### 1. Install dependencies
```bash
pip install -r requirements.txt
```

### 2. Configure environment
Create a `.env` file with:
```
AA_agf_username=<your_finsense_username>
AA_agf_password=<your_finsense_password>
DATABASE_URL=<your_postgresql_url>

# Payslip Check (optional — without a key the verdict comes from file checks only)
GEMINI_API_KEY=<from aistudio.google.com>
# GEMINI_MODELS=a,b,c                        # optional — models tried in order when one is busy (default: gemini-3.5-flash-lite,
                                             # gemini-3.1-flash-lite, gemini-2.5-flash)
GEMINI_SEND_PDF=0                            # 0 = Gemini gets only the salary lines, names/IDs removed (free tier OK).
                                             # 1 = Gemini gets the whole PDF (adds a visual check). Set to 1 ONLY
                                             # after enabling billing — the free tier forbids personal data.
```

### 3. Start the server
```bash
uvicorn app:app --host 0.0.0.0 --port 5000 --reload
```

### 4. Open in browser
```
http://localhost:5000
```

### 5. API Documentation (auto-generated)
```
http://localhost:5000/docs
```

## Key Features

- **Loan Calculator** — Compute interest, GST, processing fees, and total repayment
- **Payslip Check** — Upload a payslip PDF (one or several months); first confirms it really is a payslip (bank statements, Form 16, offer letters, salary certificates, invoices are rejected), then checks metadata, editing tools, edit dates, overlays and fonts, finds the UAN (must be 12 digits) and PF number, then gives a GENUINE / NEEDS_REVIEW / PROBABLY_FAKE / FAKE verdict (unlocked or re-saved payslips with clean figures get NEEDS_REVIEW — medium risk — because the original file details are gone). It also re-checks gross/deductions/net pay, net pay in words and Indian payroll rules — Labour Codes 50% wage rule, HRA 40–50% of basic, PF 12% with the ₹15,000 → ₹25,000 ceiling (17 Sep 2026), ESI ₹21,000 / 0.75%, PT ≤ ₹2,500/yr, TDS mandatory above ₹12.75 lakh/yr, and (credit policy) PF required on gross above ₹1 lakh/month; attendance — paid / total / LOP days must be printed, fit the month, and LOP must reduce pay. Salary lines are sent with names/IDs removed (full PDF only with `GEMINI_SEND_PDF=1`). Rules live as constants at the top of `payslip_check.py`
- **Account Aggregator Integration** — Fetch encrypted bank statements via Finsense AA API (consent flow, FI request, data parsing)
- **Credit Scoring** — Weighted scoring model with income-bracket-based thresholds (CIBIL, EMI count, bounce count, residence type, etc.)
- **Customer Insights** — Search loan history across multiple products by PAN, name, or mobile; calculate behavior scores from disbursement & collection data
- **Bank Statement Storage** — Save, search, and view parsed bank statements

## API Endpoints

### Loan Calculator
| Route | Method | Description |
|-------|--------|-------------|
| `/calculate` | POST | Calculate loan summary (interest, fees, repayment) |

### Account Aggregator (Finsense)
| Route | Method | Description |
|-------|--------|-------------|
| `/api/login` | POST | Get auth token |
| `/api/consent-request` | POST | Create one-time consent |
| `/api/consent-request-plus` | POST | Create periodic consent |
| `/api/consent-status` | POST | Check consent approval |
| `/api/consent-details` | POST | Get consent metadata |
| `/api/fi-request` | POST | Request financial information |
| `/api/fi-status` | POST | Check FI fetch progress |
| `/api/fi-data-fetch` | POST | Download bank data |
| `/api/parse-fi-data` | POST | Parse XML statements to JSON |

### Credit Analysis
| Route | Method | Description |
|-------|--------|-------------|
| `/api/analyze-credit` | POST | Score customer and return approval/sanction decision |

### Customer Insights
| Route | Method | Description |
|-------|--------|-------------|
| `/api/ci-databases` | GET | List all product databases |
| `/api/ci-search` | POST | Search customer across products |
| `/api/behavior-score` | POST | Calculate behavior score from loan history |
| `/api/ci-upload` | POST | Upload disbursed & collection CSV files |
| `/api/ci-export` | POST | Export search results to CSV |

### Bank Statement Storage
| Route | Method | Description |
|-------|--------|-------------|
| `/api/save-statement` | POST | Save a fetched bank statement |
| `/api/search-statements` | POST | Search saved statements |
| `/api/get-statement/<id>` | GET | Retrieve full statement |
| `/api/delete-statement/<id>` | DELETE | Delete a statement |

## Tech Stack
- **Backend:** FastAPI + Uvicorn
- **Database:** PostgreSQL (hosted on Render)
- **Frontend:** HTML/CSS/JS (single-page app)
- **External API:** Finsense Account Aggregator

## Author
Created by **Anuj**
