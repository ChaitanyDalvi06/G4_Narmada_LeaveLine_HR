# Narmada Polymers – LeaveLine HR Leave System (Group 4)

**Training application, ITM Secure Application Development course.**
You'll work on this app for the whole subject. Treat it as your company's real product.

## About Narmada Polymers
Narmada Polymers Ltd makes plastic packaging film at two plants near Vadodara and employs about 1,100 people.
Leave used to be applied for on paper forms. **LeaveLine** replaced the forms last year.
Employees apply for casual, sick and earned leave and see their balances.
Managers approve or reject leave for the people who report to them.
HR sees every request and every employee, and creates accounts for new joiners.
A JSON API (`/api/v1/...`) serves the upcoming mobile app for shop-floor staff.

The system stores PAN numbers, salaries and leave reasons (sometimes medical), which are personal data under the DPDP Act 2023. Leave balances are also money: unused earned leave is paid out when someone leaves the company.

## Run it (5 minutes)
**Mac / Linux (AWS lab):**
```bash
cd G4_Narmada_LeaveLine
python3 -m venv venv
source venv/bin/activate
python3 -m pip install -r requirements.txt
python3 app.py
```

**Windows (PowerShell):**
```powershell
cd G4_Narmada_LeaveLine
python3 -m venv venv
venv\Scripts\activate
python3 -m pip install -r requirements.txt
python3 app.py
```
Open **http://127.0.0.1:5050** in your browser.
To reset all data, stop the app (Ctrl+C), delete `leave.db` and start it again.
If port 5050 is busy, choose another: `PORT=5051 python3 app.py` (Mac/Linux) or `$env:PORT=5051; python app.py` (Windows).

> Always use `python -m pip …` rather than plain `pip` – it also works on machines where security policies block `pip.exe`.
> The app only listens on your own machine. Never host it on a public server.

## Test accounts
| Role | Username | Password | Reports to |
|---|---|---|---|
| Employee (Production) | deepak | Deepak@123 | anil |
| Employee (Production) | sunita | Sunita@123 | anil |
| Employee (Quality) | irfan | Irfan@123 | farah |
| Manager (Production) | anil | Manager@123 | HR |
| Manager (Quality) | farah | Manager@123 | HR |

There is no self sign-up: HR creates new accounts.

## How leave works
1. The employee applies with a leave type, dates, number of days and a reason.
2. Their manager approves or rejects it. Managers apply for their own leave like anyone else, and HR approves it.
3. When leave is approved, the days are taken off the employee's balance.

## Map of the app
| URL | What it does |
|---|---|
| `/login`, `/logout` | Sign in, sign out |
| `/employee` | My balances, apply for leave, my requests (every role has this page) |
| `POST /apply` | Submit a leave request |
| `/profile/<employee_id>` | Employee profile |
| `/manager` | Requests from my team, approve / reject |
| `POST /leave/decide` | Approve or reject a request |
| `/hr` | All requests, all employees, add a new joiner (HR only) |
| `POST /api/v1/login` | JSON login: `{"username": "...", "password": "..."}` |
| `GET /api/v1/leaves/<id>` | One leave request (JSON) |
| `GET /api/v1/employees/<id>` | One employee record (JSON) |

## Files
- `app.py`: all application logic (about 290 lines)
- `templates/`: HTML pages (Jinja2)
- `leave.db`: SQLite database, created on first run

## Ground rules
1. Test only your own copy running on `127.0.0.1`.
2. Keep every change in Git so you can show "before vs after".
3. You may use AI tools, but every team member must be able to explain any line you changed.
