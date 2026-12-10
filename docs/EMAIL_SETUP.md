# Email Notification Setup (Windows & SMTP) — Smart Campus Shield AI

Smart Campus Shield AI sends outbound incident alerts to assigned faculty (or fallback Lab Administrators) using Python's `smtplib` with **STARTTLS**.

---

## 1. Configuring Gmail with an App Password (Recommended for Testing)

Do **not** use your regular Gmail password. Instead, generate a 16-character App Password:

1. Enable **2-Step Verification** on your Google Account.
2. Go to **Google Account → Security → App passwords**.
3. Create an App Password named `Smart Campus Shield` and copy the 16-character password.

---

## 2. Setting Environment Variables in `server/.env`

Open `server/.env` (never commit `.env` to Git) and configure:

```env
SMTP_HOST=smtp.gmail.com
SMTP_PORT=587
SMTP_USER=your.address@gmail.com
SMTP_PASSWORD=your-16-char-app-password
SMTP_FROM=your.address@gmail.com
APP_BASE_URL=http://127.0.0.1:5000
```

*(For a college SMTP relay, replace `SMTP_HOST`, `SMTP_PORT`, and credentials with your institution's relay details.)*

---

## 3. Behavior When SMTP Is Not Configured

- The server continues running normally.
- Outbound notifications are recorded in `email_logs` with status `skipped:smtp_not_configured` (never falsely marked as sent).
- The Admin Dashboard displays a clear warning banner until valid `SMTP_*` values are configured.

---

## 4. Verifying Delivery

1. Restart the Flask server (`.\.venv\Scripts\python.exe run.py`).
2. Sign in as **Super Admin** or **College Admin** and open **Notifications** (`/notifications`).
3. Enter your email address under **Send Test Email** and submit.
4. Confirm you receive the email and that `/notifications` records `sent` (or use **Resend** if a transient failure occurred).
