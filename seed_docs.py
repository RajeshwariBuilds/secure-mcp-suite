from pathlib import Path

docs = Path("docs")
docs.mkdir(exist_ok=True)

(docs / "company_policy.md").write_text("""# Company Policy

## Leave Policy
Every employee gets 18 days of paid leave per year. Unused leave up to 5 days can be carried forward to the next year.
Sick leave is separate and allows 8 days per year with a doctor's note required after 2 consecutive days.

## Work From Home
Employees can work from home up to 2 days per week with manager approval. Core hours are 11 AM to 4 PM and the employee must be reachable on chat.

## Expense Reimbursement
Travel and food expenses must be submitted within 30 days with original bills. Reimbursement is processed in the next monthly payroll cycle.
""", encoding="utf-8")

(docs / "security_guide.md").write_text("""# Security Guide

## Password Rules
Passwords must be at least 12 characters and include letters, numbers and symbols. Passwords expire every 90 days and cannot be reused.

## Multi-Factor Authentication
MFA is mandatory for email, the VPN and the admin dashboard. Use an authenticator app instead of SMS codes.

## Reporting a Security Incident
If you notice a phishing email, a lost laptop or suspicious account activity, report it to the security team within 1 hour using the incident form. Do not delete any evidence and do not forward the phishing email to colleagues.
""", encoding="utf-8")

(docs / "product_faq.md").write_text("""# Product FAQ

## Refund Policy
Products can be returned within 14 days of delivery for a full refund if they are unused and in original packaging. Refunds are credited to the original payment method in 5 to 7 business days.

## Shipping
Standard shipping takes 3 to 5 business days. Express shipping takes 1 to 2 business days and costs an extra 150 rupees. Orders above 999 rupees ship free.

## Warranty
Electronics come with a 1 year warranty covering manufacturing defects. Accidental damage and water damage are not covered.
""", encoding="utf-8")

print("docs/ ready: 3 files")