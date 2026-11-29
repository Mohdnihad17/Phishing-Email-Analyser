# Phishing Email Analysis

Cyber Security Internship – Task 2

This project has two parts:

1. **Manual analysis** of a real phishing email (Microsoft Office 365 impersonation).
2. **Phishing Email Analyzer**: a Python tool that automates the same checks and gives a risk score.

---

## Part 1: Manual Analysis

**Email analyzed**

- Subject: High-severity alert: Phish delivered due to tenant or user override
- From: microsoft@email-records.com
- Date/Time: 01/22/2021 at 4:22 PM

The email appears to be from Microsoft and warns the recipient about a security threat. It has a "View alert details" button and Office 365 branding to look real.

| No. | Indicator | Description |
| --- | --------- | ----------- |
| 1 | Fake sender email | `email-records.com` is not a Microsoft domain. Real Microsoft mail comes from `@microsoft.com`. |
| 2 | Urgent tone | "High-severity alert" pushes the reader to act fast. |
| 3 | Suspicious button | "View alert details" likely goes to a non-Microsoft site. Hovering over it would show the real URL. |
| 4 | Unclear details | The phrase "sent by Unknown to at" is vague and badly written. |
| 5 | No personalization | The email does not use the recipient's name, so it was sent in bulk. |
| 6 | Mimicked branding | Microsoft logos and design are copied to look legitimate. |

---

## Part 2: Phishing Email Analyzer (Python)

A command-line tool that reads an `.eml` file and checks it for common phishing signs.
It uses only the Python standard library. No installation needed (Python 3.8+).

### What it checks

| Area | Checks |
| ---- | ------ |
| Sender | Email mentions a brand (Microsoft, PayPal, Google, SBI, HDFC...) but the sender domain is not that brand's |
| Links | Raw IP address, `@` trick, punycode, URL shorteners, too many subdomains, http (not https), lookalike domains (`paypa1-secure.com`), link text that shows one site but goes to another, link going to an unrelated domain |
| Language | Urgent or threatening words, requests for passwords/OTP/card details, generic greetings ("Dear customer") |
| Attachments | Risky file types (`.exe`, `.js`, `.scr`, `.zip`...) and double extensions (`invoice.pdf.exe`) |
| Headers | Reply-To or Return-Path domain different from From, SPF / DKIM / DMARC failures |

Each indicator type adds points. The total (max 100) gives a level: **LOW** (under 25), **MEDIUM** (25 to 54), **HIGH** (55 and above).

### How to run

```bash
git clone https://github.com/Mohdnihad17/Phishing-Email-Analysis.git
cd Phishing-Email-Analysis

python phishing_analyzer.py samples/phishing_microsoft.eml
python phishing_analyzer.py samples/legit_newsletter.eml
python phishing_analyzer.py samples/phishing_microsoft.eml --json
```

To analyze your own email: in Gmail open the email, click the three dots, choose **Download message**, and run the tool on the `.eml` file.

### Example output

```
Risk    : 100/100  (HIGH)
1. Brand impersonation  (+30)
   Email mentions 'microsoft' but the sender domain is 'email-records.com'...
2. Urgent language  (+15)
3. Unencrypted link (http)  (+5)
4. Lookalike link domain  (+25)
5. Reply-To mismatch  (+15)
6. Failed email authentication  (+25)
```

### Run the tests

```bash
python -m unittest discover -s tests -v
```

### Project structure

```
phishing_analyzer.py        the analyzer
samples/
  phishing_microsoft.eml    sample phishing email (rebuilt from the email in Part 1)
  legit_newsletter.eml      normal email, should score LOW
tests/test_analyzer.py      unit tests
```

### Limitations

- Rule-based: it can miss new tricks and can flag some real emails (false positives).
- Brand checks cover a small list of brands. Add more in the `BRANDS` dictionary.
- It does not open links or check domain age or reputation.
- The sample `.eml` files are rebuilt for testing. Headers and link in `phishing_microsoft.eml` are examples, not the original email's.

### Ideas for next steps

- Check links against VirusTotal or URLScan
- Parse more header fields (Received chain)
- Simple web page to paste an email and see the result

---

## Key Concepts Learned

- Spotting phishing patterns: spoofed domains, urgency, generic content
- How social engineering works in phishing
- Why sender and link verification matters. Branding alone does not prove an email is real.
- Turning manual analysis into a repeatable tool

---

**Submitted by:** Mohammed Nihad, Royal College of Engineering and Technology
