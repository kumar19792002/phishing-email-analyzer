# Email Analysis Report

*Generated 2026-12-10 12:43*

## Verdict: LIKELY PHISHING (risk score 215)

## Email details

| Field | Value |
|---|---|
| From | PayPal Security &lt;service@paypa1-support.example&gt; |
| Reply-To | paypal.helpdesk.team@freemail.example |
| Return-Path | mailer@bulk-sender.example |
| Subject | URGENT: Your account will be suspended |
| Date | Tue, 08 Dec 2026 02:13:40 -0500 |
| SPF / DKIM / DMARC | fail / none / fail |
| Mail server hops | 1 |
| Origin IP | 198.51.100.77 |

## Findings

| Points | Check | Detail |
|---|---|---|
| 30 | Lookalike domain | Sender domain 'paypa1-support.example' imitates 'paypal'. |
| 25 | Link text mismatch | Link text shows 'https://www.paypal.com/signin' but goes to paypa1-support.example.top. |
| 25 | Risky attachment | 'PayPal_Secure_Login.html' is a file type often used to deliver malware. |
| 20 | SPF | SPF result is 'fail': the sending server is not authorized for paypa1-support.example. |
| 20 | DMARC | DMARC failed for paypa1-support.example. |
| 20 | IP-address link | Link points to a raw IP address: http://198.51.100.77/paypal/login |
| 15 | Display-name spoofing | Display name says 'PayPal Security' but the email comes from paypa1-support.example. |
| 15 | Reply-To mismatch | Replies go to paypal.helpdesk.team@freemail.example, not to the sender's domain paypa1-support.example. |
| 15 | Urgent language | Uses pressure phrases: urgent, verify your account, account will be suspended, suspended, unusual activity |
| 10 | Risky domain ending | Link uses a domain ending often abused in phishing: paypa1-support.example.top |
| 10 | Shortened link | Link uses a URL shortener that hides the real destination: https://bit.ly/3xYzAbc |
| 5 | DKIM | No DKIM signature. |
| 5 | Return-Path mismatch | Bounce address mailer@bulk-sender.example is a different domain from paypa1-support.example. |

## Links found

- `http://198.51.100.77/paypal/login`
- `http://paypa1-support.example.top/verify?id=8812`
- `https://www.paypal.com/signin`
- `https://bit.ly/3xYzAbc`

## Attachments

| File | Type | Size | SHA-256 | Risky type |
|---|---|---|---|---|
| PayPal_Secure_Login.html | text/html | 74 B | `a14b9fa096bdac5e...` | yes |

## What to do

1. Do not click links, open attachments or reply.
1. Report it to the security team and delete it.
1. If anyone clicked or entered a password, reset that password and enable MFA right away.
1. Block the sender domain and the link domains at the email gateway.
