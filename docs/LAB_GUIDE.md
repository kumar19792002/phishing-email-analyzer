# Lab Guide: Triage a Reported Phishing Email

**Lab:** my SOC home lab + my own mailbox · **Time:** about 45 minutes · **Skills:** email headers, SPF/DKIM/DMARC, URL analysis, attachment hashing, VirusTotal, incident notes

## Goal

Work a "user reported a suspicious email" ticket from start to finish, the way a SOC analyst does: collect the email, analyze it safely, decide a verdict, and write it up.

## Lab setup

| What | Used for |
|---|---|
| Kali Linux VM (192.168.56.101) or Ubuntu VM | Analyze the email **away from my main computer** |
| This repo | The analyzer |
| A phishing or spam email from my own junk folder | Real test data |
| VirusTotal free account (optional) | Reputation lookups |

> Rule: never open links or attachments from the email on my main computer. Work inside a VM.

## Step 1: Collect the email

Pick a spam or phishing email from **your own** junk folder and save it as `.eml`:

| Mail app | How to save as .eml |
|---|---|
| Outlook (desktop) | Drag the email to a folder, or File → Save As |
| Gmail | Open the email → ⋮ → **Download message** |
| Apple Mail | File → Save As → **Raw Message Source** |

Copy it into the VM (shared folder or `scp`).

📸 **Screenshot 1:** the email in your junk folder (blur your own address).

## Step 2: Look at the raw headers yourself first

```bash
grep -iE "^(from|reply-to|return-path|subject|authentication-results|received):" suspicious.eml
```

Write down what you think before running the tool:

| Question | My answer |
|---|---|
| Does the From domain match the Reply-To? | |
| What do SPF / DKIM / DMARC say? | |
| Where do the links really go? | |

## Step 3: Run the analyzer

```bash
python3 -m phishcheck suspicious.eml --report reports/triage.md
```

📸 **Screenshot 2:** the verdict and findings.

## Step 4: Check reputation (optional)

```bash
export VT_API_KEY="your-key"       # never commit or screenshot this
python3 -m phishcheck suspicious.eml --vt
```

Only hashes and URLs are sent to VirusTotal, never the file itself.

## Step 5: Compare with the samples

```bash
python3 -m phishcheck samples/*.eml
```

| Sample | Verdict | Main reasons |
|---|---|---|
| legit_newsletter.eml | Probably safe | SPF/DKIM/DMARC pass |
| paypal_lookalike.eml | Likely phishing | Look-alike domain, hidden link, HTML login attachment |
| fake_invoice.eml | Likely phishing | `.pdf.docm` double extension, SPF softfail |

## Step 6: Decide and respond

| Verdict | What a SOC would do |
|---|---|
| Likely phishing | Block sender and link domains, search other mailboxes for the same subject, reset passwords for anyone who clicked |
| Suspicious | Confirm with the sender through another channel |
| Probably safe | Close the ticket, thank the reporter |

## Done when

- [ ] Real email saved as `.eml` and analyzed inside a VM
- [ ] My own header notes match (or I understand why they don't) the tool's findings
- [ ] Triage note written (below)
- [ ] Screenshots added to `screenshots/` (no personal email addresses visible)

## Triage note (5 lines)

```
Ticket:      User-reported email "[subject]"
Verdict:     [Likely phishing / Suspicious / Safe] (score [n])
Evidence:    [top 3 findings]
Action:      [blocked domains / searched mailboxes / no action]
Lesson:      [one sentence]
```

## What I learned

- [How SPF, DKIM and DMARC work together]
- [The trick in your real email that was easiest to miss]
- [Why a "clean" score is not a guarantee]

## Share it

- **LinkedIn:** a screenshot of the findings (blur personal info) + "how I triage a phishing email in 5 minutes".
- **GitHub:** push your triage note, never the real email if it has personal data.
