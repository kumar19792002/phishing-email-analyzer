"""Build the three sample emails in samples/. All domains are fictional (.example)."""
from email.message import EmailMessage
from pathlib import Path

out = Path(__file__).resolve().parents[1] / "samples"
out.mkdir(exist_ok=True)

# 1. Legitimate IT newsletter
m = EmailMessage()
m["Return-Path"] = "<bounce@mail.contoso.example>"
m["Received"] = "from mail.contoso.example (mail.contoso.example [203.0.113.10]) by mx.baruch.example; Mon, 7 Dec 2026 09:00:03 -0500"
m["Authentication-Results"] = "mx.baruch.example; spf=pass smtp.mailfrom=contoso.example; dkim=pass header.d=contoso.example; dmarc=pass header.from=contoso.example"
m["From"] = "Contoso IT Team <it-news@contoso.example>"
m["To"] = "student@baruch.example"
m["Subject"] = "December IT newsletter: new Wi-Fi in the library"
m["Date"] = "Mon, 7 Dec 2026 09:00:00 -0500"
m.set_content("Hi everyone,\n\nThe library now has faster Wi-Fi. Details are on our help page:\nhttps://help.contoso.example/wifi\n\nThanks,\nContoso IT")
(out / "legit_newsletter.eml").write_bytes(bytes(m))

# 2. PayPal look-alike credential phishing
m = EmailMessage()
m["Return-Path"] = "<mailer@bulk-sender.example>"
m["Received"] = "from unknown (vps-44.host.example [198.51.100.77]) by mx.baruch.example; Tue, 8 Dec 2026 02:13:44 -0500"
m["Authentication-Results"] = "mx.baruch.example; spf=fail smtp.mailfrom=paypa1-support.example; dkim=none; dmarc=fail header.from=paypa1-support.example"
m["From"] = "PayPal Security <service@paypa1-support.example>"
m["Reply-To"] = "paypal.helpdesk.team@freemail.example"
m["To"] = "student@baruch.example"
m["Subject"] = "URGENT: Your account will be suspended"
m["Date"] = "Tue, 8 Dec 2026 02:13:40 -0500"
m.set_content("We noticed unusual activity. Verify your account within 24 hours or it will be suspended.\nhttp://198.51.100.77/paypal/login")
m.add_alternative("""<html><body>
<p>We noticed <b>unusual activity</b> on your account.</p>
<p>Please <a href="http://paypa1-support.example.top/verify?id=8812">https://www.paypal.com/signin</a> within 24 hours
or your account will be suspended.</p>
<p>Or use this link: <a href="https://bit.ly/3xYzAbc">Confirm your identity</a></p>
</body></html>""", subtype="html")
m.add_attachment(b"<html><form action='http://198.51.100.77/collect'>fake login</form></html>",
                 maintype="text", subtype="html", filename="PayPal_Secure_Login.html")
(out / "paypal_lookalike.eml").write_bytes(bytes(m))

# 3. Fake invoice with macro attachment
m = EmailMessage()
m["Return-Path"] = "<billing@acme-supplies.example>"
m["Received"] = "from mail.acme-supplies.example (mail.acme-supplies.example [192.0.2.55]) by mx.baruch.example; Wed, 9 Dec 2026 11:30:12 -0500"
m["Authentication-Results"] = "mx.baruch.example; spf=softfail smtp.mailfrom=acme-supplies.example; dkim=none; dmarc=none"
m["From"] = "Accounts Receivable <billing@acme-supplies.example>"
m["To"] = "student@baruch.example"
m["Subject"] = "Invoice attached - payment failed"
m["Date"] = "Wed, 9 Dec 2026 11:30:00 -0500"
m.set_content("Hello,\n\nYour last payment failed. Invoice attached. Please enable editing to view it.\n\nRegards")
m.add_attachment(b"PK\x03\x04 fake macro document bytes", maintype="application",
                 subtype="vnd.ms-word.document.macroEnabled.12", filename="Invoice_10432.pdf.docm")
(out / "fake_invoice.eml").write_bytes(bytes(m))
print("samples written")
