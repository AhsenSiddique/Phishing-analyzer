"""
Generates a realistic synthetic phishing email sample for demo/testing.
"""

import os

SAMPLE_EML = """\
From: "PayPal Security" <security@paypa1-secure-verify.com>
Reply-To: harvest@phish-collect.xyz
To: victim@example.com
Subject: [URGENT] Your PayPal account has been limited - Immediate Action Required
Date: Mon, 15 Nov 2024 03:22:11 +0000
Message-ID: <fake123@paypa1-secure-verify.com>
MIME-Version: 1.0
Content-Type: multipart/mixed; boundary="boundary123"
Authentication-Results: mx.example.com;
    spf=fail (sender IP 185.220.101.45 is not permitted) smtp.mailfrom=paypa1-secure-verify.com;
    dkim=fail header.d=paypa1-secure-verify.com;
    dmarc=fail action=none header.from=paypa1-secure-verify.com
X-Mailer: PHPMailer 5.2.27
Received: from phish-host.ru (185.220.101.45) by mx.example.com
Received: from localhost by phish-host.ru

--boundary123
Content-Type: text/plain; charset=UTF-8

Dear PayPal Customer,

We have detected unusual sign-in activity on your account. Your account has been temporarily suspended.

IMMEDIATE ACTION REQUIRED: Verify your account within 24 hours or your account will be closed permanently.

Please click the link below to verify your identity and restore access:

http://paypa1-secure-verify.com/account/verify?token=abc123&redirect=https://paypal.com
http://bit.ly/3xPaypalVerify
http://secure-login-verify.com/restore?user=victim@example.com

If you do not confirm your account details immediately, we will be forced to suspend your account indefinitely.

This is your final notice.

PayPal Security Team

--boundary123
Content-Type: text/html; charset=UTF-8

<html><body>
<p>Dear PayPal Customer,</p>
<p><strong>URGENT:</strong> We detected unusual sign-in activity. Your account will be closed if you don't act now.</p>
<p>Verify your account: <a href="http://paypa1-secure-verify.com/account/verify?token=abc123">Click Here to Restore Access</a></p>
<p>Limited time — expires today.</p>
<p>Update your password immediately to avoid permanent suspension.</p>
</body></html>

--boundary123
Content-Type: application/vnd.ms-excel.sheet.macroEnabled.12
Content-Disposition: attachment; filename="Invoice_Nov2024.xlsm"
Content-Transfer-Encoding: base64

UEsDBBQABgAIAAAAIQBi7p1oXgEAAJAEAAATAAgCW0NvbnRlbnRfVHlwZXNdLnhtbCCiBAIo
oAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA

--boundary123--
"""

os.makedirs("samples", exist_ok=True)
with open("samples/phishing_sample.eml", "w") as f:
    f.write(SAMPLE_EML)

print("[+] Sample phishing email written to samples/phishing_sample.eml")
print("    Run: python phishing_analyzer.py samples/phishing_sample.eml")
