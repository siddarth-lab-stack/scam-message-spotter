"""Generates clearly tagged synthetic Indian scam and legitimate messages for training."""
from __future__ import annotations

import json
from pathlib import Path

OUT_PATH = Path(__file__).resolve().parent / "indian_synthetic.jsonl"

RECORDS = [
    # Legitimate Indian OTP, bank, delivery, and daily messages
    ("legitimate", "en", "sms", "otp_login", "482913 is your OTP for login. Do not share it with anyone."),
    ("legitimate", "en", "sms", "otp_login", "739201 is your one-time password for net banking login. Never share OTP with anyone."),
    ("legitimate", "en", "sms", "otp_upi", "819204 is the OTP for your UPI transaction of Rs 450. Do not share this code with anybody."),
    ("legitimate", "en", "sms", "otp_card", "Your card verification OTP is 552190. Bank staff will never ask for your OTP or PIN."),
    ("legitimate", "en", "sms", "delivery", "Your order is out for delivery today. Track it in the app."),
    ("legitimate", "en", "sms", "delivery", "Your package has been shipped and will arrive tomorrow. Check status in your account."),
    ("legitimate", "en", "sms", "delivery", "Delivery partner is on the way with your parcel. Share the delivery PIN only at your doorstep."),
    ("legitimate", "en", "sms", "bank_alert", "Rs 1,250.00 debited from your A/c XX4321 via UPI on 28-12-26. Available balance Rs 18,400.50."),
    ("legitimate", "en", "sms", "bank_alert", "INR 5,000.00 credited to your savings account XX8812 by IMPS. Thank you for banking with us."),
    ("legitimate", "en", "sms", "bank_alert", "Your monthly bank statement for December is ready in the official mobile banking app."),
    ("legitimate", "en", "sms", "appointment", "Reminder: your dental appointment is confirmed for tomorrow at 10:30 AM."),
    ("legitimate", "en", "whatsapp", "casual", "Hi, reached the station safely. Will call you once I get home."),
    ("legitimate", "en", "whatsapp", "casual", "Please bring milk and bread on your way back from office."),
    ("legitimate", "hinglish", "whatsapp", "casual_hi", "Bhai shaam ko 7 baje milte hain chai pe."),
    ("legitimate", "hinglish", "sms", "otp_hi", "Aapka login OTP 664120 hai. Kripya ise kisi ke saath share na karein."),
    ("legitimate", "hi", "sms", "otp_dev", "आपका लॉगिन ओटीपी 512098 है। इसे किसी के साथ साझा न करें।"),
    ("legitimate", "en", "sms", "bill_paid", "Thank you! Your electricity bill payment of Rs 1,420 has been received."),
    ("legitimate", "en", "sms", "ticket", "Your train ticket PNR 4521890123 is confirmed for Coach B2 Seat 34."),

    # Synthetic Indian scam templates (tagged synthetic=True)
    ("scam", "en", "sms", "kyc_phish", "Your SBI account will be blocked today. Update KYC: http://sbi-kyc-update.example/login"),
    ("scam", "en", "sms", "kyc_phish", "Dear customer your HDFC PAN KYC expired. Account suspended tonight update at http://hdfc-pan.example/verify"),
    ("scam", "en", "sms", "kyc_phish", "SIM card will be deactivated within 2 hours. Complete re-KYC immediately: http://sim-kyc.example"),
    ("scam", "en", "whatsapp", "upi_qr", "To receive ₹2,000 cashback, scan this QR and enter your UPI PIN."),
    ("scam", "en", "whatsapp", "upi_qr", "Buyer sent payment request on OLX. Scan QR code and enter UPI PIN to receive Rs 15,000."),
    ("scam", "en", "sms", "otp_theft", "Sir, I sent money by mistake. Please share the OTP you received."),
    ("scam", "en", "whatsapp", "otp_theft", "I mistakenly transferred Rs 3000 to your number. Forward the OTP code so I can reverse it."),
    ("scam", "en", "sms", "lottery_fee", "Congratulations! You won ₹25 lakh. Pay a ₹5,000 processing fee to claim."),
    ("scam", "en", "whatsapp", "lottery_fee", "KBC Lucky Draw Winner! You won Rs 10 lakh prize. Deposit Rs 2,500 registration charge now."),
    ("scam", "en", "whatsapp", "task_job", "Work from home: earn ₹5,000 daily by liking videos. Message us on Telegram."),
    ("scam", "en", "whatsapp", "task_job", "Part-time job: rate hotels and earn Rs 3000 per day. Ping our manager on Telegram."),
    ("scam", "en", "whatsapp", "digital_arrest", "Your parcel is held and a police case is filed. Pay the fine now on this video call."),
    ("scam", "en", "whatsapp", "digital_arrest", "CBI cyber cell notice: your Aadhaar is linked to illegal parcel. Join video call for digital arrest clearance."),
    ("scam", "en", "whatsapp", "new_num", "Hi Mum, this is my new number. Send ₹10,000 urgently."),
    ("scam", "en", "whatsapp", "new_num", "Dad I lost my phone, this is my new number. Please transfer Rs 8,000 immediately."),
    ("scam", "en", "sms", "apk_install", "Download and install customer-support.apk and open AnyDesk for your refund."),
    ("scam", "hinglish", "sms", "kyc_hinglish", "Aapka bank khata aaj band ho jayega, turant apna OTP aur PIN bhejo."),
    ("scam", "hinglish", "whatsapp", "prize_hinglish", "Badhai ho aapne 15 lakh ka inam jeeta hai, claim karne ke liye 2000 processing fee bheje."),
]


def main() -> None:
    with OUT_PATH.open("w", encoding="utf-8") as fh:
        for idx, (label, lang, channel, template_group, text) in enumerate(RECORDS):
            row = {
                "id": f"syn-{idx+1:04d}",
                "text": text,
                "label": label,
                "language": lang,
                "channel": channel,
                "source": "synthetic_indian_seed",
                "synthetic": True,
                "template_group": template_group,
            }
            fh.write(json.dumps(row, ensure_ascii=False) + "\n")
    print(f"Wrote {len(RECORDS)} synthetic records to {OUT_PATH}")


if __name__ == "__main__":
    main()
