# ScamDefy API Keys & Setup Guide

## 🚀 Quick Start (2 minutes)

### Step 1: Get Google Gemini API Key (REQUIRED for AI explanations)
1. Go to: https://aistudio.google.com/app/apikey
2. Click **"Get API key"** button
3. Select **"Create new API key in default project"**
4. Copy the generated key

### Step 2: Configure the Key
1. Open the **ScamDefy Options Page** by either:
   - Right-clicking the ScamDefy extension icon and clicking **Options**
   - Alternatively, rename `.env.example` in the folder to `.env` and paste your key inside `VITE_GEMINI_API_KEY`.
2. Paste your copied key into the settings.
3. Click **Save Configuration**.

### That's it! ✅
Your extension now has AI-powered threat explanations.

---

## 📊 Optional API Keys (Recommended for Better Detection)

To get even better threat detection accuracy, add these FREE keys (takes 2-5 minutes each):

### 1. Google Safe Browsing ⭐ Recommended
**Why:** Official Google malware database, very accurate  
**Cost:** FREE (10,000 lookups per day)  
**Time:** 2 minutes

**Steps:**
1. Go to: https://console.cloud.google.com
2. Create a new project (or use existing)
3. Search for "**Safe Browsing API**"
4. Click **"ENABLE"**
5. Click **"+ CREATE CREDENTIALS"** → **API Key**
6. Copy the key
7. Add to your Extension Options settings or `.env` `VITE_GOOGLE_SAFE_BROWSING_KEY`.

### 2. IPQualityScore ⭐ Recommended
**Why:** IP reputation + domain behavior analysis  
**Cost:** FREE (5,000 requests per month)  
**Time:** 2 minutes

**Steps:**
1. Go to: https://www.ipqualityscore.com/create-account
2. Sign up (use any email)
3. Verify your email
4. Go to **Settings** → **API Dashboard**
5. Copy your API Key
6. Add to your Extension Options settings or `.env` `VITE_IPQUALITYSCORE_KEY`.

### 3. VirusTotal (Optional)
**Why:** Multi-engine malware scanning (checks 90+ antivirus engines)  
**Cost:** FREE (500 requests per day)  
**Time:** 2 minutes

**Steps:**
1. Go to: https://www.virustotal.com/gui/join-us
2. Sign up
3. Verify email
4. Go to **Settings** → **API Key**
5. Copy the key
6. Add to your Extension Options settings or `.env` `VITE_VIRUSTOTAL_KEY`.

---

## 🔐 What Data Works Without Keys?

These are **100% free** and require **NO API keys**:

✅ **URLHaus Database** (abuse.ch)
- 500,000+ known malware/phishing URLs
- Updated every 5 minutes
- Updated continuously

✅ **ThreatFox Database** (abuse.ch)
- Indicators of Compromise (IOCs)
- Malware family tracking

✅ **Local Heuristics**
- Domain age analysis (newly registered = risky)
- SSL certificate validation
- Suspicious login form detection
- Brand impersonation patterns

**Your extension works fully with JUST these free databases!**

---

## 🎯 How Scoring & Reasoning Works

### Scoring System
The system calculates a **0-100 risk score** by analyzing multiple signals:

| Signal | Weight | Example |
|--------|--------|---------|
| Google Safe Browsing flag | 35 pts | Site flagged as malware |
| URLHaus malware database | 30 pts | Site in known phishing database |
| VirusTotal scan (engines) | 25 pts | 5+ antivirus engines detect it |
| IPQualityScore risk | 20 pts | High reputation risk |
| Brand impersonation | 25 pts | Fake PayPal/Amazon/etc | 
| New domain (< 30 days) | 15 pts | Recently registered |
| Suspicious login form | 20 pts | Password form to wrong server |
| Invalid SSL | 15 pts | No HTTPS certificate |

### Risk Levels
```
Score 0-24   → LOW (Green) — Safe to visit
Score 25-49  → MEDIUM (Yellow) — Show warning
Score 50-74  → HIGH (Red) — Strong warning
Score 75+    → CRITICAL (Purple) — Full page block
```

### Reasoning/Explanation
When a threat is detected, the system:

1. **Detects signals** from multiple sources (URLHaus, Google, forms, etc.)
2. **Calculates score** using weighted algorithm
3. **Generates explanation** using:
   - **With Gemini AI:** Smart, human-friendly explanation explaining what the scam is, why it's dangerous, and what could happen
   - **Without Gemini:** Falls back to rule-based explanations (still detailed and helpful)

Example explanation:
> "This is a credential theft scam — a fake website designed to steal your login details. The login form on this page sends your username and password to criminals, not to a legitimate service. Your account could be compromised immediately if you proceed."

---

## 📋 Example .env File

```env
# Gemini for AI explanations
VITE_GEMINI_API_KEY=AIzaSyC_example_123...

# Optional but recommended
VITE_GOOGLE_SAFE_BROWSING_KEY=AIzaSyB_example_456...
VITE_IPQUALITYSCORE_KEY=abc123def456ghi789
VITE_VIRUSTOTAL_KEY=abcdef123456789xyz

VITE_BACKEND_URL=https://your-backend.onrender.com
```

---

## 🛡️ Security Notes

✅ **Safe:**
- Your API keys are stored **locally in your browser** only
- Keys are **never sent to ScamDefy servers**
- Only sent to the official APIs (Google, IPQualityScore, VirusTotal)
- Free tiers have sufficient quota for typical use

⚠️ **Best Practices:**
- Don't share your `.env` file! It's already in `.gitignore` to prevent leaks.
- Avoid committing keys into the repository directly.
- Use free tier keys (they have rate limits but are sufficient).

---

## ❓ Troubleshooting

### "AI explanation not loading"
→ Check that `GEMINI_API_KEY` is set in `config.js`  
→ Verify the key is valid in the Gemini API Studio

### "Risk score seems low for suspicious site"
→ Add more API keys (Google Safe Browsing, IPQualityScore) for better detection

### "Quota exceeded" message
→ You hit a free tier rate limit
→ Solution: Wait a few hours or upgrade to paid tier

### Extension not detecting threats
→ Check browser console for errors (Right-click → Inspect → Console)  
→ Ensure all detection modules are enabled in `config.js`

---

## 📞 Support

For issues or questions:
1. Check the plugin Options page to make sure your keys are saved securely.
2. Read the browser console for specific errors (`Right Click` -> `Inspect` -> `Console`).
3. Verify your API keys are correct in their respective dashboards.

Happy protecting! 🛡️
