#!/usr/bin/env bash
#
# ScamDefy — Get FREE API Keys in 5 Minutes ⚡
#
# This script opens all the API key signup links in your browser.
# Open the ScamDefy Options page in Chrome when done!
#

echo "🛡️  ScamDefy API Key Setup"
echo "=========================="
echo ""
echo "Opening API key signup pages in your browser..."
echo "Complete each form, copy your key, and paste into the Extension Options Page"
echo ""
echo "1️⃣  Google Gemini (REQUIRED - 1 min)"
echo "   Opening: https://aistudio.google.com/app/apikey"
open "https://aistudio.google.com/app/apikey" 2>/dev/null || xdg-open "https://aistudio.google.com/app/apikey" 2>/dev/null || start "https://aistudio.google.com/app/apikey"

sleep 2

echo "2️⃣  Google Safe Browsing (OPTIONAL - 2 min)"
echo "   Opening: https://console.cloud.google.com"
open "https://console.cloud.google.com" 2>/dev/null || xdg-open "https://console.cloud.google.com" 2>/dev/null || start "https://console.cloud.google.com"

sleep 2

echo "3️⃣  IPQualityScore (OPTIONAL - 2 min)"
echo "   Opening: https://www.ipqualityscore.com/create-account"
open "https://www.ipqualityscore.com/create-account" 2>/dev/null || xdg-open "https://www.ipqualityscore.com/create-account" 2>/dev/null || start "https://www.ipqualityscore.com/create-account"

sleep 2

echo "4️⃣  VirusTotal (OPTIONAL - 2 min)"
echo "   Opening: https://www.virustotal.com/gui/join-us"
open "https://www.virustotal.com/gui/join-us" 2>/dev/null || xdg-open "https://www.virustotal.com/gui/join-us" 2>/dev/null || start "https://www.virustotal.com/gui/join-us"

echo ""
echo "✅ Setup pages opened!"
echo ""
echo "Next steps:"
echo "1. Complete signup for each service that opens"
echo "2. Copy your API keys"
echo "3. Open the ScamDefy Options Page in Chrome"
echo "4. Paste keys into the corresponding fields"
echo "5. Click Save Configuration"
echo ""
echo "Questions? See API_KEYS_SETUP.md"
