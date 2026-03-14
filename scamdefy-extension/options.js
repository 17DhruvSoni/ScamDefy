// options.js — Handles loading and saving API keys via Chrome options UI

document.addEventListener('DOMContentLoaded', () => {
    // 1. Load existing keys securely from chrome.storage.sync
    chrome.storage.sync.get([
        'GEMINI_API_KEY',
        'GOOGLE_SAFE_BROWSING_KEY',
        'IPQUALITYSCORE_KEY',
        'VIRUSTOTAL_KEY'
    ], (result) => {
        if (result.GEMINI_API_KEY) document.getElementById('geminiKey').value = result.GEMINI_API_KEY;
        if (result.GOOGLE_SAFE_BROWSING_KEY) document.getElementById('safeBrowsingKey').value = result.GOOGLE_SAFE_BROWSING_KEY;
        if (result.IPQUALITYSCORE_KEY) document.getElementById('ipqsKey').value = result.IPQUALITYSCORE_KEY;
        if (result.VIRUSTOTAL_KEY) document.getElementById('vtKey').value = result.VIRUSTOTAL_KEY;
    });
});

// 2. Save keys properly
document.getElementById('optionsForm').addEventListener('submit', (e) => {
    e.preventDefault();
    const btn = document.getElementById('saveBtn');
    const status = document.getElementById('statusMessage');
    
    btn.textContent = 'Saving...';
    btn.disabled = true;

    const keys = {
        GEMINI_API_KEY: document.getElementById('geminiKey').value.trim(),
        GOOGLE_SAFE_BROWSING_KEY: document.getElementById('safeBrowsingKey').value.trim(),
        IPQUALITYSCORE_KEY: document.getElementById('ipqsKey').value.trim(),
        VIRUSTOTAL_KEY: document.getElementById('vtKey').value.trim()
    };

    chrome.storage.sync.set(keys, () => {
        btn.textContent = 'Save Configuration';
        btn.disabled = false;
        
        status.textContent = '✅ Settings saved successfully!';
        status.className = 'status success';
        status.style.display = 'block';
        
        setTimeout(() => {
            status.style.display = 'none';
            status.className = 'status';
        }, 3000);
        
        // Optional: Send message to background to re-initialize immediately if needed
        chrome.runtime.sendMessage({ type: 'CONFIG_UPDATED' }).catch(() => {});
    });
});
