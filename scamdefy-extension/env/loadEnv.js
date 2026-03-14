/**
 * loadEnv.js — Environment Variable Loader (Development)
 *
 * Reads from a local .env file when the extension is unpacked in development mode.
 * This is meant strictly as a fallback when keys aren't yet stored in chrome.storage.sync.
 */

export async function loadEnv() {
    const envVars = {};
    try {
        const url = chrome.runtime.getURL('.env');
        const response = await fetch(url);
        
        if (!response.ok) {
            console.log('[ScamDefy] No .env file found. This is normal in production.');
            return envVars;
        }

        const text = await response.text();
        const lines = text.split('\n');

        for (const line of lines) {
            const trimmed = line.trim();
            // Ignore comments and empty lines
            if (!trimmed || trimmed.startsWith('#')) continue;

            // Handle Key=Value mapping
            const equalsIndex = trimmed.indexOf('=');
            if (equalsIndex !== -1) {
                let key = trimmed.slice(0, equalsIndex).trim();
                let value = trimmed.slice(equalsIndex + 1).trim();

                // Remove surrounding quotes if present
                if ((value.startsWith('"') && value.endsWith('"')) || 
                    (value.startsWith("'") && value.endsWith("'"))) {
                    value = value.slice(1, -1);
                }
                
                // Map VITE_ prefixed variables to matching APP config names if needed
                if (key === 'VITE_GEMINI_API_KEY') key = 'GEMINI_API_KEY';
                if (key === 'VITE_GOOGLE_SAFE_BROWSING_KEY') key = 'GOOGLE_SAFE_BROWSING_KEY';
                if (key === 'VITE_IPQUALITYSCORE_KEY') key = 'IPQUALITYSCORE_KEY';
                if (key === 'VITE_VIRUSTOTAL_KEY') key = 'VIRUSTOTAL_KEY';
                if (key === 'VITE_BACKEND_URL') key = 'BACKEND_URL';
                
                envVars[key] = value;
            }
        }
        console.log('[ScamDefy] Loaded keys from .env file successfully.');
        return envVars;
    } catch (err) {
        console.log('[ScamDefy] Could not load .env file:', err.message);
        return envVars;
    }
}
