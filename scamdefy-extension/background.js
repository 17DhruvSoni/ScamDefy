/**
 * background.js — ScamDefy Background Service Worker
 *
 * The central brain of the extension.
 * - Intercepts every tab URL update
 * - Orchestrates all detection modules
 * - Redirects to warning page when HIGH/CRITICAL threats are found
 * - Sends browser notifications
 * - Listens for messages from content.js
 */

import { scanURL } from './modules/urlDetection.js';
import { analyzePhishing, isWhitelisted } from './modules/phishingDetection.js';
import { checkVirusTotal } from './api/apiService.js';
import { calculateRiskScore, RISK_LEVELS } from './utils/riskScorer.js';
import { explainScam } from './modules/scamExplainer.js';
import { logThreat } from './utils/logger.js';
import { ensureInit, hasAPIKey, resetConfig } from './env/config.js';

console.log('[ScamDefy] 🛡️ Background service worker initialized');

// ─── STATE ─────────────────────────────────────────────────────────────────────
// Track recently scanned URLs to avoid re-scanning on every minor navigation
const recentlyScanned = new Map(); // url -> {result, timestamp}
const SCAN_CACHE_MS = 2000; // 2 seconds de-duplication to prevent double-firings without aggressive stale caching

// URLs to skip scanning (extension pages, local pages, etc.)
const SKIP_PATTERNS = [
    /^chrome:\/\//,
    /^chrome-extension:\/\//,
    /^about:/,
    /^data:/,
    /^file:\/\//,
    /^moz-extension:\/\//,
];

// ─── HELPERS ───────────────────────────────────────────────────────────────────

/**
 * Check if a URL should be skipped from scanning.
 * @param {string} url
 * @returns {boolean}
 */
function shouldSkipURL(url) {
    if (!url) return true;
    return SKIP_PATTERNS.some(p => p.test(url));
}

/**
 * Build the warning page URL with threat data encoded in query params.
 * @param {string} originalUrl
 * @param {object} threatInfo
 * @returns {string}
 */
function buildWarningPageURL(originalUrl, threatInfo) {
    const warningPage = chrome.runtime.getURL('ui/warning.html');
    const params = new URLSearchParams({
        blocked: originalUrl,
        level: threatInfo.riskLevel || 'HIGH',
        score: String(threatInfo.score || 0),
        type: threatInfo.scamType || 'Suspicious Website',
        explanation: threatInfo.explanation || '',
        id: threatInfo.logId || '',
    });
    return `${warningPage}?${params.toString()}`;
}

/**
 * Send a Chrome browser notification with a title, message body, and optional context items.
 * @param {string} title
 * @param {string} message
 * @param {string} [notifId]
 */
function sendNotification(title, message, notifId = `scamdefy_${Date.now()}`) {
    chrome.notifications.create(notifId, {
        type: 'basic',
        iconUrl: 'data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mP8z8BQDwAEhQGAhKmMIQAAAABJRU5ErkJggg==',
        title,
        message,
        priority: 2,
        requireInteraction: true,  // Keep visible until user dismisses
    });
}

// ─── CORE SCAN PIPELINE ────────────────────────────────────────────────────────

/**
 * Run the full ScamDefy scan pipeline on a URL.
 * @param {string} url
 * @param {object} [contentSignals] — optional signals from content.js
 * @returns {Promise<object>} — full threat analysis result
 */
async function runFullScan(url, contentSignals = {}) {
    console.log('[ScamDefy] 🔍 Starting full scan for:', url);
    
    // Check cache first
    const cached = recentlyScanned.get(url);
    if (cached && (Date.now() - cached.timestamp) < SCAN_CACHE_MS) {
        console.log('[ScamDefy] ✓ Using cached result for:', url);
        return cached.result;
    }

    try {
        let hostname = null;
        try { hostname = new URL(url).hostname; } catch { /* skip */ }
        console.log('[ScamDefy] 📍 Hostname:', hostname);

        // ── Fast-Path for Trusted Domains (Zero API Cost) ──
        if (hostname && isWhitelisted(hostname)) {
            console.log('[ScamDefy] ✅ Domain is in trusted whitelist:', hostname);
            const safeResult = {
                url,
                hostname,
                shouldAlert: false,
                riskLevel: RISK_LEVELS.LOW,
                riskResult: { score: 0, reasons: [], riskLevel: RISK_LEVELS.LOW },
                scamExplanation: null,
            };
            recentlyScanned.set(url, { result: safeResult, timestamp: Date.now() });
            return safeResult;
        }

        // ── Run all detection modules in parallel ──
        console.log('[ScamDefy] 🔄 Running detection modules...');
        const [urlResult, vtResult, phishingResult] = await Promise.all([
            scanURL(url),
            checkVirusTotal(url),
            analyzePhishing({
                url,
                hostname,
                formData: contentSignals.formData || {},
                pageHTML: contentSignals.pageHTML || '',
            })
        ]);
        
        console.log('[ScamDefy] ✓ URL detection complete:', urlResult);
        console.log('[ScamDefy] ✓ VirusTotal check complete:', vtResult);
        console.log('[ScamDefy] ✓ Phishing analysis complete:', phishingResult);

        // ── Risk scoring ──
        const signals = {
            urlResult,
            phishingResult,
            ipqsResult: phishingResult.ipqsData || {},
            vtResult,
        };
        console.log('[ScamDefy] 🔍 Signals passed to riskScorer:', JSON.stringify(signals, null, 2));

        const riskResult = calculateRiskScore(signals);
        
        console.log('[ScamDefy] 📊 Risk score calculated:', riskResult.score, '/' , '100');
        console.log('[ScamDefy] 📊 Risk level:', riskResult.riskLevel);
        console.log('[ScamDefy] 🚨 Should alert:', riskResult.shouldAlert);
        console.log('[ScamDefy] 📋 Detected reasons:', riskResult.reasons);

        let scamExplanation = null;
        let logId = null;

        // Only generate AI explanation and log for HIGH/CRITICAL threats
        if (riskResult.shouldAlert) {
            console.log('[ScamDefy] 🤖 Generating AI explanation...');
            // AI Explanation
            try {
                scamExplanation = await explainScam({
                    url,
                    urlResult,
                    phishingResult,
                    vtResult,
                    riskResult,
                });
                console.log('[ScamDefy] ✓ AI explanation generated:', scamExplanation.scamType);
            } catch (err) {
                console.warn('[ScamDefy] ❌ Scam explanation failed:', err);
                scamExplanation = {
                    scamType: 'Suspicious Website',
                    explanation: 'This website has been flagged as dangerous by multiple security systems.',
                    riskLevel: riskResult.riskLevel,
                    score: riskResult.score,
                    reasons: riskResult.reasons,
                    aiGenerated: false,
                };
            }

            // Log to storage
            logId = await logThreat({
                url,
                riskLevel: riskResult.riskLevel,
                score: riskResult.score,
                scamType: scamExplanation.scamType,
                explanation: scamExplanation.explanation,
                reasons: riskResult.reasons,
                userProceeded: false,
            });
        }

        const fullResult = {
            url,
            hostname,
            urlResult,
            phishingResult,
            vtResult,
            riskResult,
            scamExplanation,
            logId,
            shouldAlert: riskResult.shouldAlert,
            riskLevel: riskResult.riskLevel,
        };

        // Cache result
        recentlyScanned.set(url, { result: fullResult, timestamp: Date.now() });

        // Evict old entries from cache
        if (recentlyScanned.size > 50) {
            const oldest = [...recentlyScanned.entries()].sort((a, b) => a[1].timestamp - b[1].timestamp)[0];
            recentlyScanned.delete(oldest[0]);
        }

        return fullResult;

    } catch (err) {
        console.error('[ScamDefy] Scan pipeline error for', url, err);
        return { url, shouldAlert: false, riskLevel: RISK_LEVELS.LOW, error: err.message };
    }
}

// ─── TAB UPDATE LISTENER ───────────────────────────────────────────────────────

chrome.tabs.onUpdated.addListener(async (tabId, changeInfo, tab) => {
    // Only trigger when navigation is complete and we have a URL
    if (changeInfo.status !== 'complete') return;
    if (!tab.url || shouldSkipURL(tab.url)) return;

    const url = tab.url;
    console.log('[ScamDefy] 📄 Tab updated (complete):', url);

    try {
        const result = await runFullScan(url);

        if (result.shouldAlert && result.scamExplanation) {
            console.log('[ScamDefy] 🚨 THREAT DETECTED! Redirecting to warning page...');
            const { scamExplanation, logId } = result;

            // Redirect to warning page
            const warningURL = buildWarningPageURL(url, {
                riskLevel: scamExplanation.riskLevel,
                score: scamExplanation.score,
                scamType: scamExplanation.scamType,
                explanation: scamExplanation.explanation,
                logId,
            });

            try {
                await chrome.tabs.update(tabId, { url: warningURL });
            } catch (err) {
                console.warn('[ScamDefy] Could not update tab id (it may have been intercepted by Chrome Safe Browsing):', err);
            }

            // ── Build informative notification message ──
            const reasons = result.riskResult?.reasons || scamExplanation.reasons || [];
            const topReasons = reasons.slice(0, 2); // Show top 2 reasons in notification
            const score = scamExplanation.score || result.riskResult?.score || 0;

            // Format: "Reason 1. Reason 2."
            const reasonText = topReasons.length > 0
                ? topReasons.map(r => `• ${r}`).join('\n')
                : 'Multiple threat signals detected.';

            console.log('[ScamDefy] 🔔 Sending notification...');
            sendNotification(
                `🚨 ${scamExplanation.riskLevel} THREAT — ${scamExplanation.scamType}`,
                `Risk Score: ${score}/100\n${reasonText}`,
                `threat_${tabId}_${Date.now()}`
            );

            // Update badge to show risk level
            const badgeColors = {
                HIGH: '#ef4444',
                CRITICAL: '#a855f7',
                MEDIUM: '#f59e0b',
            };
            try {
                await chrome.action.setBadgeText({ text: '!', tabId });
                await chrome.action.setBadgeBackgroundColor({
                    color: badgeColors[scamExplanation.riskLevel] || '#ef4444',
                    tabId,
                });
            } catch(e) { /* ignore swallowed tab */ }
        } else {
            // Update extension badge for safe pages
            console.log('[ScamDefy] ✅ Page is safe');
            try {
                await chrome.action.setBadgeText({ text: '✓', tabId });
                await chrome.action.setBadgeBackgroundColor({ color: '#22c55e', tabId });
            } catch(e) { /* ignore swallowed tab */ }
        }
    } catch (err) {
        console.error('[ScamDefy] Tab scan error:', err);
    }
});

// ─── CONTENT SCRIPT MESSAGE LISTENER ──────────────────────────────────────────

chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
    const tabId = sender.tab?.id;

    // When user saves new API keys via the Options page
    if (message.type === 'CONFIG_UPDATED') {
        console.log('[ScamDefy] 🔄 Config updated — reloading API keys...');
        resetConfig();
        ensureInit().then(() => {
            console.log('[ScamDefy] ✅ Config reloaded successfully.');
        });
        sendResponse({ ok: true });
    }

    // Content.js reports suspicious form or link data
    if (message.type === 'CONTENT_SIGNALS') {
        const { url, formData, suspiciousLinkCount } = message.data || {};
        if (url && (formData?.hasLoginForm || suspiciousLinkCount > 0)) {
            // Re-scan with content signals
            runFullScan(url, { formData }).then(result => {
                sendResponse({ received: true, riskLevel: result.riskLevel });
                if (result.shouldAlert && tabId) {
                    chrome.tabs.sendMessage(tabId, {
                        type: 'SHOW_BANNER',
                        data: {
                            riskLevel: result.riskLevel,
                            scamType: result.scamExplanation?.scamType || 'Suspicious Activity',
                            message: result.scamExplanation?.explanation || 'Suspicious activity detected on this page.',
                        },
                    });
                }
            });
            return true; // async response
        }
        sendResponse({ received: true });
    }

    // Popup requests current page scan result
    if (message.type === 'GET_CURRENT_SCAN') {
        const { url } = message;
        const cached = recentlyScanned.get(url);
        if (cached) {
            sendResponse({ result: cached.result });
        } else {
            sendResponse({ result: null });
        }
    }

    // Warning page reports user chose to proceed
    if (message.type === 'USER_PROCEEDED') {
        const { originalUrl, tabId: targetTabId } = message;
        if (originalUrl && targetTabId) {
            chrome.tabs.update(targetTabId, { url: originalUrl });
        }
        sendResponse({ ok: true });
    }

    return true;
});

// ─── ALARM FOR PERIODIC CACHE CLEANUP ─────────────────────────────────────────

chrome.alarms.create('cache_cleanup', { periodInMinutes: 5 });
chrome.alarms.onAlarm.addListener((alarm) => {
    if (alarm.name === 'cache_cleanup') {
        const now = Date.now();
        for (const [url, entry] of recentlyScanned.entries()) {
            if (now - entry.timestamp > SCAN_CACHE_MS * 2) {
                recentlyScanned.delete(url);
            }
        }
    }
});

// ─── STARTUP ───────────────────────────────────────────────────────────────────
ensureInit().then(() => {
    console.log('[ScamDefy] ✅ Background service worker fully initialized and running');
    console.log('[ScamDefy] 🛡️ AI protection is ACTIVE - monitoring all tabs');
    console.log('[ScamDefy] 📊 Open DevTools (F12) > Console tab to see detection logs');

    if (!hasAPIKey('GOOGLE_SAFE_BROWSING_KEY')) {
        console.warn('[ScamDefy] WARNING: GOOGLE_SAFE_BROWSING key missing');
        console.warn('[ScamDefy] Go to extension options to add missing keys');
    }
    if (!hasAPIKey('GEMINI_API_KEY')) {
        console.warn('[ScamDefy] WARNING: GEMINI key missing');
        console.warn('[ScamDefy] Go to extension options to add missing keys');
    }
});
