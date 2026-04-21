// Background Service Worker for PhishGuard Extension

class PhishGuardBackground {
    constructor() {
        this.apiBaseUrl = 'http://localhost:8000';
        this.initializeEventListeners();
    }

    initializeEventListeners() {
        // Listen for tab updates
        chrome.tabs.onUpdated.addListener((tabId, changeInfo, tab) => {
            if (changeInfo.status === 'complete' && tab.url) {
                this.checkUrlOnLoad(tabId, tab.url);
            }
        });

        // Listen for new tab creation
        chrome.tabs.onCreated.addListener((tab) => {
            if (tab.url) {
                this.checkUrlOnLoad(tab.id, tab.url);
            }
        });

        // Listen for extension installation
        chrome.runtime.onInstalled.addListener((details) => {
            if (details.reason === 'install') {
                this.showWelcomeNotification();
            }
        });
    }

    async checkUrlOnLoad(tabId, url) {
        // Skip checking for certain URLs
        if (this.shouldSkipUrl(url)) {
            return;
        }

        try {
            // Get user preferences
            const result = await chrome.storage.sync.get(['autoScan', 'notificationThreshold']);
            const autoScan = result.autoScan !== false; // Default to true
            const notificationThreshold = result.notificationThreshold || 0.8; // Default to 80%

            if (!autoScan) {
                return;
            }

            // Check the URL
            const response = await fetch(`${this.apiBaseUrl}/predict`, {
                method: 'POST',
                headers: {
                    'Content-Type': 'application/json',
                },
                body: JSON.stringify({
                    url: url,
                    include_features: false
                })
            });

            if (!response.ok) {
                console.error('API request failed:', response.status);
                return;
            }

            const scanResult = await response.json();

            // Show notification if it's phishing and above threshold
            if (scanResult.prediction === 'Phishing' && scanResult.confidence >= notificationThreshold) {
                this.showPhishingWarning(tabId, url, scanResult);
            }

            // Update badge
            this.updateBadge(scanResult);

        } catch (error) {
            console.error('Error checking URL:', error);
        }
    }

    shouldSkipUrl(url) {
        // Skip chrome:// pages, extensions, local files, etc.
        const skipPatterns = [
            /^chrome:\/\//,
            /^chrome-extension:\/\//,
            /^moz-extension:\/\//,
            /^file:\/\//,
            /^about:/,
            /^data:/
        ];

        return skipPatterns.some(pattern => pattern.test(url));
    }

    async showPhishingWarning(tabId, url, result) {
        // Create notification
        chrome.notifications.create({
            type: 'basic',
            iconUrl: 'icons/icon48.png',
            title: '⚠️ Phishing Warning',
            message: `Dangerous website detected: ${new URL(url).hostname}`,
            priority: 2
        });

        // Update tab to show warning
        try {
            await chrome.scripting.executeScript({
                target: { tabId: tabId },
                func: this.injectWarningBanner,
                args: [result]
            });
        } catch (error) {
            console.error('Error injecting warning banner:', error);
        }
    }

    injectWarningBanner(result) {
        // Inject warning banner into the page
        const banner = document.createElement('div');
        banner.id = 'phishguard-warning';
        banner.style.cssText = `
            position: fixed;
            top: 0;
            left: 0;
            right: 0;
            background: linear-gradient(135deg, #dc2626 0%, #991b1b 100%);
            color: white;
            padding: 1rem;
            text-align: center;
            z-index: 999999;
            font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif;
            font-size: 14px;
            box-shadow: 0 2px 10px rgba(0,0,0,0.3);
            animation: slideDown 0.5s ease;
        `;

        const confidence = (result.confidence * 100).toFixed(1);
        banner.innerHTML = `
            <div style="display: flex; align-items: center; justify-content: center; gap: 0.5rem;">
                <span style="font-size: 18px;">⚠️</span>
                <span><strong>Phishing Warning:</strong> This website has been identified as potentially dangerous (${confidence}% confidence)</span>
                <button onclick="this.parentElement.parentElement.remove()" style="
                    background: rgba(255,255,255,0.2);
                    border: 1px solid rgba(255,255,255,0.3);
                    color: white;
                    padding: 0.25rem 0.5rem;
                    border-radius: 4px;
                    cursor: pointer;
                    font-size: 12px;
                ">Dismiss</button>
            </div>
        `;

        // Add animation
        const style = document.createElement('style');
        style.textContent = `
            @keyframes slideDown {
                from {
                    transform: translateY(-100%);
                    opacity: 0;
                }
                to {
                    transform: translateY(0);
                    opacity: 1;
                }
            }
        `;
        document.head.appendChild(style);

        // Insert banner at the top of the page
        if (document.body) {
            document.body.insertBefore(banner, document.body.firstChild);
        }

        // Auto-remove after 10 seconds
        setTimeout(() => {
            if (banner.parentElement) {
                banner.remove();
            }
        }, 10000);
    }

    updateBadge(result) {
        const isPhishing = result.prediction === 'Phishing';
        const confidence = Math.round(result.confidence * 100);

        if (isPhishing) {
            chrome.action.setBadgeText({ text: '!' });
            chrome.action.setBadgeBackgroundColor({ color: '#dc2626' });
            chrome.action.setTitle({ title: `Phishing detected (${confidence}% confidence)` });
        } else {
            chrome.action.setBadgeText({ text: '✓' });
            chrome.action.setBadgeBackgroundColor({ color: '#16a34a' });
            chrome.action.setTitle({ title: `Safe website (${confidence}% confidence)` });
        }

        // Clear badge after 5 seconds
        setTimeout(() => {
            chrome.action.setBadgeText({ text: '' });
        }, 5000);
    }

    async showWelcomeNotification() {
        chrome.notifications.create({
            type: 'basic',
            iconUrl: 'icons/icon48.png',
            title: '🛡️ PhishGuard Installed',
            message: 'PhishGuard is now protecting you from phishing websites. Click the extension icon to scan any page.',
            priority: 1
        });
    }

    // Handle messages from popup
    async handlePopupMessage(request, sender, sendResponse) {
        switch (request.action) {
            case 'checkApi':
                try {
                    const response = await fetch(`${this.apiBaseUrl}/health`);
                    sendResponse({ connected: response.ok });
                } catch (error) {
                    sendResponse({ connected: false });
                }
                break;

            case 'getStats':
                try {
                    const result = await chrome.storage.local.get(['phishGuardStats']);
                    sendResponse({ stats: result.phishGuardStats || { totalScans: 0, threatsBlocked: 0 } });
                } catch (error) {
                    sendResponse({ stats: { totalScans: 0, threatsBlocked: 0 } });
                }
                break;

            case 'updateStats':
                try {
                    const currentStats = await chrome.storage.local.get(['phishGuardStats']);
                    const stats = currentStats.phishGuardStats || { totalScans: 0, threatsBlocked: 0 };
                    
                    if (request.result.prediction === 'Phishing') {
                        stats.threatsBlocked++;
                    }
                    stats.totalScans++;
                    
                    await chrome.storage.local.set({ phishGuardStats: stats });
                    sendResponse({ success: true });
                } catch (error) {
                    sendResponse({ success: false });
                }
                break;

            default:
                sendResponse({ error: 'Unknown action' });
        }
    }
}

// Initialize background service
const phishGuardBackground = new PhishGuardBackground();

// Listen for messages from popup
chrome.runtime.onMessage.addListener((request, sender, sendResponse) => {
    phishGuardBackground.handlePopupMessage(request, sender, sendResponse);
    return true; // Keep the message channel open for async response
});

// Handle notification clicks
chrome.notifications.onClicked.addListener((notificationId) => {
    // Open the popup when notification is clicked
    chrome.action.openPopup();
});

// Handle installation/update
chrome.runtime.onInstalled.addListener((details) => {
    if (details.reason === 'update') {
        console.log('PhishGuard updated to version:', chrome.runtime.getManifest().version);
    }
});
