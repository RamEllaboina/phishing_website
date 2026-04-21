// Chrome Extension Popup Script

class PhishGuardExtension {
    constructor() {
        this.apiBaseUrl = 'http://localhost:8000';
        this.currentUrl = '';
        this.stats = {
            totalScans: 0,
            threatsBlocked: 0
        };
        
        this.initializeEventListeners();
        this.loadCurrentUrl();
        this.loadStats();
    }

    initializeEventListeners() {
        document.getElementById('scanButton').addEventListener('click', () => {
            this.scanCurrentUrl();
        });
    }

    async loadCurrentUrl() {
        try {
            const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
            this.currentUrl = tab.url;
            document.getElementById('currentUrl').textContent = this.currentUrl;
        } catch (error) {
            console.error('Error getting current URL:', error);
            document.getElementById('currentUrl').textContent = 'Unable to get URL';
        }
    }

    async loadStats() {
        try {
            const result = await chrome.storage.local.get(['phishGuardStats']);
            if (result.phishGuardStats) {
                this.stats = result.phishGuardStats;
                this.updateStatsDisplay();
            }
        } catch (error) {
            console.error('Error loading stats:', error);
        }
    }

    async saveStats() {
        try {
            await chrome.storage.local.set({ phishGuardStats: this.stats });
        } catch (error) {
            console.error('Error saving stats:', error);
        }
    }

    updateStatsDisplay() {
        document.getElementById('totalScans').textContent = this.stats.totalScans;
        document.getElementById('threatsBlocked').textContent = this.stats.threatsBlocked;
    }

    async scanCurrentUrl() {
        if (!this.currentUrl) {
            this.showError('No URL to scan');
            return;
        }

        const button = document.getElementById('scanButton');
        const result = document.getElementById('result');
        const error = document.getElementById('errorMessage');

        // Disable button and show loading state
        button.disabled = true;
        button.innerHTML = '<div class="spinner"></div> Scanning...';
        result.classList.remove('show');
        error.classList.remove('show');

        try {
            const response = await fetch(`${this.apiBaseUrl}/predict`, {
                method: 'POST',
                headers: {
                    'Content-Type': 'application/json',
                },
                body: JSON.stringify({
                    url: this.currentUrl,
                    include_features: false
                })
            });

            if (!response.ok) {
                throw new Error(`HTTP error! status: ${response.status}`);
            }

            const scanResult = await response.json();
            this.displayResult(scanResult);
            this.updateStats(scanResult);

        } catch (error) {
            console.error('Error scanning URL:', error);
            let errorMessage = 'Failed to scan URL';
            
            if (error.message.includes('Failed to fetch')) {
                errorMessage = 'API server not running. Please start the backend server.';
            } else if (error.message.includes('CORS')) {
                errorMessage = 'CORS error. Please check API configuration.';
            }
            
            this.showError(errorMessage);
        } finally {
            // Re-enable button
            button.disabled = false;
            button.innerHTML = '<span>🔍</span><span>Scan Current Page</span>';
        }
    }

    displayResult(result) {
        const resultElement = document.getElementById('result');
        const resultIcon = document.getElementById('resultIcon');
        const resultTitle = document.getElementById('resultTitle');
        const confidenceFill = document.getElementById('confidenceFill');
        const confidenceText = document.getElementById('confidenceText');
        const riskLevel = document.getElementById('riskLevel');

        const isPhishing = result.prediction === 'Phishing';
        const confidence = result.confidence * 100;

        // Set result styling and content
        resultElement.className = 'result show';
        
        if (isPhishing) {
            resultElement.classList.add('danger');
            resultIcon.textContent = '⚠️';
            resultTitle.textContent = 'Phishing Detected';
        } else {
            resultElement.classList.add('safe');
            resultIcon.textContent = '✅';
            resultTitle.textContent = 'Safe Website';
        }

        // Set confidence
        confidenceFill.style.width = `${confidence}%`;
        confidenceText.textContent = `${confidence.toFixed(1)}%`;

        // Set risk level
        riskLevel.textContent = `Risk Level: ${result.risk_level}`;

        // Show warning for high risk
        if (isPhishing && confidence >= 80) {
            this.showWarning('High risk phishing detected! Be careful with this website.');
        }
    }

    showError(message) {
        const errorElement = document.getElementById('errorMessage');
        errorElement.textContent = message;
        errorElement.classList.add('show');
        
        setTimeout(() => {
            errorElement.classList.remove('show');
        }, 5000);
    }

    showWarning(message) {
        // Create warning notification
        const warning = document.createElement('div');
        warning.style.cssText = `
            position: fixed;
            top: 10px;
            left: 10px;
            right: 10px;
            background: rgba(239, 68, 68, 0.9);
            color: white;
            padding: 0.75rem;
            border-radius: 6px;
            font-size: 0.875rem;
            z-index: 1000;
            animation: fadeIn 0.3s ease;
        `;
        warning.textContent = message;
        
        document.body.appendChild(warning);
        
        setTimeout(() => {
            warning.style.animation = 'fadeOut 0.3s ease';
            setTimeout(() => {
                if (warning.parentNode) {
                    warning.parentNode.removeChild(warning);
                }
            }, 300);
        }, 5000);
    }

    updateStats(result) {
        this.stats.totalScans++;
        if (result.prediction === 'Phishing') {
            this.stats.threatsBlocked++;
        }
        
        this.updateStatsDisplay();
        this.saveStats();
    }

    async checkApiConnection() {
        try {
            const response = await fetch(`${this.apiBaseUrl}/health`);
            return response.ok;
        } catch (error) {
            return false;
        }
    }
}

// Initialize the extension when popup is loaded
document.addEventListener('DOMContentLoaded', () => {
    const phishGuard = new PhishGuardExtension();
    
    // Check API connection on load
    phishGuard.checkApiConnection().then(isConnected => {
        if (!isConnected) {
            phishGuard.showError('API server not running. Please start the backend server first.');
        }
    });
});

// Add fade out animation
const style = document.createElement('style');
style.textContent = `
    @keyframes fadeOut {
        from { opacity: 1; }
        to { opacity: 0; }
    }
`;
document.head.appendChild(style);
