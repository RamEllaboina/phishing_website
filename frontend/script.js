// JavaScript for Phishing Detection Dashboard

class PhishingDetector {
    constructor() {
        this.apiBaseUrl = 'http://localhost:8000';
        this.recentScans = [];
        this.maxRecentScans = 10;
        this.totalScans = 0;
        this.threatsBlocked = 0;
        this.historyChart = null;
        this.riskChart = null;
        
        this.initializeEventListeners();
        this.initializeCharts();
        this.loadFromLocalStorage();
    }

    initializeEventListeners() {
        // Form submission
        document.getElementById('scanForm').addEventListener('submit', (e) => {
            e.preventDefault();
            this.scanURL();
        });

        // URL input validation
        document.getElementById('urlInput').addEventListener('input', (e) => {
            this.validateURL(e.target);
        });
    }

    validateURL(input) {
        const url = input.value.trim();
        const isValid = this.isValidURL(url);
        
        if (url && !isValid) {
            input.style.borderColor = 'var(--danger-color)';
        } else {
            input.style.borderColor = 'var(--border-color)';
        }
        
        return isValid;
    }

    isValidURL(string) {
        try {
            new URL(string);
            return true;
        } catch (_) {
            return false;
        }
    }

    async scanURL() {
        const urlInput = document.getElementById('urlInput');
        const url = urlInput.value.trim();
        
        if (!url) {
            this.showNotification('Please enter a URL', 'error');
            return;
        }

        if (!this.isValidURL(url)) {
            this.showNotification('Please enter a valid URL', 'error');
            return;
        }

        const includeFeatures = document.getElementById('includeFeatures').checked;
        
        this.showLoading(true);
        this.disableScanButton(true);

        try {
            const response = await fetch(`${this.apiBaseUrl}/predict`, {
                method: 'POST',
                headers: {
                    'Content-Type': 'application/json',
                },
                body: JSON.stringify({
                    url: url,
                    include_features: includeFeatures
                })
            });

            if (!response.ok) {
                throw new Error(`HTTP error! status: ${response.status}`);
            }

            const result = await response.json();
            this.displayResult(result);
            this.addToRecentScans(result);
            this.updateStatistics(result);
            this.updateCharts(result);

        } catch (error) {
            console.error('Error scanning URL:', error);
            this.showNotification('Failed to scan URL. Please check if the API server is running.', 'error');
        } finally {
            this.showLoading(false);
            this.disableScanButton(false);
        }
    }

    displayResult(result) {
        const resultsSection = document.getElementById('resultsSection');
        const resultCard = document.getElementById('resultCard');
        
        const isPhishing = result.prediction === 'Phishing';
        const riskClass = this.getRiskClass(result.risk_level);
        
        resultCard.innerHTML = `
            <div class="result-header fade-in">
                <div class="result-url">${this.escapeHtml(result.url)}</div>
                <div class="result-badge ${isPhishing ? 'phishing' : 'legitimate'}">
                    ${isPhishing ? '⚠️' : '✅'} ${result.prediction}
                </div>
            </div>
            
            <div class="result-metrics">
                <div class="metric">
                    <div class="metric-label">Confidence</div>
                    <div class="metric-value">${(result.confidence * 100).toFixed(1)}%</div>
                    <div class="confidence-bar">
                        <div class="confidence-fill" style="width: ${result.confidence * 100}%"></div>
                    </div>
                </div>
                <div class="metric">
                    <div class="metric-label">Risk Level</div>
                    <div class="metric-value">
                        <span class="risk-level ${riskClass}">${result.risk_level}</span>
                    </div>
                </div>
                <div class="metric">
                    <div class="metric-label">Processing Time</div>
                    <div class="metric-value">${result.processing_time.toFixed(3)}s</div>
                </div>
                <div class="metric">
                    <div class="metric-label">Scanned At</div>
                    <div class="metric-value">${new Date(result.timestamp).toLocaleTimeString()}</div>
                </div>
            </div>
            
            ${result.features ? this.displayFeatures(result.features) : ''}
        `;
        
        resultsSection.style.display = 'block';
        resultsSection.scrollIntoView({ behavior: 'smooth' });
        
        if (result.features) {
            this.displayFeatureAnalysis(result.features);
        }
    }

    displayFeatures(features) {
        return `
            <div class="features-toggle">
                <button class="scan-btn" onclick="detector.toggleFeatures()" style="margin-top: 1rem;">
                    <i class="fas fa-chart-bar"></i>
                    <span>View Feature Analysis</span>
                </button>
            </div>
        `;
    }

    displayFeatureAnalysis(features) {
        const featuresSection = document.getElementById('featuresSection');
        const featuresGrid = document.getElementById('featuresGrid');
        
        const featureDescriptions = {
            'having_IP_Address': 'IP Address in URL',
            'URL_Length': 'URL Length',
            'Shortining_Service': 'URL Shortening Service',
            'having_At_Symbol': '@ Symbol in URL',
            'double_slash_redirecting': 'Double Slash Redirect',
            'Prefix_Suffix': 'Prefix/Suffix in Domain',
            'having_Sub_Domain': 'Subdomain Count',
            'SSLfinal_State': 'SSL Certificate',
            'Domain_registeration_length': 'Domain Registration Length',
            'Favicon': 'Favicon Match',
            'port': 'Port Usage',
            'HTTPS_token': 'HTTPS Token in Domain',
            'Request_URL': 'Request URL Match',
            'URL_of_Anchor': 'Anchor URL Match',
            'Links_in_tags': 'Links in Tags',
            'SFH': 'Server Form Handler',
            'Submitting_to_email': 'Email Submission',
            'Abnormal_URL': 'Abnormal URL',
            'Redirect': 'Redirect Usage',
            'on_mouseover': 'OnMouseOver Event',
            'RightClick': 'Right Click Disabled',
            'popUpWidnow': 'Popup Windows',
            'Iframe': 'Iframe Usage',
            'age_of_domain': 'Domain Age',
            'DNSRecord': 'DNS Record',
            'web_traffic': 'Web Traffic Rank',
            'Page_Rank': 'Page Rank',
            'Google_Index': 'Google Indexed',
            'Links_pointing_to_page': 'Backlinks',
            'Statistical_report': 'Statistical Report'
        };
        
        let featuresHTML = '';
        
        for (const [feature, value] of Object.entries(features)) {
            const description = featureDescriptions[feature] || feature;
            const indicatorClass = this.getFeatureIndicatorClass(value);
            const displayValue = this.formatFeatureValue(value);
            
            featuresHTML += `
                <div class="feature-item fade-in">
                    <div class="feature-name">${description}</div>
                    <div class="feature-value">
                        <div class="feature-indicator ${indicatorClass}"></div>
                        <span>${displayValue}</span>
                    </div>
                </div>
            `;
        }
        
        featuresGrid.innerHTML = featuresHTML;
        featuresSection.style.display = 'block';
    }

    getFeatureIndicatorClass(value) {
        if (value === 1) return 'positive';
        if (value === -1) return 'negative';
        return 'neutral';
    }

    formatFeatureValue(value) {
        if (value === 1) return 'Positive';
        if (value === -1) return 'Negative';
        if (value === 0) return 'Neutral';
        return value.toString();
    }

    getRiskClass(riskLevel) {
        const riskClasses = {
            'High Risk': 'high',
            'Medium Risk': 'medium',
            'Low Risk': 'low',
            'Very Safe': 'safe',
            'Safe': 'safe',
            'Caution': 'low'
        };
        return riskClasses[riskLevel] || 'medium';
    }

    toggleFeatures() {
        const featuresSection = document.getElementById('featuresSection');
        if (featuresSection.style.display === 'none') {
            featuresSection.style.display = 'block';
            featuresSection.scrollIntoView({ behavior: 'smooth' });
        } else {
            featuresSection.style.display = 'none';
        }
    }

    addToRecentScans(result) {
        this.recentScans.unshift(result);
        if (this.recentScans.length > this.maxRecentScans) {
            this.recentScans.pop();
        }
        this.updateRecentScansDisplay();
        this.saveToLocalStorage();
    }

    updateRecentScansDisplay() {
            const scansList = document.getElementById('scansList');
            
            if (this.recentScans.length === 0) {
                scansList.innerHTML = `
                    <div class="empty-state">
                        📥
                        <p>No recent scans yet</p>
                    </div>
                `;
                return;
            }      
        let scansHTML = '';
        
        this.recentScans.forEach(scan => {
            const isPhishing = scan.prediction === 'Phishing';
            const time = new Date(scan.timestamp).toLocaleString();
            
            scansHTML += `
                <div class="scan-item fade-in">
                    <div class="scan-info">
                        <div class="scan-url">${this.escapeHtml(scan.url)}</div>
                        <div class="scan-time">${time}</div>
                    </div>
                    <div class="scan-result">
                        <div class="result-badge ${isPhishing ? 'phishing' : 'legitimate'}">
                            ${scan.prediction}
                        </div>
                    </div>
                </div>
            `;
        });
        
        scansList.innerHTML = scansHTML;
    }

    updateStatistics(result) {
        this.totalScans++;
        if (result.prediction === 'Phishing') {
            this.threatsBlocked++;
        }
        
        document.getElementById('totalScans').textContent = this.totalScans;
        document.getElementById('threatsBlocked').textContent = this.threatsBlocked;
        
        this.saveToLocalStorage();
    }

    initializeCharts() {
        // History Chart
        const historyCtx = document.getElementById('historyChart').getContext('2d');
        this.historyChart = {
            canvas: document.getElementById('historyChart'),
            ctx: historyCtx,
            type: 'line',
            data: {
                labels: [],
                phishing: [],
                legitimate: []
            },
            update: function(labels, phishingData, legitimateData) {
                this.data.labels = labels;
                this.data.phishing = phishingData;
                this.data.legitimate = legitimateData;
                this.draw();
            },
            draw: function() {
                const chart = new SimpleChart('historyChart', 'line');
                chart.drawLineChart([this.data.phishing, this.data.legitimate], this.data.labels);
            }
        };

        // Risk Distribution Chart
        const riskCtx = document.getElementById('riskChart').getContext('2d');
        this.riskChart = {
            canvas: document.getElementById('riskChart'),
            ctx: riskCtx,
            type: 'doughnut',
            data: [0, 0, 0, 0],
            update: function(data) {
                this.data = data;
                this.draw();
            },
            draw: function() {
                const chart = new SimpleChart('riskChart', 'doughnut');
                const labels = ['High Risk', 'Medium Risk', 'Low Risk', 'Safe'];
                chart.drawDoughnutChart(this.data, labels);
            }
        };

        // Initialize with empty data
        this.historyChart.draw();
        this.riskChart.draw();
    }

    updateCharts(result) {
        // Update history chart
        const now = new Date().toLocaleTimeString();
        const isPhishing = result.prediction === 'Phishing';
        
        if (this.historyChart.data.labels.length > 10) {
            this.historyChart.data.labels.shift();
            this.historyChart.data.phishing.shift();
            this.historyChart.data.legitimate.shift();
        }
        
        this.historyChart.data.labels.push(now);
        
        if (isPhishing) {
            this.historyChart.data.phishing.push(1);
            this.historyChart.data.legitimate.push(0);
        } else {
            this.historyChart.data.phishing.push(0);
            this.historyChart.data.legitimate.push(1);
        }
        
        this.historyChart.draw();

        // Update risk distribution chart
        const riskLevel = result.risk_level;
        const riskIndex = this.getRiskIndex(riskLevel);
        this.riskChart.data[riskIndex]++;
        this.riskChart.draw();
    }

    getRiskIndex(riskLevel) {
        const riskMap = {
            'High Risk': 0,
            'Medium Risk': 1,
            'Low Risk': 2,
            'Very Safe': 3,
            'Safe': 3,
            'Caution': 2
        };
        return riskMap[riskLevel] || 2;
    }

    showLoading(show) {
        const overlay = document.getElementById('loadingOverlay');
        overlay.style.display = show ? 'flex' : 'none';
    }

    disableScanButton(disable) {
        const button = document.getElementById('scanBtn');
        button.disabled = disable;
        
        if (disable) {
            button.innerHTML = '⏳ Scanning...';
        } else {
            button.innerHTML = '🔍 Scan URL';
        }
    }

    showNotification(message, type = 'info') {
        // Create notification element
        const notification = document.createElement('div');
        notification.style.cssText = `
            position: fixed;
            top: 20px;
            right: 20px;
            background: ${type === 'error' ? '#dc2626' : '#2563eb'};
            color: white;
            padding: 1rem 1.5rem;
            border-radius: 8px;
            box-shadow: 0 4px 12px rgba(0, 0, 0, 0.15);
            z-index: 1000;
            animation: slideIn 0.3s ease-out;
            max-width: 400px;
        `;
        notification.innerHTML = 
            (type === 'error' ? '❌' : 'ℹ️') + ' ' + message;
        
        document.body.appendChild(notification);

        // Remove after 3 seconds
        setTimeout(() => {
            notification.style.animation = 'slideOut 0.3s ease-in';
            setTimeout(() => {
                if (notification.parentNode) {
                    notification.parentNode.removeChild(notification);
                }
            }, 300);
        }, 3000);
    }

    escapeHtml(text) {
        const div = document.createElement('div');
        div.textContent = text;
        return div.innerHTML;
    }

    saveToLocalStorage() {
        const data = {
            recentScans: this.recentScans,
            totalScans: this.totalScans,
            threatsBlocked: this.threatsBlocked
        };
        localStorage.setItem('phishingDetectorData', JSON.stringify(data));
    }

    loadFromLocalStorage() {
        const savedData = localStorage.getItem('phishingDetectorData');
        if (savedData) {
            try {
                const data = JSON.parse(savedData);
                this.recentScans = data.recentScans || [];
                this.totalScans = data.totalScans || 0;
                this.threatsBlocked = data.threatsBlocked || 0;
                
                this.updateRecentScansDisplay();
                document.getElementById('totalScans').textContent = this.totalScans;
                document.getElementById('threatsBlocked').textContent = this.threatsBlocked;
            } catch (error) {
                console.error('Error loading saved data:', error);
            }
        }
    }
}

// Modal functions
function showAPIInfo() {
    document.getElementById('apiModal').style.display = 'block';
}

function showAbout() {
    document.getElementById('aboutModal').style.display = 'block';
}

function closeModal(modalId) {
    document.getElementById(modalId).style.display = 'none';
}

// Close modal when clicking outside
window.onclick = function(event) {
    const modals = document.querySelectorAll('.modal');
    modals.forEach(modal => {
        if (event.target === modal) {
            modal.style.display = 'none';
        }
    });
}

// Add CSS animations
const style = document.createElement('style');
style.textContent = `
    @keyframes slideIn {
        from {
            transform: translateX(100%);
            opacity: 0;
        }
        to {
            transform: translateX(0);
            opacity: 1;
        }
    }
    
    @keyframes slideOut {
        from {
            transform: translateX(0);
            opacity: 1;
        }
        to {
            transform: translateX(100%);
            opacity: 0;
        }
    }
    
    .notification {
        font-family: 'Inter', sans-serif;
        font-size: 0.875rem;
    }
`;
document.head.appendChild(style);

// Initialize the detector when DOM is loaded
document.addEventListener('DOMContentLoaded', () => {
    window.detector = new PhishingDetector();
});

// Add keyboard shortcut for scanning (Ctrl/Cmd + Enter)
document.addEventListener('keydown', (e) => {
    if ((e.ctrlKey || e.metaKey) && e.key === 'Enter') {
        const urlInput = document.getElementById('urlInput');
        if (urlInput.value.trim()) {
            document.getElementById('scanForm').dispatchEvent(new Event('submit'));
        }
    }
});
