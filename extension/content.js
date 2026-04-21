// Content Script for PhishGuard Extension
// Runs on web pages to provide additional protection

class PhishGuardContent {
    constructor() {
        this.apiBaseUrl = 'http://localhost:8000';
        this.warningInjected = false;
        this.initializeProtection();
    }

    initializeProtection() {
        // Wait for page to fully load
        if (document.readyState === 'loading') {
            document.addEventListener('DOMContentLoaded', () => {
                this.setupPageMonitoring();
            });
        } else {
            this.setupPageMonitoring();
        }
    }

    setupPageMonitoring() {
        // Monitor for form submissions
        this.monitorFormSubmissions();
        
        // Monitor for suspicious links
        this.monitorSuspiciousLinks();
        
        // Monitor for dynamic content changes
        this.observePageChanges();
        
        // Check current page if not already checked
        this.checkCurrentPage();
    }

    monitorFormSubmissions() {
        // Add event listeners to all forms
        const forms = document.querySelectorAll('form');
        
        forms.forEach(form => {
            form.addEventListener('submit', (event) => {
                this.checkFormSubmission(form, event);
            });
        });

        // Monitor for dynamically added forms
        const observer = new MutationObserver((mutations) => {
            mutations.forEach((mutation) => {
                mutation.addedNodes.forEach((node) => {
                    if (node.nodeType === Node.ELEMENT_NODE) {
                        const forms = node.querySelectorAll ? node.querySelectorAll('form') : [];
                        forms.forEach(form => {
                            form.addEventListener('submit', (event) => {
                                this.checkFormSubmission(form, event);
                            });
                        });
                    }
                });
            });
        });

        observer.observe(document.body, {
            childList: true,
            subtree: true
        });
    }

    async checkFormSubmission(form, event) {
        // Check if form is submitting sensitive information
        const hasPasswordField = form.querySelector('input[type="password"]');
        const hasEmailField = form.querySelector('input[type="email"], input[name*="email"]');
        const hasCreditCardField = form.querySelector('input[name*="card"], input[name*="cc"]');
        
        if (hasPasswordField || hasEmailField || hasCreditCardField) {
            // Check the action URL
            const action = form.getAttribute('action') || window.location.href;
            
            try {
                const response = await fetch(`${this.apiBaseUrl}/predict`, {
                    method: 'POST',
                    headers: {
                        'Content-Type': 'application/json',
                    },
                    body: JSON.stringify({
                        url: action,
                        include_features: false
                    })
                });

                if (response.ok) {
                    const result = await response.json();
                    
                    if (result.prediction === 'Phishing' && result.confidence > 0.7) {
                        event.preventDefault();
                        this.showFormWarning(result);
                    }
                }
            } catch (error) {
                console.error('Error checking form submission:', error);
            }
        }
    }

    showFormWarning(result) {
        const warning = document.createElement('div');
        warning.style.cssText = `
            position: fixed;
            top: 50%;
            left: 50%;
            transform: translate(-50%, -50%);
            background: white;
            border: 2px solid #dc2626;
            border-radius: 8px;
            padding: 2rem;
            box-shadow: 0 10px 25px rgba(0,0,0,0.3);
            z-index: 999999;
            max-width: 400px;
            font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif;
        `;

        const confidence = (result.confidence * 100).toFixed(1);
        warning.innerHTML = `
            <div style="text-align: center;">
                <div style="font-size: 3rem; margin-bottom: 1rem;">⚠️</div>
                <h3 style="color: #dc2626; margin-bottom: 1rem;">Phishing Warning</h3>
                <p style="color: #374151; margin-bottom: 1rem;">
                    This form appears to be submitting sensitive information to a potentially dangerous website.
                </p>
                <p style="color: #6b7280; margin-bottom: 1.5rem; font-size: 0.875rem;">
                    Confidence: ${confidence}%
                </p>
                <div style="display: flex; gap: 1rem; justify-content: center;">
                    <button onclick="this.parentElement.parentElement.parentElement.remove()" style="
                        background: #dc2626;
                        color: white;
                        border: none;
                        padding: 0.75rem 1.5rem;
                        border-radius: 6px;
                        cursor: pointer;
                        font-weight: 500;
                    ">Cancel</button>
                    <button onclick="this.parentElement.parentElement.remove(); window.location.reload()" style="
                        background: #6b7280;
                        color: white;
                        border: none;
                        padding: 0.75rem 1.5rem;
                        border-radius: 6px;
                        cursor: pointer;
                        font-weight: 500;
                    ">Ignore Warning</button>
                </div>
            </div>
        `;

        // Add overlay
        const overlay = document.createElement('div');
        overlay.style.cssText = `
            position: fixed;
            top: 0;
            left: 0;
            right: 0;
            bottom: 0;
            background: rgba(0,0,0,0.5);
            z-index: 999998;
        `;

        overlay.addEventListener('click', () => {
            overlay.remove();
            warning.remove();
        });

        document.body.appendChild(overlay);
        document.body.appendChild(warning);
    }

    monitorSuspiciousLinks() {
        // Find all links and check them
        const links = document.querySelectorAll('a[href]');
        
        links.forEach(link => {
            const href = link.getAttribute('href');
            
            // Check for suspicious patterns
            if (this.isSuspiciousLink(href)) {
                this.highlightSuspiciousLink(link);
            }
        });
    }

    isSuspiciousLink(href) {
        if (!href) return false;
        
        const suspiciousPatterns = [
            /bit\.ly/,
            /tinyurl\.com/,
            /t\.co/,
            /goo\.gl/,
            /ow\.ly/,
            /\d+\.\d+\.\d+\.\d+/, // IP addresses
            /[a-zA-Z0-9]+\.tk$/, // Suspicious TLD
            /[a-zA-Z0-9]+\.ml$/, // Suspicious TLD
            /[a-zA-Z0-9]+\.ga$/, // Suspicious TLD
        ];

        return suspiciousPatterns.some(pattern => pattern.test(href));
    }

    highlightSuspiciousLink(link) {
        link.style.border = '2px solid #f59e0b';
        link.style.borderRadius = '4px';
        link.style.padding = '2px';
        
        // Add warning tooltip
        link.title = '⚠️ Suspicious link - be careful';
        
        // Add click warning
        link.addEventListener('click', (event) => {
            const warning = confirm('⚠️ This link appears suspicious. Are you sure you want to continue?');
            if (!warning) {
                event.preventDefault();
            }
        });
    }

    observePageChanges() {
        // Monitor for dynamic content that might contain phishing attempts
        const observer = new MutationObserver((mutations) => {
            mutations.forEach((mutation) => {
                if (mutation.type === 'childList') {
                    mutation.addedNodes.forEach((node) => {
                        if (node.nodeType === Node.ELEMENT_NODE) {
                            // Check for new forms
                            const forms = node.querySelectorAll ? node.querySelectorAll('form') : [];
                            forms.forEach(form => {
                                form.addEventListener('submit', (event) => {
                                    this.checkFormSubmission(form, event);
                                });
                            });

                            // Check for new links
                            const links = node.querySelectorAll ? node.querySelectorAll('a[href]') : [];
                            links.forEach(link => {
                                const href = link.getAttribute('href');
                                if (this.isSuspiciousLink(href)) {
                                    this.highlightSuspiciousLink(link);
                                }
                            });
                        }
                    });
                }
            });
        });

        observer.observe(document.body, {
            childList: true,
            subtree: true
        });
    }

    async checkCurrentPage() {
        // Get current page URL
        const url = window.location.href;
        
        // Skip certain URLs
        if (this.shouldSkipUrl(url)) {
            return;
        }

        try {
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

            if (response.ok) {
                const result = await response.json();
                
                if (result.prediction === 'Phishing' && result.confidence > 0.8 && !this.warningInjected) {
                    this.injectPageWarning(result);
                    this.warningInjected = true;
                }
            }
        } catch (error) {
            console.error('Error checking current page:', error);
        }
    }

    shouldSkipUrl(url) {
        const skipPatterns = [
            /^chrome:\/\//,
            /^chrome-extension:\/\//,
            /^file:\/\//,
            /^about:/,
            /^data:/
        ];

        return skipPatterns.some(pattern => pattern.test(url));
    }

    injectPageWarning(result) {
        const banner = document.createElement('div');
        banner.id = 'phishguard-content-warning';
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
        `;

        const confidence = (result.confidence * 100).toFixed(1);
        banner.innerHTML = `
            <div style="display: flex; align-items: center; justify-content: center; gap: 1rem;">
                <span style="font-size: 18px;">⚠️</span>
                <span><strong>Warning:</strong> This page has been identified as potentially dangerous (${confidence}% confidence)</span>
                <button onclick="this.parentElement.parentElement.style.display='none'" style="
                    background: rgba(255,255,255,0.2);
                    border: 1px solid rgba(255,255,255,0.3);
                    color: white;
                    padding: 0.25rem 0.5rem;
                    border-radius: 4px;
                    cursor: pointer;
                    font-size: 12px;
                ">Hide</button>
            </div>
        `;

        // Insert at the top of the page
        if (document.body) {
            document.body.insertBefore(banner, document.body.firstChild);
        }

        // Adjust body padding to account for banner
        if (document.body.style.paddingTop === '') {
            document.body.style.paddingTop = '60px';
        }
    }
}

// Initialize content script
const phishGuardContent = new PhishGuardContent();
