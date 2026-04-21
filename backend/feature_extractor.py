"""
Real-time Feature Extraction for Phishing Detection
Extracts features from URLs in real-time for model prediction
"""

import re
import urllib.parse
import tldextract
import whois
import requests
from datetime import datetime
import numpy as np
from urllib.request import urlopen
from urllib.error import URLError
import ssl
import socket
import time

class URLFeatureExtractor:
    def __init__(self):
        self.feature_names = [
            'having_IP_Address', 'URL_Length', 'Shortining_Service', 'having_At_Symbol',
            'double_slash_redirecting', 'Prefix_Suffix', 'having_Sub_Domain', 'SSLfinal_State',
            'Domain_registeration_length', 'Favicon', 'port', 'HTTPS_token', 'Request_URL',
            'URL_of_Anchor', 'Links_in_tags', 'SFH', 'Submitting_to_email', 'Abnormal_URL',
            'Redirect', 'on_mouseover', 'RightClick', 'popUpWidnow', 'Iframe', 'age_of_domain',
            'DNSRecord', 'web_traffic', 'Page_Rank', 'Google_Index', 'Links_pointing_to_page',
            'Statistical_report'
        ]
        
        # Common shortening services
        self.shortening_services = [
            'bit.ly', 'tinyurl.com', 'goo.gl', 't.co', 'ow.ly', 'is.gd', 'buff.ly',
            'adf.ly', 'bit.do', 'mcaf.ee', 'su.pr', 'go2.me', 'cli.gs', 'yfrog.com',
            'migre.me', 'ff.im', 'tiny.cc', 'url4.eu', 'twit.ac', 'su.pr', 'b2l.me'
        ]
        
        # Cache for domain information
        self.domain_cache = {}
        
    def extract_features(self, url):
        """Extract all features from a URL"""
        try:
            features = {}
            
            # Basic URL features
            features['having_IP_Address'] = self.has_ip_address(url)
            features['URL_Length'] = self.get_url_length(url)
            features['Shortining_Service'] = self.is_shortening_service(url)
            features['having_At_Symbol'] = self.has_at_symbol(url)
            features['double_slash_redirecting'] = self.has_double_slash_redirect(url)
            features['Prefix_Suffix'] = self.has_prefix_suffix(url)
            features['having_Sub_Domain'] = self.count_subdomains(url)
            features['HTTPS_token'] = self.has_https_token(url)
            
            # Domain-based features
            domain_info = self.get_domain_info(url)
            features.update(domain_info)
            
            # Content-based features (simulated for real-time extraction)
            content_features = self.get_content_features(url)
            features.update(content_features)
            
            # Technical features
            tech_features = self.get_technical_features(url)
            features.update(tech_features)
            
            # Ensure all features are present
            for feature in self.feature_names:
                if feature not in features:
                    features[feature] = 0
            
            # Return features in the correct order
            return [features[feature] for feature in self.feature_names]
            
        except Exception as e:
            print(f"Error extracting features from {url}: {e}")
            # Return default features if extraction fails
            return [0] * len(self.feature_names)
    
    def has_ip_address(self, url):
        """Check if URL contains IP address"""
        ip_pattern = r'\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b'
        return 1 if re.search(ip_pattern, url) else -1
    
    def get_url_length(self, url):
        """Categorize URL length"""
        length = len(url)
        if length < 54:
            return 0  # Short
        elif length <= 75:
            return 1  # Medium
        else:
            return -1  # Long
    
    def is_shortening_service(self, url):
        """Check if URL uses shortening service"""
        try:
            extracted = tldextract.extract(url)
            domain = f"{extracted.domain}.{extracted.suffix}"
            return 1 if domain in self.shortening_services else -1
        except:
            return -1
    
    def has_at_symbol(self, url):
        """Check if URL contains @ symbol"""
        return 1 if '@' in url else -1
    
    def has_double_slash_redirect(self, url):
        """Check for double slash redirecting"""
        return 1 if '//' in url[url.find('//')+2:] else -1
    
    def has_prefix_suffix(self, url):
        """Check for prefix/suffix separation with '-'"""
        try:
            extracted = tldextract.extract(url)
            domain = extracted.domain
            return 1 if '-' in domain else -1
        except:
            return -1
    
    def count_subdomains(self, url):
        """Count subdomains in URL"""
        try:
            extracted = tldextract.extract(url)
            subdomain = extracted.subdomain
            
            if not subdomain:
                return -1  # No subdomain
            elif subdomain.count('.') == 0:
                return 0   # One subdomain
            else:
                return 1   # Multiple subdomains
        except:
            return -1
    
    def has_https_token(self, url):
        """Check for HTTPS token in domain"""
        try:
            extracted = tldextract.extract(url)
            domain = extracted.domain.lower()
            return 1 if 'https' in domain else -1
        except:
            return -1
    
    def get_domain_info(self, url):
        """Extract domain-related features"""
        features = {}
        
        try:
            extracted = tldextract.extract(url)
            domain_name = f"{extracted.domain}.{extracted.suffix}"
            
            # Check cache first
            if domain_name in self.domain_cache:
                return self.domain_cache[domain_name]
            
            # SSL/HTTPS check
            features['SSLfinal_State'] = self.check_ssl_certificate(url)
            
            # Domain registration length
            features['Domain_registeration_length'] = self.get_domain_registration_length(domain_name)
            
            # Domain age
            features['age_of_domain'] = self.get_domain_age(domain_name)
            
            # DNS record
            features['DNSRecord'] = self.check_dns_record(domain_name)
            
            # Web traffic (simulated - would need API in production)
            features['web_traffic'] = self.get_web_traffic_estimate(domain_name)
            
            # Page rank (simulated)
            features['Page_Rank'] = self.get_page_rank_estimate(domain_name)
            
            # Google index (simulated)
            features['Google_Index'] = self.check_google_index(domain_name)
            
            # Cache the results
            self.domain_cache[domain_name] = features
            
        except Exception as e:
            print(f"Error getting domain info: {e}")
            # Set default values
            features = {
                'SSLfinal_State': -1,
                'Domain_registeration_length': -1,
                'age_of_domain': -1,
                'DNSRecord': -1,
                'web_traffic': 0,
                'Page_Rank': -1,
                'Google_Index': -1
            }
        
        return features
    
    def check_ssl_certificate(self, url):
        """Check SSL certificate validity"""
        try:
            if not url.startswith(('http://', 'https://')):
                url = 'https://' + url
            
            parsed = urllib.parse.urlparse(url)
            hostname = parsed.hostname
            
            if not hostname:
                return -1
            
            # Create SSL context
            context = ssl.create_default_context()
            
            # Try to establish SSL connection
            with socket.create_connection((hostname, 443), timeout=5) as sock:
                with context.wrap_socket(sock, server_hostname=hostname) as ssock:
                    cert = ssock.getpeercert()
                    
                    # Check certificate validity
                    if cert:
                        # Check if certificate is expired
                        expiry_date = datetime.strptime(cert['notAfter'], '%b %d %H:%M:%S %Y %Z')
                        if expiry_date > datetime.now():
                            return 1  # Valid SSL
                        else:
                            return -1  # Expired SSL
            
            return -1  # No SSL or invalid
            
        except Exception:
            return -1
    
    def get_domain_registration_length(self, domain):
        """Get domain registration length"""
        try:
            w = whois.whois(domain)
            
            if w.creation_date:
                if isinstance(w.creation_date, list):
                    creation_date = w.creation_date[0]
                else:
                    creation_date = w.creation_date
                
                if w.expiration_date:
                    if isinstance(w.expiration_date, list):
                        expiration_date = w.expiration_date[0]
                    else:
                        expiration_date = w.expiration_date
                    
                    # Calculate registration length in years
                    reg_length = (expiration_date - creation_date).days / 365
                    
                    if reg_length >= 1:
                        return 1  # Long registration
                    else:
                        return -1  # Short registration
            
            return -1  # Unknown
            
        except Exception:
            return -1
    
    def get_domain_age(self, domain):
        """Get domain age in months"""
        try:
            w = whois.whois(domain)
            
            if w.creation_date:
                if isinstance(w.creation_date, list):
                    creation_date = w.creation_date[0]
                else:
                    creation_date = w.creation_date
                
                age_months = (datetime.now() - creation_date).days / 30
                
                if age_months >= 6:
                    return 1  # Old domain
                else:
                    return -1  # New domain
            
            return -1  # Unknown
            
        except Exception:
            return -1
    
    def check_dns_record(self, domain):
        """Check DNS record existence"""
        try:
            socket.gethostbyname(domain)
            return 1  # DNS record exists
        except socket.gaierror:
            return -1  # No DNS record
        except Exception:
            return -1
    
    def get_web_traffic_estimate(self, domain):
        """Estimate web traffic (simulated)"""
        # In production, this would use Alexa API or similar
        # For now, return a simulated value
        import random
        return random.choice([-1, 0, 1])
    
    def get_page_rank_estimate(self, domain):
        """Estimate page rank (simulated)"""
        # In production, this would use actual Page Rank API
        # For now, return a simulated value
        import random
        return random.choice([-1, 1])
    
    def check_google_index(self, domain):
        """Check if domain is indexed by Google (simulated)"""
        # In production, this would use Google Search API
        # For now, return a simulated value
        import random
        return random.choice([1, -1])
    
    def get_content_features(self, url):
        """Extract content-based features (simulated for real-time)"""
        features = {
            'Favicon': -1,  # Would need to fetch and analyze favicon
            'port': -1,    # Would need to check open ports
            'Request_URL': -1,  # Would need to fetch and analyze page
            'URL_of_Anchor': 0,  # Would need to parse HTML
            'Links_in_tags': -1,  # Would need to parse HTML
            'SFH': 0,  # Server Form Handler
            'Submitting_to_email': -1,  # Would need to parse forms
            'Abnormal_URL': -1,  # Would need to analyze page content
            'Redirect': 0,  # Would need to check redirects
            'on_mouseover': -1,  # Would need to parse JavaScript
            'RightClick': -1,  # Would need to parse JavaScript
            'popUpWidnow': -1,  # Would need to parse JavaScript
            'Iframe': -1,  # Would need to parse HTML
            'Links_pointing_to_page': 0,  # Would need backlink analysis
            'Statistical_report': -1  # Would need external analysis
        }
        
        # Try to make some basic checks without full page fetch
        try:
            # Check for common port usage
            parsed = urllib.parse.urlparse(url)
            if parsed.port and parsed.port not in [80, 443]:
                features['port'] = 1
            
            # Basic URL analysis for abnormal patterns
            if len(parsed.path) > 100 or parsed.query.count('&') > 10:
                features['Abnormal_URL'] = 1
            
        except Exception:
            pass
        
        return features
    
    def get_technical_features(self, url):
        """Extract technical features"""
        features = {}
        
        # Most technical features are covered in other methods
        # This method can be extended for additional technical analysis
        
        return features
    
    def extract_features_batch(self, urls):
        """Extract features for multiple URLs"""
        features_list = []
        
        for url in urls:
            features = self.extract_features(url)
            features_list.append(features)
        
        return np.array(features_list)

# Example usage and testing
if __name__ == "__main__":
    extractor = URLFeatureExtractor()
    
    # Test URLs
    test_urls = [
        "https://www.google.com",
        "http://192.168.1.1/login",
        "https://bit.ly/malicious",
        "https://www.amazon.com",
        "http://example-phishing.com/login"
    ]
    
    for url in test_urls:
        features = extractor.extract_features(url)
        print(f"URL: {url}")
        print(f"Features extracted: {len(features)}")
        print(f"Sample features: IP={features[0]}, Length={features[1]}, Shortening={features[2]}")
        print("-" * 50)
