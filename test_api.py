"""
Simple test script for PhishGuard API
"""

import requests
import json

def test_api():
    """Test the PhishGuard API"""
    api_url = "http://localhost:8000"
    
    print("🛡️  PhishGuard API Test")
    print("=" * 40)
    
    # Test URLs
    test_urls = [
        "https://google.com",
        "https://github.com", 
        "http://192.168.1.1/login",
        "https://bit.ly/malicious"
    ]
    
    for url in test_urls:
        print(f"\n🔍 Testing: {url}")
        
        try:
            response = requests.post(
                f"{api_url}/predict",
                json={"url": url, "include_features": False},
                timeout=10
            )
            
            if response.status_code == 200:
                result = response.json()
                print(f"✅ Prediction: {result['prediction']}")
                print(f"📊 Confidence: {result['confidence']:.2%}")
                print(f"⚠️  Risk Level: {result['risk_level']}")
            else:
                print(f"❌ Error: HTTP {response.status_code}")
                
        except requests.exceptions.ConnectionError:
            print("❌ Connection Error: API server not running")
            print("💡 Start the server with: cd backend && python app.py")
            return False
        except Exception as e:
            print(f"❌ Error: {e}")
    
    print("\n" + "=" * 40)
    print("🎉 Test completed!")
    return True

if __name__ == "__main__":
    test_api()
