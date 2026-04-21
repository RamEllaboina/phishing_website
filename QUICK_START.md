# 🚀 Quick Start Guide - PhishGuard

## Quick Setup (Windows)

### Method 1: Automated Installation
```bash
# Run the Windows installer
install-windows.bat
```

### Method 2: Manual Installation

#### 1. Install Dependencies
```bash
# Install basic packages
pip install pandas numpy scipy liac-arff
pip install fastapi uvicorn pydantic requests
pip install scikit-learn matplotlib seaborn
pip install joblib cachetools loguru

# Optional (for advanced features)
pip install tldextract python-whois shap
```

#### 2. Train Models
```bash
cd ml_model
python train.py
```

#### 3. Start API Server
```bash
cd backend
python app.py
```

#### 4. Open Frontend
- Open `frontend/index.html` in your browser
- Or serve it: `cd frontend && python -m http.server 3000`

#### 5. Install Chrome Extension
1. Go to `chrome://extensions/`
2. Enable "Developer mode"
3. Click "Load unpacked"
4. Select the `extension/` directory

## API Endpoints

Once the server is running on `http://localhost:8000`:

### Check URL
```bash
curl -X POST "http://localhost:8000/predict" \
     -H "Content-Type: application/json" \
     -d '{"url": "https://example.com", "include_features": false}'
```

### Health Check
```bash
curl http://localhost:8000/health
```

### API Documentation
Visit: `http://localhost:8000/docs`

## Testing the System

### 1. Test with Dashboard
1. Open `frontend/index.html`
2. Enter a URL to scan
3. View results and analysis

### 2. Test with API
```python
import requests

response = requests.post("http://localhost:8000/predict", json={
    "url": "https://google.com",
    "include_features": True
})

print(response.json())
```

### 3. Test Browser Extension
1. Install the extension
2. Visit any website
3. Click the PhishGuard icon
4. Click "Scan Current Page"

## Troubleshooting

### Common Issues

**"Microsoft Visual C++ 14.0 required"**
- Use `install-windows.bat` script
- Or install from: https://visualstudio.microsoft.com/visual-cpp-build-tools/

**"Module not found" errors**
- Run: `pip install -r requirements-simple.txt`
- Check Python version: `python --version` (needs 3.8+)

**API server not starting**
- Check if port 8000 is free
- Ensure models are trained: `cd ml_model && python train.py`

**Extension not working**
- Make sure API server is running
- Check Chrome developer console for errors
- Verify localhost:8000 is accessible

**Feature extraction errors**
- Install optional dependencies: `pip install tldextract python-whois`
- Check internet connection for domain lookups

### Getting Help

1. Check the logs in the `logs/` directory
2. Review the full documentation in `README.md`
3. Verify all files are in the correct directories
4. Make sure the dataset is in `phishing+websites/`

## System Requirements

- **Python**: 3.8 or higher
- **Memory**: 4GB+ RAM recommended
- **Storage**: 2GB free space
- **Browser**: Chrome/Chromium for extension
- **OS**: Windows 10+, macOS 10.14+, Linux

## Performance Tips

- **API Server**: Use SSD for faster model loading
- **Memory**: Close unused applications
- **Network**: Stable internet for domain lookups
- **Browser**: Keep Chrome updated for best extension performance

## Next Steps

1. **Explore Features**: Try different URLs and see the analysis
2. **Customize**: Modify feature extraction in `feature_extractor.py`
3. **Extend**: Add new ML models or features
4. **Deploy**: Use Docker for production deployment
5. **Monitor**: Check logs and performance metrics

## Support

For detailed documentation, see `README.md`
For issues, check the troubleshooting section above
