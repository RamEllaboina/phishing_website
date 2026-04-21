"""
Setup script for PhishGuard - Advanced Phishing Detection System
Automated installation and configuration
"""

import os
import sys
import subprocess
import platform
import urllib.request
from pathlib import Path

class PhishGuardSetup:
    def __init__(self):
        self.project_root = Path(__file__).parent
        self.python_executable = sys.executable
        
    def print_step(self, step, message):
        """Print formatted step message"""
        print(f"\n📋 Step {step}: {message}")
        print("=" * 50)
    
    def run_command(self, command, description):
        """Run a command and handle errors"""
        print(f"🔄 {description}...")
        try:
            result = subprocess.run(
                command, 
                shell=True, 
                check=True, 
                capture_output=True, 
                text=True
            )
            print(f"✅ {description} completed successfully")
            return result.stdout
        except subprocess.CalledProcessError as e:
            print(f"❌ Error in {description}: {e.stderr}")
            return None
    
    def check_python_version(self):
        """Check if Python version is compatible"""
        self.print_step(1, "Checking Python version")
        
        version = sys.version_info
        if version.major < 3 or (version.major == 3 and version.minor < 8):
            print("❌ Python 3.8 or higher is required")
            print(f"Current version: {version.major}.{version.minor}.{version.micro}")
            return False
        
        print(f"✅ Python version: {version.major}.{version.minor}.{version.micro}")
        return True
    
    def install_dependencies(self):
        """Install Python dependencies"""
        self.print_step(2, "Installing Python dependencies")
        
        requirements_file = self.project_root / "requirements.txt"
        if not requirements_file.exists():
            print("❌ requirements.txt not found")
            return False
        
        command = f'"{self.python_executable}" -m pip install -r "{requirements_file}"'
        result = self.run_command(command, "Installing dependencies")
        
        return result is not None
    
    def check_dataset(self):
        """Check if dataset is available"""
        self.print_step(3, "Checking dataset")
        
        dataset_path = self.project_root / "phishing+websites" / "Training Dataset.arff"
        if dataset_path.exists():
            print(f"✅ Dataset found at: {dataset_path}")
            return True
        else:
            print("❌ Dataset not found")
            print("Please ensure the dataset is in the 'phishing+websites/' directory")
            return False
    
    def train_models(self):
        """Train the ML models"""
        self.print_step(4, "Training ML models")
        
        train_script = self.project_root / "ml_model" / "train.py"
        if not train_script.exists():
            print("❌ train.py not found")
            return False
        
        command = f'cd "{self.project_root / "ml_model"}" && "{self.python_executable}" train.py'
        result = self.run_command(command, "Training models")
        
        return result is not None
    
    def run_analysis(self):
        """Run model analysis"""
        self.print_step(5, "Running model analysis")
        
        analysis_script = self.project_root / "ml_model" / "analysis.py"
        if not analysis_script.exists():
            print("❌ analysis.py not found")
            return False
        
        command = f'cd "{self.project_root / "ml_model"}" && "{self.python_executable}" analysis.py'
        result = self.run_command(command, "Running analysis")
        
        return result is not None
    
    def test_api_server(self):
        """Test if API server can start"""
        self.print_step(6, "Testing API server")
        
        app_script = self.project_root / "backend" / "app.py"
        if not app_script.exists():
            print("❌ app.py not found")
            return False
        
        # Check if required files exist
        model_file = self.project_root / "backend" / "model.pkl"
        scaler_file = self.project_root / "backend" / "scaler.pkl"
        
        if not model_file.exists():
            print("❌ model.pkl not found - please train models first")
            return False
        
        if not scaler_file.exists():
            print("❌ scaler.pkl not found - please train models first")
            return False
        
        print("✅ API server files found")
        return True
    
    def create_directories(self):
        """Create necessary directories"""
        self.print_step(7, "Creating directories")
        
        directories = [
            "logs",
            "backend",
            "ml_model",
            "frontend",
            "extension"
        ]
        
        for directory in directories:
            dir_path = self.project_root / directory
            dir_path.mkdir(exist_ok=True)
            print(f"✅ Directory: {directory}")
        
        return True
    
    def generate_startup_script(self):
        """Generate startup script for convenience"""
        self.print_step(8, "Creating startup scripts")
        
        # Windows batch file
        if platform.system() == "Windows":
            startup_script = self.project_root / "start.bat"
            with open(startup_script, 'w') as f:
                f.write("""@echo off
echo Starting PhishGuard API Server...
cd /d "%~dp0backend"
python app.py
pause
""")
            print("✅ Created start.bat")
        
        # Unix shell script
        else:
            startup_script = self.project_root / "start.sh"
            with open(startup_script, 'w') as f:
                f.write("""#!/bin/bash
echo "Starting PhishGuard API Server..."
cd "$(dirname "$0")/backend"
python app.py
""")
            os.chmod(startup_script, 0o755)
            print("✅ Created start.sh")
        
        return True
    
    def print_completion_message(self):
        """Print completion message with next steps"""
        print("\n" + "="*60)
        print("🎉 PhishGuard Setup Complete!")
        print("="*60)
        
        print("\n📁 Project Structure:")
        print("├── backend/          # FastAPI server")
        print("├── ml_model/         # ML models and analysis")
        print("├── frontend/         # Web dashboard")
        print("├── extension/        # Chrome extension")
        print("└── logs/            # Log files")
        
        print("\n🚀 Next Steps:")
        print("1. Start the API server:")
        if platform.system() == "Windows":
            print("   Run: start.bat")
        else:
            print("   Run: ./start.sh")
        print("   Or: cd backend && python app.py")
        
        print("\n2. Open the frontend dashboard:")
        print("   Open frontend/index.html in your browser")
        
        print("\n3. Install the Chrome extension:")
        print("   - Go to chrome://extensions/")
        print("   - Enable Developer mode")
        print("   - Load unpacked extension from 'extension/' folder")
        
        print("\n4. API Documentation:")
        print("   http://localhost:8000/docs")
        
        print("\n⚠️  Important:")
        print("- Make sure the API server is running before using the extension")
        print("- The extension requires localhost:8000 to be accessible")
        print("- Check the logs if you encounter any issues")
        
        print("\n📚 For more information, see README.md")
        print("="*60)
    
    def run_setup(self):
        """Run the complete setup process"""
        print("🛡️  PhishGuard - Advanced Phishing Detection System")
        print("🚀 Starting automated setup...")
        
        steps = [
            self.check_python_version,
            self.create_directories,
            self.install_dependencies,
            self.check_dataset,
            self.train_models,
            self.run_analysis,
            self.test_api_server,
            self.generate_startup_script
        ]
        
        for i, step in enumerate(steps, 1):
            if not step():
                print(f"\n❌ Setup failed at step {i}")
                print("Please check the error messages above and try again")
                return False
        
        self.print_completion_message()
        return True

def main():
    """Main setup function"""
    setup = PhishGuardSetup()
    
    try:
        success = setup.run_setup()
        if success:
            print("\n✨ Setup completed successfully!")
        else:
            print("\n💥 Setup failed. Please check the errors above.")
            sys.exit(1)
    except KeyboardInterrupt:
        print("\n\n⏹️  Setup cancelled by user")
        sys.exit(1)
    except Exception as e:
        print(f"\n💥 Unexpected error: {e}")
        sys.exit(1)

if __name__ == "__main__":
    main()
