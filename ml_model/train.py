"""
Phishing Detection Model Training Script
Handles data loading, preprocessing, and training multiple ML models
"""

import pandas as pd
import numpy as np
import arff
from sklearn.model_selection import train_test_split, GridSearchCV, cross_val_score
from sklearn.ensemble import RandomForestClassifier
from sklearn.svm import SVC
from sklearn.neural_network import MLPClassifier
from sklearn.metrics import accuracy_score, precision_score, recall_score, f1_score, roc_auc_score, confusion_matrix, classification_report
from sklearn.preprocessing import StandardScaler
import joblib
import warnings
warnings.filterwarnings('ignore')

class PhishingModelTrainer:
    def __init__(self, data_path):
        self.data_path = data_path
        self.data = None
        self.X = None
        self.y = None
        self.X_train = None
        self.X_test = None
        self.y_train = None
        self.y_test = None
        self.scaler = StandardScaler()
        self.models = {}
        self.best_model = None
        self.feature_names = []
        
    def load_data(self):
        """Load ARFF dataset and convert to DataFrame"""
        print("Loading dataset...")
        
        with open(self.data_path, 'r') as f:
            arff_data = arff.load(f)
        
        # Extract data and attribute names
        self.data = pd.DataFrame(arff_data['data'], columns=[attr[0] for attr in arff_data['attributes']])
        self.feature_names = [col for col in self.data.columns if col != 'Result']
        
        print(f"Dataset loaded: {self.data.shape}")
        print(f"Features: {len(self.feature_names)}")
        print(f"Target distribution: {self.data['Result'].value_counts()}")
        
        return self.data
    
    def preprocess_data(self):
        """Preprocess the data"""
        print("Preprocessing data...")
        
        # Convert target to binary (0 for legitimate, 1 for phishing)
        print(f"Original target unique values: {self.data['Result'].unique()}")
        # Convert string values to integers first, then map
        self.data['Result'] = pd.to_numeric(self.data['Result'], errors='coerce')
        self.data['Result'] = self.data['Result'].map({-1: 0, 1: 1})
        print(f"Mapped target unique values: {self.data['Result'].unique()}")
        
        # Convert all feature columns to numeric
        for col in self.feature_names:
            self.data[col] = pd.to_numeric(self.data[col], errors='coerce')
        
        # Handle any missing values
        if self.data.isnull().sum().sum() > 0:
            print("Handling missing values...")
            self.data = self.data.fillna(0)  # Fill with 0 instead of median for categorical data
        
        # Split features and target
        self.X = self.data[self.feature_names]
        self.y = self.data['Result']
        
        # Split data (80/20 split) - use regular split instead of stratified to avoid class imbalance issues
        self.X_train, self.X_test, self.y_train, self.y_test = train_test_split(
            self.X, self.y, test_size=0.2, random_state=42
        )
        
        # Check class distribution in training set
        print(f"Training set class distribution: {self.y_train.value_counts()}")
        print(f"Test set class distribution: {self.y_test.value_counts()}")
        
        # Scale features
        self.X_train_scaled = self.scaler.fit_transform(self.X_train)
        self.X_test_scaled = self.scaler.transform(self.X_test)
        
        print(f"Training set: {self.X_train.shape}")
        print(f"Test set: {self.X_test.shape}")
        
    def train_random_forest(self):
        """Train Random Forest model with hyperparameter tuning"""
        print("Training Random Forest...")
        
        # Define parameter grid
        param_grid = {
            'n_estimators': [100, 200, 300],
            'max_depth': [10, 20, None],
            'min_samples_split': [2, 5, 10],
            'min_samples_leaf': [1, 2, 4]
        }
        
        rf = RandomForestClassifier(random_state=42)
        grid_search = GridSearchCV(rf, param_grid, cv=5, scoring='f1', n_jobs=-1)
        grid_search.fit(self.X_train_scaled, self.y_train)
        
        self.models['RandomForest'] = grid_search.best_estimator_
        print(f"Best RF params: {grid_search.best_params_}")
        
    def train_svm(self):
        """Train Support Vector Machine"""
        print("Training SVM...")
        
        # Define parameter grid
        param_grid = {
            'C': [0.1, 1, 10],
            'kernel': ['rbf', 'linear'],
            'gamma': ['scale', 'auto']
        }
        
        svm = SVC(random_state=42, probability=True)
        grid_search = GridSearchCV(svm, param_grid, cv=5, scoring='f1', n_jobs=-1)
        grid_search.fit(self.X_train_scaled, self.y_train)
        
        self.models['SVM'] = grid_search.best_estimator_
        print(f"Best SVM params: {grid_search.best_params_}")
        
    def train_neural_network(self):
        """Train Neural Network"""
        print("Training Neural Network...")
        
        # Define parameter grid
        param_grid = {
            'hidden_layer_sizes': [(100,), (100, 50), (150, 100, 50)],
            'activation': ['relu', 'tanh'],
            'alpha': [0.0001, 0.001, 0.01],
            'learning_rate': ['constant', 'adaptive']
        }
        
        nn = MLPClassifier(random_state=42, max_iter=1000)
        grid_search = GridSearchCV(nn, param_grid, cv=5, scoring='f1', n_jobs=-1)
        grid_search.fit(self.X_train_scaled, self.y_train)
        
        self.models['NeuralNetwork'] = grid_search.best_estimator_
        print(f"Best NN params: {grid_search.best_params_}")
        
    def evaluate_models(self):
        """Evaluate all models and return metrics"""
        print("Evaluating models...")
        
        results = {}
        
        for name, model in self.models.items():
            # Predictions
            y_pred = model.predict(self.X_test_scaled)
            y_pred_proba = model.predict_proba(self.X_test_scaled)[:, 1]
            
            # Metrics
            results[name] = {
                'accuracy': accuracy_score(self.y_test, y_pred),
                'precision': precision_score(self.y_test, y_pred),
                'recall': recall_score(self.y_test, y_pred),
                'f1': f1_score(self.y_test, y_pred),
                'roc_auc': roc_auc_score(self.y_test, y_pred_proba),
                'confusion_matrix': confusion_matrix(self.y_test, y_pred),
                'classification_report': classification_report(self.y_test, y_pred)
            }
            
            print(f"\n{name} Results:")
            print(f"Accuracy: {results[name]['accuracy']:.4f}")
            print(f"F1-Score: {results[name]['f1']:.4f}")
            print(f"ROC-AUC: {results[name]['roc_auc']:.4f}")
        
        # Find best model based on F1-score
        self.best_model = max(self.models.keys(), key=lambda x: results[x]['f1'])
        print(f"\nBest model: {self.best_model}")
        
        return results
    
    def get_feature_importance(self):
        """Get feature importance from the best model"""
        if hasattr(self.models[self.best_model], 'feature_importances_'):
            importance = self.models[self.best_model].feature_importances_
            feature_importance = pd.DataFrame({
                'feature': self.feature_names,
                'importance': importance
            }).sort_values('importance', ascending=False)
            
            print("\nTop 10 Most Important Features:")
            print(feature_importance.head(10))
            
            return feature_importance
        else:
            print("Feature importance not available for this model")
            return None
    
    def save_models(self, output_dir='backend/'):
        """Save the best model and scaler"""
        import os
        os.makedirs(output_dir, exist_ok=True)
        
        # Save best model
        joblib.dump(self.models[self.best_model], f'{output_dir}model.pkl')
        joblib.dump(self.scaler, f'{output_dir}scaler.pkl')
        
        # Save feature names
        with open(f'{output_dir}feature_names.txt', 'w') as f:
            f.write('\n'.join(self.feature_names))
        
        print(f"Models saved to {output_dir}")
        print(f"Best model: {self.best_model}")
    
    def run_complete_training(self):
        """Run the complete training pipeline"""
        print("Starting complete training pipeline...")
        
        # Load and preprocess data
        self.load_data()
        self.preprocess_data()
        
        # Train models
        self.train_random_forest()
        self.train_svm()
        self.train_neural_network()
        
        # Evaluate models
        results = self.evaluate_models()
        
        # Get feature importance
        feature_importance = self.get_feature_importance()
        
        # Save models
        self.save_models()
        
        return results, feature_importance

if __name__ == "__main__":
    # Initialize trainer with correct path
    dataset_path = '../phishing+websites/Training Dataset.arff'
    trainer = PhishingModelTrainer(dataset_path)
    
    # Run complete training
    results, feature_importance = trainer.run_complete_training()
    
    print("\nTraining completed successfully!")
