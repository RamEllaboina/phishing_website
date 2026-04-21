"""
Advanced Model Analysis and Visualization
Performs deep analysis including SHAP values, cross-validation, and comprehensive visualizations
"""

import pandas as pd
import numpy as np
import matplotlib.pyplot as plt
import seaborn as sns
from sklearn.model_selection import cross_val_score, learning_curve
import shap
import joblib
from sklearn.metrics import roc_curve, precision_recall_curve
import warnings
warnings.filterwarnings('ignore')

class PhishingModelAnalyzer:
    def __init__(self, model_path='backend/model.pkl', scaler_path='backend/scaler.pkl'):
        self.model = joblib.load(model_path)
        self.scaler = joblib.load(scaler_path)
        self.feature_names = []
        self.load_feature_names()
        
    def load_feature_names(self):
        """Load feature names from file"""
        try:
            with open('backend/feature_names.txt', 'r') as f:
                self.feature_names = f.read().split('\n')
        except FileNotFoundError:
            print("Feature names file not found")
            
    def load_test_data(self, data_path='phishing+websites/Training Dataset.arff'):
        """Load and prepare test data for analysis"""
        import arff
        
        with open(data_path, 'r') as f:
            arff_data = arff.load(f)
        
        data = pd.DataFrame(arff_data['data'], columns=[attr[0] for attr in arff_data['attributes']])
        data['Result'] = data['Result'].map({-1: 0, 1: 1})
        
        X = data[self.feature_names]
        y = data['Result']
        
        # Scale features
        X_scaled = self.scaler.transform(X)
        
        return X_scaled, y, X
    
    def perform_shap_analysis(self, X_sample, sample_size=100):
        """Perform SHAP analysis for model explainability"""
        print("Performing SHAP analysis...")
        
        # Sample data for SHAP (to speed up computation)
        if len(X_sample) > sample_size:
            sample_indices = np.random.choice(len(X_sample), sample_size, replace=False)
            X_shap = X_sample[sample_indices]
        else:
            X_shap = X_sample
        
        # Create SHAP explainer
        if hasattr(self.model, 'predict_proba'):
            explainer = shap.TreeExplainer(self.model)
            shap_values = explainer.shap_values(X_shap)
            
            # For binary classification, get the positive class values
            if isinstance(shap_values, list):
                shap_values = shap_values[1]
        else:
            explainer = shap.KernelExplainer(self.model.predict_proba, X_shap[:10])
            shap_values = explainer.shap_values(X_shap)
            if isinstance(shap_values, list):
                shap_values = shap_values[1]
        
        return explainer, shap_values, X_shap
    
    def create_shap_plots(self, explainer, shap_values, X_shap):
        """Create SHAP visualization plots"""
        plt.figure(figsize=(12, 8))
        
        # Summary plot
        plt.subplot(2, 2, 1)
        shap.summary_plot(shap_values, X_shap, feature_names=self.feature_names, 
                         plot_type="bar", show=False)
        plt.title("SHAP Feature Importance")
        
        # Detailed summary plot
        plt.subplot(2, 2, 2)
        shap.summary_plot(shap_values, X_shap, feature_names=self.feature_names, 
                         show=False)
        plt.title("SHAP Values Distribution")
        
        plt.tight_layout()
        plt.savefig('ml_model/shap_analysis.png', dpi=300, bbox_inches='tight')
        plt.show()
    
    def analyze_feature_correlations(self, X_original):
        """Analyze feature correlations"""
        print("Analyzing feature correlations...")
        
        # Calculate correlation matrix
        corr_matrix = X_original.corr()
        
        # Create heatmap
        plt.figure(figsize=(15, 12))
        sns.heatmap(corr_matrix, annot=False, cmap='coolwarm', center=0,
                   square=True, linewidths=0.5)
        plt.title('Feature Correlation Matrix')
        plt.tight_layout()
        plt.savefig('ml_model/correlation_heatmap.png', dpi=300, bbox_inches='tight')
        plt.show()
        
        # Find highly correlated features
        high_corr_pairs = []
        for i in range(len(corr_matrix.columns)):
            for j in range(i+1, len(corr_matrix.columns)):
                if abs(corr_matrix.iloc[i, j]) > 0.7:
                    high_corr_pairs.append((
                        corr_matrix.columns[i],
                        corr_matrix.columns[j],
                        corr_matrix.iloc[i, j]
                    ))
        
        print(f"Found {len(high_corr_pairs)} highly correlated feature pairs:")
        for pair in high_corr_pairs[:10]:  # Show top 10
            print(f"{pair[0]} - {pair[1]}: {pair[2]:.3f}")
        
        return corr_matrix, high_corr_pairs
    
    def perform_cross_validation(self, X, y, cv=5):
        """Perform cross-validation analysis"""
        print("Performing cross-validation...")
        
        cv_scores = cross_val_score(self.model, X, y, cv=cv, scoring='f1')
        
        print(f"Cross-validation F1 scores: {cv_scores}")
        print(f"Mean CV F1 score: {cv_scores.mean():.4f} (+/- {cv_scores.std() * 2:.4f})")
        
        return cv_scores
    
    def create_learning_curves(self, X, y):
        """Create learning curves to analyze model performance"""
        print("Creating learning curves...")
        
        train_sizes, train_scores, test_scores = learning_curve(
            self.model, X, y, cv=5, n_jobs=-1, 
            train_sizes=np.linspace(0.1, 1.0, 10),
            scoring='f1'
        )
        
        train_mean = np.mean(train_scores, axis=1)
        train_std = np.std(train_scores, axis=1)
        test_mean = np.mean(test_scores, axis=1)
        test_std = np.std(test_scores, axis=1)
        
        plt.figure(figsize=(10, 6))
        plt.plot(train_sizes, train_mean, 'o-', color='blue', label='Training Score')
        plt.fill_between(train_sizes, train_mean - train_std, train_mean + train_std, alpha=0.1, color='blue')
        
        plt.plot(train_sizes, test_mean, 'o-', color='red', label='Cross-validation Score')
        plt.fill_between(train_sizes, test_mean - test_std, test_mean + test_std, alpha=0.1, color='red')
        
        plt.xlabel('Training Examples')
        plt.ylabel('F1 Score')
        plt.title('Learning Curves')
        plt.legend(loc='best')
        plt.grid(True)
        plt.tight_layout()
        plt.savefig('ml_model/learning_curves.png', dpi=300, bbox_inches='tight')
        plt.show()
        
        return train_sizes, train_scores, test_scores
    
    def analyze_feature_distributions(self, X_original, y):
        """Analyze feature distributions by class"""
        print("Analyzing feature distributions...")
        
        # Combine features with target for analysis
        data_with_target = X_original.copy()
        data_with_target['target'] = y
        
        # Select top features for visualization
        if hasattr(self.model, 'feature_importances_'):
            importance = self.model.feature_importances_
            top_features_idx = np.argsort(importance)[-10:]  # Top 10 features
            top_features = [self.feature_names[i] for i in top_features_idx]
        else:
            top_features = self.feature_names[:10]  # First 10 features
        
        # Create distribution plots
        fig, axes = plt.subplots(2, 5, figsize=(20, 10))
        axes = axes.ravel()
        
        for i, feature in enumerate(top_features):
            if i < 10:
                sns.histplot(data=data_with_target, x=feature, hue='target', 
                           ax=axes[i], alpha=0.7, kde=True)
                axes[i].set_title(f'{feature}')
                axes[i].legend(['Legitimate', 'Phishing'])
        
        plt.tight_layout()
        plt.savefig('ml_model/feature_distributions.png', dpi=300, bbox_inches='tight')
        plt.show()
    
    def create_roc_pr_curves(self, X_test, y_test):
        """Create ROC and Precision-Recall curves"""
        print("Creating ROC and PR curves...")
        
        # Get predictions
        y_pred_proba = self.model.predict_proba(X_test)[:, 1]
        
        # ROC Curve
        fpr, tpr, _ = roc_curve(y_test, y_pred_proba)
        
        # Precision-Recall Curve
        precision, recall, _ = precision_recall_curve(y_test, y_pred_proba)
        
        # Create plots
        fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(15, 6))
        
        # ROC Curve
        ax1.plot(fpr, tpr, color='blue', lw=2, label=f'ROC Curve')
        ax1.plot([0, 1], [0, 1], color='red', lw=2, linestyle='--', label='Random Classifier')
        ax1.set_xlabel('False Positive Rate')
        ax1.set_ylabel('True Positive Rate')
        ax1.set_title('ROC Curve')
        ax1.legend()
        ax1.grid(True)
        
        # Precision-Recall Curve
        ax2.plot(recall, precision, color='green', lw=2, label='PR Curve')
        ax2.set_xlabel('Recall')
        ax2.set_ylabel('Precision')
        ax2.set_title('Precision-Recall Curve')
        ax2.legend()
        ax2.grid(True)
        
        plt.tight_layout()
        plt.savefig('ml_model/roc_pr_curves.png', dpi=300, bbox_inches='tight')
        plt.show()
        
        return fpr, tpr, precision, recall
    
    def generate_comprehensive_report(self):
        """Generate a comprehensive analysis report"""
        print("Generating comprehensive analysis report...")
        
        # Load test data
        X_test, y_test, X_original = self.load_test_data()
        
        # Perform all analyses
        self.analyze_feature_correlations(X_original)
        self.perform_cross_validation(X_test, y_test)
        self.create_learning_curves(X_test, y_test)
        self.analyze_feature_distributions(X_original, y_test)
        self.create_roc_pr_curves(X_test, y_test)
        
        # SHAP analysis (sample for performance)
        explainer, shap_values, X_shap = self.perform_shap_analysis(X_test)
        self.create_shap_plots(explainer, shap_values, X_shap)
        
        print("Comprehensive analysis completed!")
        print("All visualizations saved to ml_model/ directory")

if __name__ == "__main__":
    # Initialize analyzer
    analyzer = PhishingModelAnalyzer()
    
    # Generate comprehensive report
    analyzer.generate_comprehensive_report()
