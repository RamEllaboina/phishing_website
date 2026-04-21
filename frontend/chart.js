/* Minimal Chart.js replacement for PhishGuard */
class SimpleChart {
    constructor(canvasId, type = 'line') {
        this.canvas = document.getElementById(canvasId);
        this.ctx = this.canvas.getContext('2d');
        this.type = type;
    }

    drawLineChart(data, labels) {
        const width = this.canvas.width;
        const height = this.canvas.height;
        const padding = 40;
        
        // Clear canvas
        this.ctx.clearRect(0, 0, width, height);
        
        // Draw axes
        this.ctx.strokeStyle = '#e2e8f0';
        this.ctx.lineWidth = 1;
        this.ctx.beginPath();
        this.ctx.moveTo(padding, padding);
        this.ctx.lineTo(padding, height - padding);
        this.ctx.lineTo(width - padding, height - padding);
        this.ctx.stroke();
        
        this.ctx.beginPath();
        this.ctx.moveTo(padding, padding);
        this.ctx.lineTo(width - padding, padding);
        this.ctx.stroke();
        
        // Find max value for scaling
        const maxValue = Math.max(...data.flat());
        const xStep = (width - 2 * padding) / (labels.length - 1);
        const yScale = (height - 2 * padding) / maxValue;
        
        // Draw data lines
        data.forEach((dataset, datasetIndex) => {
            const color = datasetIndex === 0 ? '#ef4444' : '#22c55e';
            this.ctx.strokeStyle = color;
            this.ctx.lineWidth = 2;
            this.ctx.beginPath();
            
            dataset.forEach((value, index) => {
                const x = padding + index * xStep;
                const y = height - padding - (value * yScale);
                
                if (index === 0) {
                    this.ctx.moveTo(x, y);
                } else {
                    this.ctx.lineTo(x, y);
                }
            });
            
            this.ctx.stroke();
        });
        
        // Draw labels
        this.ctx.fillStyle = '#64748b';
        this.ctx.font = '12px Arial';
        labels.forEach((label, index) => {
            const x = padding + index * xStep;
            this.ctx.fillText(label, x - 20, height - padding + 20);
        });
    }

    drawDoughnutChart(data, labels) {
        const width = this.canvas.width;
        const height = this.canvas.height;
        const centerX = width / 2;
        const centerY = height / 2;
        const radius = Math.min(width, height) / 3;
        
        // Clear canvas
        this.ctx.clearRect(0, 0, width, height);
        
        const total = data.reduce((sum, value) => sum + value, 0);
        let currentAngle = -Math.PI / 2;
        
        const colors = ['#ef4444', '#f59e0b', '#3b82f6', '#22c55e'];
        
        data.forEach((value, index) => {
            const sliceAngle = (value / total) * 2 * Math.PI;
            
            // Draw slice
            this.ctx.fillStyle = colors[index];
            this.ctx.beginPath();
            this.ctx.moveTo(centerX, centerY);
            this.ctx.arc(centerX, centerY, radius, currentAngle, currentAngle + sliceAngle);
            this.ctx.closePath();
            this.ctx.fill();
            
            currentAngle += sliceAngle;
        });
        
        // Draw center circle for doughnut effect
        this.ctx.fillStyle = '#ffffff';
        this.ctx.beginPath();
        this.ctx.arc(centerX, centerY, radius * 0.6, 0, 2 * Math.PI);
        this.ctx.fill();
    }
}

// Export for use in HTML
window.SimpleChart = SimpleChart;
