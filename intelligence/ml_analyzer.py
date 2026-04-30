# intelligence/ml_analyzer.py

class MLAnalyzer:
    def __init__(self):
        self.is_trained = False
        self.model = None
        self.training_history = []
    
    def predict_risk(self, scan_results):
        """Prediz risco baseado nos resultados do scan"""
        security_metrics = scan_results.get('security_metrics', {})
        overall_score = security_metrics.get('overall_score', 50)
        vulnerabilities = len(scan_results.get('vulnerabilities', []))
        open_ports = len(scan_results.get('nmap_scan', {}).get('open_ports', []))
        
        risk_score = max(0, min(100, 
            (100 - overall_score) * 0.6 + 
            (vulnerabilities * 8) +
            (open_ports * 5)
        ))
        
        if risk_score > 75:
            risk_level = 'CRITICAL'
            action = 'INTERVENÇÃO IMEDIATA REQUERIDA'
        elif risk_score > 50:
            risk_level = 'HIGH'
            action = 'REVISAR IMEDIATAMENTE'
        elif risk_score > 25:
            risk_level = 'MEDIUM'
            action = 'MONITORAR ATENTAMENTE'
        else:
            risk_level = 'LOW'
            action = 'CONTINUAR MONITORAMENTO'
        
        return {
            'risk_score': int(risk_score),
            'risk_level': risk_level,
            'recommended_action': action,
            'confidence': 0.85
        }
    
    def generate_training_data_from_history(self):
        """Gera dados de treinamento do histórico"""
        return []
    
    def train_model(self, training_data):
        """Treina o modelo"""
        self.is_trained = True
        return True


class AlertSystem:
    def __init__(self):
        self.alerts_db = 'cybershield.db'
    
    def check_and_alert(self, scan_results, ml_prediction, url, scan_id=None):
        """Verifica e gera alertas"""
        risk_score = ml_prediction.get('risk_score', 0)
        risk_level = ml_prediction.get('risk_level', 'LOW')
        
        if risk_score >= 70:
            alert = {
                'level': risk_level,
                'risk_score': risk_score,
                'url': url,
                'action': ml_prediction.get('recommended_action', 'REVISAR'),
                'message': f'ALERTA {risk_level}: Alto risco detectado em {url}',
                'scan_id': scan_id
            }
            
            try:
                import sqlite3
                conn = sqlite3.connect(self.alerts_db)
                c = conn.cursor()
                c.execute('''
                    INSERT INTO alerts (timestamp, level, url, message, risk_score, scan_id, status)
                    VALUES (?, ?, ?, ?, ?, ?, ?)
                ''', (datetime.now().isoformat(), risk_level, url, alert['message'], risk_score, scan_id, 'new'))
                conn.commit()
                conn.close()
                
                print(f"🚨 Alerta salvo: {risk_level} - {url}")
                return alert
            except Exception as e:
                print(f"Erro ao salvar alerta: {e}")
        
        return None
    
    def get_all_alerts(self, limit=50):
        """Retorna todos os alertas"""
        try:
            import sqlite3
            conn = sqlite3.connect(self.alerts_db)
            c = conn.cursor()
            c.execute('SELECT id, timestamp, level, url, message, risk_score, scan_id, status FROM alerts ORDER BY timestamp DESC LIMIT ?', (limit,))
            rows = c.fetchall()
            conn.close()
            
            alerts = []
            for row in rows:
                alerts.append({
                    'id': row[0],
                    'timestamp': row[1],
                    'level': row[2],
                    'url': row[3],
                    'message': row[4],
                    'risk_score': row[5],
                    'scan_id': row[6],
                    'status': row[7] if len(row) > 7 else 'new'
                })
            return alerts
        except:
            return []
    
    def get_active_alerts(self):
        """Retorna alertas ativos"""
        try:
            import sqlite3
            conn = sqlite3.connect(self.alerts_db)
            c = conn.cursor()
            c.execute('SELECT * FROM alerts WHERE status = "new" ORDER BY timestamp DESC')
            rows = c.fetchall()
            conn.close()
            return rows
        except:
            return []


from datetime import datetime
ml_analyzer = MLAnalyzer()
alert_system = AlertSystem()