document.addEventListener('DOMContentLoaded', function() {
    console.log('CyberShield MZ - Plataforma de Ciberinteligência carregada!');
    
    // ==================== SCANNER PRINCIPAL ====================
    const scanButton = document.getElementById('scan-button');
    const urlInput = document.getElementById('url-input');
    const progressContainer = document.getElementById('progress-container');
    const progressBar = document.getElementById('progress');
    const progressText = document.getElementById('progress-text');
    const resultsDiv = document.getElementById('results');
    const resultsContent = document.getElementById('results-content');
    const vulnerabilityCount = document.getElementById('vulnerability-count');
    const recommendationsList = document.getElementById('recommendations-list');
    const securityScore = document.getElementById('security-score');
    const exportButton = document.getElementById('export-pdf-button');
    const saveButton = document.getElementById('save-scan-button');
    const refreshHistoryButton = document.getElementById('refresh-history');
    const historyList = document.getElementById('history-list');
    
    let currentScanId = null;
    let currentResults = null;
    
    if (scanButton) {
        scanButton.addEventListener('click', startNewScan);
    }
    
    function startNewScan() {
        const url = urlInput.value.trim();
        
        if (!url) {
            showAlert('Por favor, insira uma URL válida.', 'warning');
            return;
        }
        
        if (!isValidUrl(url)) {
            showAlert('URL inválida. Use https://exemplo.com', 'error');
            return;
        }
        
        scanButton.disabled = true;
        scanButton.textContent = 'Verificando...';
        progressContainer.style.display = 'block';
        resultsDiv.classList.remove('active');
        
        performScan(url);
    }
    
    function performScan(url) {
        let progress = 0;
        const progressInterval = setInterval(() => {
            progress += 2;
            if (progressBar) progressBar.style.width = progress + '%';
            
            if (progress <= 15) {
                progressText.textContent = '🔒 Verificando SSL/TLS...';
            } else if (progress <= 30) {
                progressText.textContent = '📋 Analisando headers de segurança...';
            } else if (progress <= 45) {
                progressText.textContent = '🕵️ Detectando vulnerabilidades...';
            } else if (progress <= 60) {
                progressText.textContent = '🌐 Executando Nmap scan...';
            } else if (progress <= 75) {
                progressText.textContent = '🐱 Executando Nikto scan...';
            } else if (progress <= 90) {
                progressText.textContent = '🤖 Analisando com IA...';
            } else {
                progressText.textContent = '📊 Gerando relatório...';
            }
        }, 100);
        
        fetch('/scan', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ url: url })
        })
        .then(response => response.json())
        .then(data => {
            clearInterval(progressInterval);
            progressBar.style.width = '100%';
            
            setTimeout(() => {
                if (data.success) {
                    currentResults = data.results;
                    currentScanId = data.scan_id;
                    displayResults(data.results, data.report);
                    loadScanHistory();
                    showAlert('✅ Verificação concluída com sucesso!', 'success');
                } else {
                    showAlert('❌ Erro: ' + data.error, 'error');
                }
                
                scanButton.disabled = false;
                scanButton.textContent = '🚀 Iniciar Verificação Completa';
                progressContainer.style.display = 'none';
            }, 500);
        })
        .catch(error => {
            clearInterval(progressInterval);
            showAlert('❌ Erro: ' + error.message, 'error');
            scanButton.disabled = false;
            scanButton.textContent = '🚀 Iniciar Verificação Completa';
            progressContainer.style.display = 'none';
        });
    }
    
    window.exportPentestPDF = function(pentestId) {
    window.open(`/api/pentest/export/${pentestId}`, '_blank');
}
    // ==================== EXIBIR RESULTADOS ====================
    function displayResults(results, report) {
        resultsDiv.classList.add('active');
        displaySecurityScore(results.security_metrics);
        
        let criticalCount = 0, warningCount = 0, safeCount = 0;
        resultsContent.innerHTML = '';
        
        const updateCounts = (status) => {
            if (status === 'danger') criticalCount++;
            else if (status === 'warning') warningCount++;
            else safeCount++;
        };
        
        const addResultItem = (result, icon = '') => {
            const el = document.createElement('div');
            el.className = `result-item ${getStatusClass(result.status)}`;
            el.innerHTML = `
                <div class="result-header">
                    <div class="result-title">${icon} ${result.title}</div>
                    <div class="result-status ${getStatusClass(result.status)}">${getStatusText(result.status)}</div>
                </div>
                <div class="result-details">${result.details || result.description || ''}</div>
                ${result.recommendation ? `<div class="result-details" style="margin-top: 10px;"><strong>📝 Recomendação:</strong> ${result.recommendation}</div>` : ''}
            `;
            resultsContent.appendChild(el);
        };
        
        if (results.ssl) {
            addResultItem(results.ssl, '🔒');
            updateCounts(results.ssl.status);
        }
        
        if (results.headers) {
            Object.values(results.headers).forEach(h => {
                addResultItem(h, '📋');
                updateCounts(h.status);
            });
        }
        
        if (results.vulnerabilities) {
            results.vulnerabilities.forEach(v => {
                addResultItem(v, '⚠️');
                updateCounts(v.status);
            });
        }
        
        // Nmap Results
        if (results.nmap_scan && results.nmap_scan.open_ports) {
            const nmapDiv = document.createElement('div');
            nmapDiv.className = `result-item ${results.nmap_scan.risk_level === 'Critical' ? 'status-danger' : 'status-warning'}`;
            nmapDiv.innerHTML = `
                <div class="result-header">
                    <div class="result-title">🌐 Scan Nmap</div>
                    <div class="result-status ${results.nmap_scan.risk_level === 'Critical' ? 'status-danger' : 'status-warning'}">
                        Risco: ${results.nmap_scan.risk_level}
                    </div>
                </div>
                <div class="result-details">
                    <strong>Portas Abertas:</strong> ${results.nmap_scan.open_ports.length > 0 ? results.nmap_scan.open_ports.join(', ') : 'Nenhuma'}<br>
                    <strong>Serviços Detectados:</strong><br>
                    ${Object.entries(results.nmap_scan.services || {}).map(([port, service]) => `• Porta ${port}: ${service}`).join('<br>')}
                    <strong>Score de Risco:</strong> ${results.nmap_scan.risk_score}/100
                </div>
            `;
            resultsContent.appendChild(nmapDiv);
        }
        
        // Nikto Results
        if (results.nikto_scan && results.nikto_scan.vulnerabilities) {
            const niktoDiv = document.createElement('div');
            niktoDiv.className = `result-item ${results.nikto_scan.total_found > 0 ? 'status-danger' : 'status-safe'}`;
            niktoDiv.innerHTML = `
                <div class="result-header">
                    <div class="result-title">🐱 Scan Nikto</div>
                    <div class="result-status ${results.nikto_scan.total_found > 0 ? 'status-danger' : 'status-safe'}">
                        ${results.nikto_scan.total_found} vulnerabilidades
                    </div>
                </div>
                <div class="result-details">
                    ${results.nikto_scan.vulnerabilities.map(v => `• ${v.name} - ${v.severity}<br>`).join('')}
                    <strong>Score de Risco:</strong> ${results.nikto_scan.risk_score || 0}/100
                </div>
            `;
            resultsContent.appendChild(niktoDiv);
        }
        
        // Host Analysis
        if (results.host_analysis && results.host_analysis.dns_info) {
            const hostDiv = document.createElement('div');
            hostDiv.className = 'result-item status-safe';
            hostDiv.innerHTML = `
                <div class="result-header">
                    <div class="result-title">🖥️ Análise de Host</div>
                    <div class="result-status status-safe">Info</div>
                </div>
                <div class="result-details">
                    <strong>DNS:</strong> ${results.host_analysis.dns_info.ip || 'N/A'}<br>
                    <strong>WHOIS:</strong> ${results.host_analysis.whois_info?.registrar || 'N/A'}<br>
                    <strong>SSL:</strong> ${results.host_analysis.ssl_info?.issuer || 'Não configurado'}
                </div>
            `;
            resultsContent.appendChild(hostDiv);
        }
        
        // AI Analysis
        if (results.ai_analysis && results.ai_analysis.available) {
            const ai = results.ai_analysis;
            const aiDiv = document.createElement('div');
            aiDiv.className = `result-item ${ai.request_analysis.is_threat ? 'status-danger' : 'status-safe'}`;
            aiDiv.innerHTML = `
                <div class="result-header">
                    <div class="result-title">🤖 Análise de IA em Tempo Real</div>
                    <div class="result-status ${ai.request_analysis.is_threat ? 'status-danger' : 'status-safe'}">
                        ${ai.request_analysis.is_threat ? '⚠️ Ameaça Detectada' : '✅ Seguro'}
                    </div>
                </div>
                <div class="result-details">
                    <strong>Score de Ameaça:</strong> ${ai.request_analysis.threat_score}/100<br>
                    <strong>Nível de Risco:</strong> ${ai.request_analysis.overall_risk.level}<br>
                    ${ai.request_analysis.detected_threats && ai.request_analysis.detected_threats.length > 0 ? 
                        `<strong>Ameaças Detectadas:</strong><br>${ai.request_analysis.detected_threats.map(t => `• ${t.category}: ${t.pattern} (${t.location})`).join('<br>')}` : 
                        '✅ Nenhuma ameaça específica detectada'
                    }
                </div>
            `;
            resultsContent.appendChild(aiDiv);
            updateCounts(ai.request_analysis.is_threat ? 'danger' : 'safe');
        }
        
        if (vulnerabilityCount) {
            vulnerabilityCount.innerHTML = `
                <div class="count-item count-critical"><div class="count-number">${criticalCount}</div><div>⚠️ Críticas</div></div>
                <div class="count-item count-warning"><div class="count-number">${warningCount}</div><div>⚡ Atenção</div></div>
                <div class="count-item count-safe"><div class="count-number">${safeCount}</div><div>✅ Seguras</div></div>
            `;
        }
        
        if (recommendationsList && report.recomendacoes) {
            recommendationsList.innerHTML = '';
            report.recomendacoes.forEach(rec => {
                const li = document.createElement('li');
                li.innerHTML = rec;
                recommendationsList.appendChild(li);
            });
        }
        
        resultsDiv.scrollIntoView({ behavior: 'smooth' });
    }
    
    function displaySecurityScore(metrics) {
        if (!metrics || !securityScore) return;
        const score = metrics.overall_score || 0;
        let scoreColor = '#27ae60';
        if (score < 40) scoreColor = '#e74c3c';
        else if (score < 70) scoreColor = '#f39c12';
        
        securityScore.innerHTML = `
            <div class="score-value" style="color: ${scoreColor}">${score}</div>
            <div class="score-label">🎯 Score Geral de Segurança</div>
            <div class="score-details">
                <div class="score-metric"><div class="metric-name">🔒 SSL</div><div class="metric-value">${metrics.ssl_score || 0}</div></div>
                <div class="score-metric"><div class="metric-name">📋 Headers</div><div class="metric-value">${metrics.headers_score || 0}</div></div>
                <div class="score-metric"><div class="metric-name">🕵️ Vulnerabilidades</div><div class="metric-value">${metrics.vulnerability_score || 0}</div></div>
            </div>
        `;
    }
    
    // ==================== NMAP SCANNER ====================
    const nmapBtn = document.getElementById('nmap-btn');
    const nmapTarget = document.getElementById('nmap-target');
    const nmapProgress = document.getElementById('nmap-progress');
    const nmapResults = document.getElementById('nmap-results');
    
    if (nmapBtn) {
        nmapBtn.addEventListener('click', () => {
            const target = nmapTarget.value.trim();
            if (!target) {
                showAlert('Digite um alvo para escanear', 'warning');
                return;
            }
            
            if (nmapProgress) nmapProgress.style.display = 'block';
            if (nmapResults) nmapResults.style.display = 'none';
            
            fetch('/api/nmap', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ target: target })
            })
            .then(response => response.json())
            .then(data => {
                if (nmapProgress) nmapProgress.style.display = 'none';
                if (data.success) {
                    displayNmapResults(data.results);
                    if (nmapResults) nmapResults.style.display = 'block';
                    showAlert('Scan Nmap concluído!', 'success');
                } else {
                    showAlert('Erro: ' + data.error, 'error');
                }
            })
            .catch(error => {
                if (nmapProgress) nmapProgress.style.display = 'none';
                showAlert('Erro: ' + error.message, 'error');
            });
        });
    }
    
    function displayNmapResults(results) {
        if (!nmapResults) return;
        const openPorts = results.open_ports || [];
        const riskScore = results.risk_score || 0;
        const riskLevel = results.risk_level || 'Low';
        
        nmapResults.innerHTML = `
            <div class="security-score" style="background: linear-gradient(135deg, ${riskLevel === 'Critical' ? '#e74c3c' : riskLevel === 'High' ? '#e67e22' : riskLevel === 'Medium' ? '#f39c12' : '#27ae60'}, #2c3e50);">
                <div class="score-value">${riskScore}/100</div>
                <div class="score-label">Score de Risco - ${riskLevel}</div>
            </div>
            <div class="vulnerability-count">
                <div class="count-item count-warning">
                    <div class="count-number">${openPorts.length}</div>
                    <div class="count-label">Portas Abertas</div>
                </div>
            </div>
            <div class="result-item ${openPorts.length > 0 ? 'status-warning' : 'status-safe'}">
                <div class="result-header">
                    <div class="result-title">🔓 Portas Abertas</div>
                    <div class="result-status">${openPorts.length > 0 ? '⚠️ Atenção' : '✅ Seguro'}</div>
                </div>
                <div class="result-details">${openPorts.length > 0 ? openPorts.join(', ') : 'Nenhuma porta aberta encontrada'}</div>
            </div>
            <div class="result-item">
                <div class="result-header"><div class="result-title">🛠️ Serviços Detectados</div></div>
                <div class="result-details">${Object.entries(results.services || {}).map(([port, service]) => `<strong>Porta ${port}:</strong> ${service}`).join('<br>') || 'Nenhum serviço detectado'}</div>
            </div>
            <div class="recommendations">
                <h3>🎯 Recomendações</h3>
                <ul>
                    <li>🔒 Bloquear portas desnecessárias no firewall</li>
                    <li>🛡️ Implementar regras de acesso restritivo</li>
                    <li>📊 Monitorar tráfego nas portas críticas</li>
                </ul>
            </div>
        `;
    }
    
    // ==================== NIKTO SCANNER ====================
    const niktoBtn = document.getElementById('nikto-btn');
    const niktoTarget = document.getElementById('nikto-target');
    const niktoProgress = document.getElementById('nikto-progress');
    const niktoResults = document.getElementById('nikto-results');
    
    if (niktoBtn) {
        niktoBtn.addEventListener('click', () => {
            const target = niktoTarget.value.trim();
            if (!target) {
                showAlert('Digite um alvo para escanear', 'warning');
                return;
            }
            
            if (niktoProgress) niktoProgress.style.display = 'block';
            if (niktoResults) niktoResults.style.display = 'none';
            
            fetch('/api/nikto', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ target: target })
            })
            .then(response => response.json())
            .then(data => {
                if (niktoProgress) niktoProgress.style.display = 'none';
                if (data.success) {
                    displayNiktoResults(data.results);
                    if (niktoResults) niktoResults.style.display = 'block';
                    showAlert('Scan Nikto concluído!', 'success');
                } else {
                    showAlert('Erro: ' + data.error, 'error');
                }
            })
            .catch(error => {
                if (niktoProgress) niktoProgress.style.display = 'none';
                showAlert('Erro: ' + error.message, 'error');
            });
        });
    }
    
    function displayNiktoResults(results) {
        if (!niktoResults) return;
        const vulnerabilities = results.vulnerabilities || [];
        const totalFound = results.total_found || 0;
        const riskScore = results.risk_score || 0;
        
        niktoResults.innerHTML = `
            <div class="security-score" style="background: linear-gradient(135deg, ${totalFound > 0 ? '#e74c3c' : '#27ae60'}, #2c3e50);">
                <div class="score-value">${riskScore}/100</div>
                <div class="score-label">Score de Risco</div>
            </div>
            <div class="vulnerability-count">
                <div class="count-item ${totalFound > 0 ? 'count-critical' : 'count-safe'}">
                    <div class="count-number">${totalFound}</div>
                    <div class="count-label">Vulnerabilidades Encontradas</div>
                </div>
            </div>
            <div class="result-item ${totalFound > 0 ? 'status-danger' : 'status-safe'}">
                <div class="result-header">
                    <div class="result-title">🐱 Vulnerabilidades</div>
                    <div class="result-status">${totalFound > 0 ? '⚠️ Vulnerável' : '✅ Seguro'}</div>
                </div>
                <div class="result-details">
                    ${vulnerabilities.map(v => `<strong>${v.name}</strong> - ${v.severity}<br>${v.description || ''}<br>`).join('') || 'Nenhuma vulnerabilidade encontrada'}
                </div>
            </div>
            <div class="recommendations">
                <h3>🎯 Recomendações</h3>
                <ul>${(results.recommendations || ['Corrigir vulnerabilidades identificadas', 'Manter sistemas atualizados']).map(r => `<li>${r}</li>`).join('')}</ul>
            </div>
        `;
    }
    
    // ==================== HOST ANALYZER ====================
    const hostBtn = document.getElementById('host-btn');
    const hostTarget = document.getElementById('host-target');
    const hostProgress = document.getElementById('host-progress');
    const hostResults = document.getElementById('host-results');
    
    if (hostBtn) {
        hostBtn.addEventListener('click', () => {
            const target = hostTarget.value.trim();
            if (!target) {
                showAlert('Digite um alvo para analisar', 'warning');
                return;
            }
            
            if (hostProgress) hostProgress.style.display = 'block';
            if (hostResults) hostResults.style.display = 'none';
            
            fetch('/api/host', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ target: target })
            })
            .then(response => response.json())
            .then(data => {
                if (hostProgress) hostProgress.style.display = 'none';
                if (data.success) {
                    displayHostResults(data.results);
                    if (hostResults) hostResults.style.display = 'block';
                    showAlert('Análise de host concluída!', 'success');
                } else {
                    showAlert('Erro: ' + data.error, 'error');
                }
            })
            .catch(error => {
                if (hostProgress) hostProgress.style.display = 'none';
                showAlert('Erro: ' + error.message, 'error');
            });
        });
    }
    
    function displayHostResults(results) {
        if (!hostResults) return;
        hostResults.innerHTML = `
            <div class="results-header"><h2>📊 Análise de Host</h2></div>
            <div class="result-item status-safe">
                <div class="result-header"><div class="result-title">🌐 Informações DNS</div></div>
                <div class="result-details">
                    <strong>IP:</strong> ${results.dns_info?.ip || 'N/A'}<br>
                    <strong>Hostname:</strong> ${results.dns_info?.hostname || 'N/A'}
                </div>
            </div>
            <div class="result-item status-safe">
                <div class="result-header"><div class="result-title">📋 WHOIS</div></div>
                <div class="result-details">
                    <strong>Registrar:</strong> ${results.whois_info?.registrar || 'N/A'}<br>
                    <strong>Criação:</strong> ${results.whois_info?.creation_date || 'N/A'}<br>
                    <strong>Expiração:</strong> ${results.whois_info?.expiration_date || 'N/A'}<br>
                    <strong>Name Servers:</strong> ${results.whois_info?.name_servers?.join(', ') || 'N/A'}
                </div>
            </div>
            <div class="result-item ${results.ssl_info?.error ? 'status-warning' : 'status-safe'}">
                <div class="result-header"><div class="result-title">🔒 Certificado SSL</div></div>
                <div class="result-details">
                    ${results.ssl_info?.error ? `❌ ${results.ssl_info.error}` : `
                        <strong>Emissor:</strong> ${results.ssl_info?.issuer || 'N/A'}<br>
                        <strong>Expira em:</strong> ${results.ssl_info?.expiry_date || 'N/A'}
                    `}
                </div>
            </div>
            <div class="recommendations">
                <h3>🎯 Recomendações</h3>
                <ul>
                    <li>🔒 Renovar certificado SSL antes do vencimento</li>
                    <li>📝 Atualizar registros WHOIS</li>
                    <li>🛡️ Configurar DNSSEC se disponível</li>
                </ul>
            </div>
        `;
    }
    
    // ==================== IA ANALYZER ====================
    const aiAnalyzeBtn = document.getElementById('ai-analyze-btn');
    const aiUrl = document.getElementById('ai-url');
    const aiProgress = document.getElementById('ai-progress');
    const aiResults = document.getElementById('ai-results');
    
    if (aiAnalyzeBtn) {
        aiAnalyzeBtn.addEventListener('click', () => {
            const url = aiUrl.value.trim();
            if (!url) {
                showAlert('Digite uma URL para análise', 'warning');
                return;
            }
            
            if (aiProgress) aiProgress.style.display = 'block';
            if (aiResults) aiResults.style.display = 'none';
            
            fetch('/api/ai-analyze', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ url: url })
            })
            .then(response => response.json())
            .then(data => {
                if (aiProgress) aiProgress.style.display = 'none';
                if (data.success) {
                    displayAIResults(data);
                    if (aiResults) aiResults.style.display = 'block';
                    showAlert('Análise de IA concluída!', 'success');
                } else {
                    showAlert('Erro: ' + data.error, 'error');
                }
            })
            .catch(error => {
                if (aiProgress) aiProgress.style.display = 'none';
                showAlert('Erro: ' + error.message, 'error');
            });
        });
    }
    
    function displayAIResults(data) {
        if (!aiResults) return;
        const analysis = data.request_analysis;
        aiResults.innerHTML = `
            <div class="security-score" style="background: ${analysis.overall_risk?.color || '#667eea'}">
                <div class="score-value">${analysis.overall_risk?.score || 0}</div>
                <div class="score-label">Score de Risco - ${analysis.overall_risk?.level || 'Low'}</div>
            </div>
            <div class="vulnerability-count">
                <div class="count-item ${analysis.is_threat ? 'count-critical' : 'count-safe'}">
                    <div class="count-number">${analysis.is_threat ? '⚠️' : '✅'}</div>
                    <div class="count-label">${analysis.is_threat ? 'Ameaça Detectada' : 'Seguro'}</div>
                </div>
            </div>
            <div class="result-item ${analysis.is_threat ? 'status-danger' : 'status-safe'}">
                <div class="result-header"><div class="result-title">🔍 Detalhes da Análise</div></div>
                <div class="result-details">
                    <strong>Score de Ameaça:</strong> ${analysis.threat_score}/100<br>
                    <strong>Requer Atenção:</strong> ${analysis.requires_attention ? 'SIM' : 'NÃO'}<br>
                    ${analysis.detected_threats && analysis.detected_threats.length > 0 ? 
                        `<strong>Ameaças Detectadas:</strong><br>${analysis.detected_threats.map(t => `• ${t.category}: ${t.pattern} (${t.location})`).join('<br>')}` : 
                        '✅ Nenhuma ameaça específica detectada'
                    }
                </div>
            </div>
            <div class="recommendations">
                <h3>🎯 Recomendações da IA</h3>
                <ul>${(data.recommendations || ['Monitorar logs regularmente', 'Implementar WAF']).map(r => `<li>${r}</li>`).join('')}</ul>
            </div>
        `;
    }
    
    // ==================== PENTEST ====================
    const pentestBtn = document.getElementById('pentest-btn');
    const pentestTarget = document.getElementById('pentest-target');
    const pentestProgress = document.getElementById('pentest-progress');
    const pentestProgressBar = document.getElementById('pentest-progress-bar');
    const pentestProgressText = document.getElementById('pentest-progress-text');
    const pentestResults = document.getElementById('pentest-results');
    const pentestAuthCheckbox = document.getElementById('pentest-auth-checkbox');
    
    let currentPentestId = null;
    
    if (pentestBtn) {
        pentestBtn.addEventListener('click', startPentest);
    }
    
    async function startPentest() {
        const target = pentestTarget.value.trim();
        
        if (!target) {
            showAlert('Digite um alvo para testar', 'warning');
            return;
        }
        
        if (!pentestAuthCheckbox || !pentestAuthCheckbox.checked) {
            showAlert('Você deve confirmar que tem autorização para testar este sistema', 'warning');
            return;
        }
        
        pentestBtn.disabled = true;
        pentestBtn.textContent = 'Testando...';
        if (pentestProgress) pentestProgress.style.display = 'block';
        if (pentestResults) pentestResults.style.display = 'none';
        
        let progress = 0;
        const steps = [
            '🔍 Escaneando portas abertas...',
            '🔓 Testando FTP anônimo...',
            '🔐 Testando credenciais SSH fracas...',
            '💣 Testando SQL Injection...',
            '🎯 Testando XSS (Cross-Site Scripting)...',
            '📁 Buscando diretórios e arquivos sensíveis...',
            '🔒 Testando SSL/TLS e certificados...',
            '🛡️ Verificando headers de segurança...',
            '📊 Gerando relatório final...'
        ];
        
        const progressInterval = setInterval(() => {
            progress += 11;
            if (pentestProgressBar) pentestProgressBar.style.width = Math.min(progress, 100) + '%';
            const stepIndex = Math.floor(progress / 11);
            if (pentestProgressText && steps[stepIndex] && stepIndex < steps.length) {
                pentestProgressText.textContent = steps[stepIndex];
            }
            if (progress >= 100) clearInterval(progressInterval);
        }, 900);
        
        try {
            const response = await fetch('/api/pentest', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ target: target, authorized: true })
            });
            
            clearInterval(progressInterval);
            if (pentestProgressBar) pentestProgressBar.style.width = '100%';
            if (pentestProgressText) pentestProgressText.textContent = '✅ Teste concluído!';
            
            const data = await response.json();
            
            setTimeout(() => {
                if (pentestProgress) pentestProgress.style.display = 'none';
                pentestBtn.disabled = false;
                pentestBtn.textContent = '🔓 Iniciar Pentest';
                
                if (data.success && pentestResults) {
                    currentPentestId = data.pentest_id || data.results?.id;
                    displayPentestResults(data.results || data);
                    pentestResults.style.display = 'block';
                    showAlert('✅ Teste de penetração concluído!', 'success');
                } else {
                    showAlert('❌ Erro: ' + (data.error || 'Falha no teste'), 'error');
                }
            }, 1000);
            
        } catch (error) {
            clearInterval(progressInterval);
            if (pentestProgress) pentestProgress.style.display = 'none';
            pentestBtn.disabled = false;
            pentestBtn.textContent = '🔓 Iniciar Pentest';
            showAlert('Erro: ' + error.message, 'error');
        }
    }
    
    function displayPentestResults(results) {
        const summary = results.summary || {};
        const tests = results.tests_performed || [];
        const vulnerabilities = results.vulnerabilities_found || [];
        const riskScore = summary.risk_score || results.risk_score || 0;
        const riskLevel = summary.risk_level || 'Low';
        
        let riskColor = '#27ae60';
        let riskIcon = '🟢';
        if (riskLevel === 'Critical') {
            riskColor = '#e74c3c';
            riskIcon = '🔴';
        } else if (riskLevel === 'High') {
            riskColor = '#e67e22';
            riskIcon = '🟠';
        } else if (riskLevel === 'Medium') {
            riskColor = '#f39c12';
            riskIcon = '🟡';
        }
        
        // Construir HTML dos testes realizados
        let testsHtml = '';
        tests.forEach(test => {
            const testName = test.test || 'Teste';
            const isVulnerable = test.vulnerable === true;
            const severity = test.severity || 'Baixo';
            const details = test.details || '';
            
            let severityColor = '#27ae60';
            if (severity === 'Critical') severityColor = '#e74c3c';
            else if (severity === 'High') severityColor = '#e67e22';
            else if (severity === 'Medium') severityColor = '#f39c12';
            
            testsHtml += `
                <div class="result-item ${isVulnerable ? 'status-danger' : 'status-safe'}" style="margin-bottom: 15px;">
                    <div class="result-header">
                        <div class="result-title">🔍 ${testName}</div>
                        <div class="result-status" style="background: ${isVulnerable ? '#fadbd8' : '#d5f4e6'}; color: ${isVulnerable ? '#e74c3c' : '#27ae60'}">
                            ${isVulnerable ? '⚠️ Vulnerável' : '✅ Seguro'}
                        </div>
                    </div>
                    <div class="result-details">
                        <strong>Severidade:</strong> <span style="color: ${severityColor}">${severity}</span><br>
                        <strong>Detalhes:</strong> ${details || 'Nenhum detalhe adicional'}
                    </div>
                </div>
            `;
        });
        
        // Construir HTML das vulnerabilidades encontradas
        let vulnsHtml = '';
        if (vulnerabilities.length > 0) {
            vulnsHtml = '<div class="recommendations" style="margin-top: 20px;"><h3>⚠️ Vulnerabilidades Encontradas</h3><ul>';
            vulnerabilities.forEach(vuln => {
                const severity = vuln.severity || 'Médio';
                vulnsHtml += `<li><strong>${vuln.test || 'Vulnerabilidade'}:</strong> ${vuln.issue || ''} - <span style="color: ${severity === 'Critical' ? '#e74c3c' : '#f39c12'}">${severity}</span></li>`;
            });
            vulnsHtml += '</ul></div>';
        } else {
            vulnsHtml = `
                <div class="recommendations" style="margin-top: 20px;">
                    <h3>✅ Resultado do Teste</h3>
                    <p>Nenhuma vulnerabilidade crítica foi encontrada. O sistema apresenta uma boa postura de segurança.</p>
                </div>
            `;
        }
        
        // Botão de exportar PDF
        const exportBtnHtml = currentPentestId ? `
            <button class="scan-btn" onclick="exportPentestPDF(${currentPentestId})" style="margin-top: 20px; background: #e74c3c;">
                📄 Exportar Relatório PDF
            </button>
        ` : '';
        
        pentestResults.innerHTML = `
            <div class="security-score" style="background: linear-gradient(135deg, ${riskColor}, ${riskColor}dd);">
                <div class="score-value">${riskScore}/100</div>
                <div class="score-label">${riskIcon} Score de Risco - ${riskLevel}</div>
            </div>
            
            <div class="vulnerability-count">
                <div class="count-item count-critical">
                    <div class="count-number">${summary.critical_count || 0}</div>
                    <div class="count-label">Vulnerabilidades Críticas</div>
                </div>
                <div class="count-item count-warning">
                    <div class="count-number">${summary.high_count || 0}</div>
                    <div class="count-label">Vulnerabilidades Altas</div>
                </div>
                <div class="count-item count-safe">
                    <div class="count-number">${summary.total_tests || tests.length}</div>
                    <div class="count-label">Testes Realizados</div>
                </div>
            </div>
            
            <h3 style="color: #1a5276; margin-top: 20px;">📋 Detalhes dos Testes Realizados</h3>
            ${testsHtml}
            
            ${vulnsHtml}
            
            <div class="recommendations" style="margin-top: 20px;">
                <h3>🎯 Recomendações de Segurança</h3>
                <ul id="pentest-recommendations"></ul>
            </div>
            
            ${exportBtnHtml}
        `;
        
        // Adicionar recomendações
        const recommendationsList = document.getElementById('pentest-recommendations');
        if (recommendationsList) {
            const recommendations = [];
            
            if (summary.critical_count > 0) {
                recommendations.push('🔴 CORRIGIR IMEDIATAMENTE as vulnerabilidades críticas encontradas');
                recommendations.push('🛡️ Isolar o sistema até que as correções sejam aplicadas');
                recommendations.push('🔒 Resetar todas as credenciais comprometidas');
            }
            
            if (summary.high_count > 0) {
                recommendations.push('⚠️ Priorizar a correção das vulnerabilidades de alta severidade');
                recommendations.push('🔄 Revisar e fortalecer políticas de senha');
                recommendations.push('🛡️ Implementar WAF (Web Application Firewall)');
            }
            
            if (summary.critical_count === 0 && summary.high_count === 0) {
                recommendations.push('✅ Continuar com as boas práticas de segurança atuais');
                recommendations.push('📊 Realizar testes de penetração periodicamente (recomendado: trimestral)');
                recommendations.push('🔄 Manter todos os sistemas atualizados');
            }
            
            recommendations.push('📝 Documentar todas as descobertas e ações corretivas');
            recommendations.push('🎯 Implementar monitoramento contínuo de segurança');
            recommendations.push('🔔 Configurar alertas para atividades suspeitas');
            
            recommendationsList.innerHTML = recommendations.map(r => `<li>${r}</li>`).join('');
        }
    }
    
    // Função para exportar PDF do pentest
    window.exportPentestPDF = function(pentestId) {
        if (!pentestId) {
            showAlert('Nenhum teste para exportar', 'warning');
            return;
        }
        window.open(`/api/pentest/export/${pentestId}`, '_blank');
    };
    
    // ==================== HISTÓRICO ====================
    
    function loadScanHistory() {
        if (!historyList) return;
        
        fetch('/history')
            .then(response => response.json())
            .then(data => {
                if (data.scans && data.scans.length > 0) {
                    displayHistory(data.scans);
                    populateReportSelect(data.scans);
                } else {
                    historyList.innerHTML = '<div class="loading">📭 Nenhuma verificação encontrada</div>';
                }
            })
            .catch(error => {
                console.error('Erro ao carregar histórico:', error);
                if (historyList) historyList.innerHTML = '<div class="loading">❌ Erro ao carregar histórico</div>';
            });
    }
    
    function displayHistory(scans) {
        if (!historyList) return;
        
        historyList.innerHTML = scans.map(scan => `
            <div class="history-item">
                <div class="history-info">
                    <div class="history-url">🔗 ${scan.url}</div>
                    <div class="history-date">📅 ${new Date(scan.scan_date).toLocaleString()}</div>
                </div>
                <div class="history-stats">
                    <span class="score">🎯 Score: ${scan.overall_score || 0}</span>
                    <span class="critical">⚠️ ${scan.critical_count || 0} críticas</span>
                </div>
                <div class="history-actions">
                    <button class="view-history-btn" onclick="viewScanDetails(${scan.id})">👁️ Ver</button>
                    <button class="pdf-history-btn" onclick="exportScanPDF(${scan.id})">📄 PDF</button>
                </div>
            </div>
        `).join('');
    }
    
    function populateReportSelect(scans) {
        const select = document.getElementById('report-scan-id');
        if (select) {
            select.innerHTML = '<option value="">Selecione uma verificação</option>' + 
                scans.map(scan => `<option value="${scan.id}">${scan.url} - ${new Date(scan.scan_date).toLocaleDateString()} (Score: ${scan.overall_score})</option>`).join('');
        }
    }
    
    window.viewScanDetails = function(scanId) {
        fetch(`/scan-details/${scanId}`)
            .then(response => response.json())
            .then(data => {
                if (data.success) {
                    currentScanId = scanId;
                    displayResults(data.results, data.report);
                    document.querySelector('[data-page="scanner"]').click();
                    showAlert('📋 Carregando verificação anterior...', 'info');
                } else {
                    showAlert('❌ Erro ao carregar verificação', 'error');
                }
            })
            .catch(error => showAlert('Erro: ' + error.message, 'error'));
    };
    
    window.exportScanPDF = function(scanId) {
        window.open(`/export-pdf/${scanId}`, '_blank');
    };
    
    if (refreshHistoryButton) refreshHistoryButton.addEventListener('click', loadScanHistory);
    
    if (exportButton) {
        exportButton.addEventListener('click', () => {
            if (currentScanId) window.open(`/export-pdf/${currentScanId}`, '_blank');
            else showAlert('Nenhuma verificação para exportar', 'warning');
        });
    }
    
    if (saveButton) {
        saveButton.addEventListener('click', () => {
            if (currentResults) showAlert('✅ Verificação salva no histórico!', 'success');
            else showAlert('Nenhuma verificação para salvar', 'warning');
        });
    }
    
    const generateReportBtn = document.getElementById('generate-report-btn');
    if (generateReportBtn) {
        generateReportBtn.addEventListener('click', () => {
            const scanId = document.getElementById('report-scan-id')?.value;
            if (scanId) window.open(`/export-pdf/${scanId}`, '_blank');
            else showAlert('Selecione uma verificação', 'warning');
        });
    }
    
    // ==================== COMPLIANCE ====================
    const refreshComplianceBtn = document.getElementById('refresh-compliance');
    if (refreshComplianceBtn) {
        refreshComplianceBtn.addEventListener('click', loadComplianceStatus);
    }
    
    async function loadComplianceStatus() {
        try {
            const response = await fetch('/api/compliance/status');
            const data = await response.json();
            
            if (data.success) {
                const compliance = data.compliance;
                document.getElementById('compliance-score').textContent = compliance.overall_score + '%';
                document.getElementById('audit-count').textContent = compliance.summary?.total_controls || 0;
                document.getElementById('controls-passed').textContent = compliance.summary?.implemented_controls || 0;
                
                const detailsDiv = document.getElementById('compliance-details');
                if (detailsDiv) {
                    detailsDiv.innerHTML = `
                        <h3>📋 Detalhamento por Framework</h3>
                        <div class="result-item">
                            <div class="result-header">
                                <div class="result-title">LGPD</div>
                                <div class="result-status">Score: ${compliance.frameworks.lgpd.score}% - ${compliance.frameworks.lgpd.status}</div>
                            </div>
                            <div class="result-details"><strong>Recomendações:</strong> ${compliance.frameworks.lgpd.recommendations?.join(', ') || 'Nenhuma'}</div>
                        </div>
                        <div class="result-item">
                            <div class="result-header">
                                <div class="result-title">ISO 27001</div>
                                <div class="result-status">Score: ${compliance.frameworks.iso27001.score}% - ${compliance.frameworks.iso27001.status}</div>
                            </div>
                            <div class="result-details"><strong>Controles:</strong> ${compliance.frameworks.iso27001.controls?.length || 0} implementados</div>
                        </div>
                        <div class="result-item">
                            <div class="result-header">
                                <div class="result-title">NIST</div>
                                <div class="result-status">Score: ${compliance.frameworks.nist.score}% - ${compliance.frameworks.nist.status}</div>
                            </div>
                            <div class="result-details"><strong>Funções:</strong> ${compliance.frameworks.nist.functions?.length || 0} avaliadas</div>
                        </div>
                    `;
                    detailsDiv.style.display = 'block';
                }
            }
        } catch (error) {
            console.error('Erro ao carregar compliance:', error);
        }
    }
    
    // ==================== THREAT INTEL ====================
    const checkIocBtn = document.getElementById('check-ioc-btn');
    const iocResults = document.getElementById('ioc-results');
    
    if (checkIocBtn) {
        checkIocBtn.addEventListener('click', checkIOC);
    }
    
    async function checkIOC() {
        const ip = document.getElementById('ioc-ip')?.value.trim();
        const domain = document.getElementById('ioc-domain')?.value.trim();
        
        if (!ip && !domain) {
            showAlert('Digite um IP ou domínio para verificar', 'warning');
            return;
        }
        
        try {
            const response = await fetch('/api/threat-intel/check', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ ip: ip, domain: domain })
            });
            
            const data = await response.json();
            
            if (data.success && iocResults) {
                const results = data.results;
                iocResults.innerHTML = `
                    <div class="security-score" style="background: ${results.malicious ? '#e74c3c' : '#27ae60'}">
                        <div class="score-value">${results.malicious ? '⚠️' : '✅'}</div>
                        <div class="score-label">Reputação: ${results.reputation.toUpperCase()}</div>
                    </div>
                    <div class="result-item ${results.malicious ? 'status-danger' : 'status-safe'}">
                        <div class="result-header">
                            <div class="result-title">🔍 Detalhes da Verificação</div>
                            <div class="result-status">${results.malicious ? '⚠️ Malicioso' : '✅ Limpo'}</div>
                        </div>
                        <div class="result-details">
                            ${results.threats.length > 0 ? `<strong>Ameaças Detectadas:</strong><br>${results.threats.map(t => `• ${t.type} (${t.source})`).join('<br>')}` : 'Nenhuma ameaça conhecida detectada'}
                        </div>
                    </div>
                `;
                iocResults.style.display = 'block';
            }
        } catch (error) {
            showAlert('Erro ao verificar IOCs: ' + error.message, 'error');
        }
    }
    
    // ==================== AUTO-RESPOSTA ====================
    const refreshResponseBtn = document.getElementById('refresh-response');
    
    if (refreshResponseBtn) {
        refreshResponseBtn.addEventListener('click', () => {
            loadResponseRules();
            loadResponseLog();
        });
    }
    
    async function loadResponseRules() {
        try {
            const response = await fetch('/api/response/rules');
            const data = await response.json();
            
            const rulesDiv = document.getElementById('response-rules');
            if (rulesDiv && data.success) {
                rulesDiv.innerHTML = `
                    <div class="results-header"><h2>📋 Regras de Resposta Automatizada</h2></div>
                    ${data.rules.map(rule => `
                        <div class="result-item ${rule.enabled ? 'status-safe' : 'status-warning'}">
                            <div class="result-header">
                                <div class="result-title">${rule.name}</div>
                                <div class="result-status">${rule.enabled ? '✅ Ativo' : '⏸️ Inativo'}</div>
                            </div>
                            <div class="result-details">
                                <strong>Condição:</strong> ${rule.condition}<br>
                                <strong>Ação:</strong> ${rule.action}<br>
                                <strong>Severidade:</strong> ${rule.severity}
                            </div>
                        </div>
                    `).join('')}
                `;
                rulesDiv.style.display = 'block';
            }
        } catch (error) {
            console.error('Erro ao carregar regras:', error);
        }
    }
    
    async function loadResponseLog() {
        try {
            const response = await fetch('/api/response/log');
            const data = await response.json();
            
            const logDiv = document.getElementById('response-log');
            if (logDiv && data.success) {
                if (data.log.length > 0) {
                    logDiv.innerHTML = `
                        <div class="results-header"><h2>📜 Log de Respostas Automatizadas</h2></div>
                        ${data.log.map(log => `
                            <div class="result-item">
                                <div class="result-header">
                                    <div class="result-title">${log.rule}</div>
                                    <div class="result-status">${log.action}</div>
                                </div>
                                <div class="result-details">
                                    <strong>Alerta:</strong> ${log.alert}<br>
                                    <strong>Data:</strong> ${new Date(log.timestamp).toLocaleString()}
                                </div>
                            </div>
                        `).join('')}
                    `;
                } else {
                    logDiv.innerHTML = `<div class="result-item status-safe"><div class="result-details">Nenhuma resposta automatizada registrada ainda.</div></div>`;
                }
                logDiv.style.display = 'block';
            }
        } catch (error) {
            console.error('Erro ao carregar log:', error);
        }
    }

        // ==================== FUNÇÃO DE LOGOUT ====================
    function logout() {
        if (confirm('Tem certeza que deseja sair do sistema?')) {
            fetch('/api/logout', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' }
            })
            .then(response => response.json())
            .then(data => {
                if (data.success) {
                    window.location.href = '/login';
                } else {
                    window.location.href = '/login';
                }
            })
            .catch(error => {
                console.error('Erro ao fazer logout:', error);
                window.location.href = '/login';
            });
        }
    }
    
    // ==================== FUNÇÕES AUXILIARES ====================
    
    function isValidUrl(string) {
        try {
            const url = new URL(string);
            return url.protocol === 'http:' || url.protocol === 'https:';
        } catch {
            return false;
        }
    }
    
    function getStatusClass(status) {
        if (status === 'safe') return 'status-safe';
        if (status === 'warning') return 'status-warning';
        return 'status-danger';
    }
    
    function getStatusText(status) {
        if (status === 'safe') return '✅ Seguro';
        if (status === 'warning') return '⚠️ Atenção';
        return '❌ Crítico';
    }
    
    function showAlert(message, type) {
        const alertDiv = document.createElement('div');
        alertDiv.className = `alert alert-${type}`;
        alertDiv.style.cssText = `
            position: fixed;
            top: 80px;
            right: 20px;
            padding: 15px 20px;
            border-radius: 10px;
            color: white;
            font-weight: 500;
            z-index: 10000;
            animation: slideIn 0.3s ease;
            background: ${type === 'success' ? '#27ae60' : type === 'error' ? '#e74c3c' : type === 'warning' ? '#f39c12' : '#3498db'};
        `;
        alertDiv.innerHTML = message;
        document.body.appendChild(alertDiv);
        
        setTimeout(() => {
            alertDiv.style.animation = 'slideOut 0.3s ease';
            setTimeout(() => alertDiv.remove(), 300);
        }, 3000);
    }
    
    // Adicionar estilos de animação
    if (!document.querySelector('#alert-styles')) {
        const style = document.createElement('style');
        style.id = 'alert-styles';
        style.textContent = `
            @keyframes slideIn {
                from { transform: translateX(100%); opacity: 0; }
                to { transform: translateX(0); opacity: 1; }
            }
            @keyframes slideOut {
                from { transform: translateX(0); opacity: 1; }
                to { transform: translateX(100%); opacity: 0; }
            }
        `;
        document.head.appendChild(style);
    }
    
    // Carregar histórico inicial
    loadScanHistory();
    
    console.log('✅ CyberShield MZ - Plataforma de Ciberinteligência pronta!');
});