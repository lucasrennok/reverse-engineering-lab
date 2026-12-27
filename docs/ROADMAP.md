# Plano de implementação

1. **Fundação (scaffold deste ZIP):** app Tauri/React, triagem local inicial, hash/string, UI e pipeline base.
2. **Persistência:** SQLite local, migrações, índice de hashes e backup criptografado com chave no cofre do SO.
3. **Formatos:** cabeçalhos PE/ELF completos, manifesto APK, permissões, certificados, limites ZIP e exportação de relatórios.
4. **Estática:** imports, seções, entropia, regras YARA opcional local e indicadores com evidência rastreável.
5. **UX e ferramentas:** amostra ativa compartilhada entre módulos, sessão/configurações/tema/logs persistidos localmente, erros completos, reset de resultados e exportação JSON. Os caminhos Java/Ghidra/JADX/Apktool podem ser preenchidos na UI. Ghidra Headless PE/ELF e JADX/Apktool APK/DEX estão ligados à amostra ativa, com timeouts e limites de saída. Foi feito smoke test real de Ghidra e Apktool, mas a análise de APK real ainda precisa de validação end-to-end. Patching/rebuild/assinatura e visualização navegável de disassembly continuam pendentes. A reconstrução não promete recuperar o fonte original.
6. **Sandbox:** VM descartável no Windows/WSL2 e Linux, sem rede por padrão, snapshots, quotas, descarte e logs auditáveis. Emulador Android isolado é fase posterior.
7. **Rede e ameaças:** PCAP importado/captura e regras YARA/indicadores mais completos. Atualmente Rede extrai indicadores de strings e Ameaças aplica heurísticas simples; sem consulta externa automática.
8. **Integração Windows:** abrir na inicialização, bandeja do sistema e política de fechar/minimizar, controladas em Configurações.
9. **Hardening:** SAST, OSV-Scanner, cargo-audit/deny, Gitleaks, SBOM, assinatura, testes de regressão, mutação e fuzzing. Chaos testing somente em dependências simuladas.

## Critérios do marco inicial

Frontend tipado, hash local, contrato Rust com limites de entrada e testes unitários para strings e tipo inválido. Análise dinâmica permanece desativada.
