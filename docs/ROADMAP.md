# Plano de implementação

1. **Fundação (scaffold deste ZIP):** app Tauri/React, triagem local inicial, hash/string, UI e pipeline base.
2. **Persistência:** SQLite local, migrações, índice de hashes e backup criptografado com chave no cofre do SO.
3. **Formatos:** cabeçalhos PE/ELF completos, manifesto APK, permissões, certificados, limites ZIP e exportação de relatórios.
4. **Estática:** imports, seções, entropia, regras YARA opcional local e indicadores com evidência rastreável.
5. **Descompilação:** adaptadores Ghidra Headless para PE/ELF e JADX/Apktool para APK/DEX adicionados. As ferramentas são opt-in, executadas como processos locais com timeout e limites de saída; ainda precisam de validação end-to-end após instalação. Patching/rebuild/assinatura e visualização navegável de disassembly continuam pendentes. A reconstrução não promete recuperar o fonte original.
6. **Sandbox:** VM descartável no Windows/WSL2 e Linux, sem rede por padrão, snapshots, quotas, descarte e logs auditáveis. Emulador Android isolado é fase posterior.
7. **Rede e ameaças:** PCAP importado e regras locais; sem consulta externa automática.
8. **Hardening:** SAST, OSV-Scanner, cargo-audit/deny, Gitleaks, SBOM, assinatura, testes de regressão, mutação e fuzzing. Chaos testing somente em dependências simuladas.

## Critérios do marco inicial

Frontend tipado, hash local, contrato Rust com limites de entrada e testes unitários para strings e tipo inválido. Análise dinâmica permanece desativada.
