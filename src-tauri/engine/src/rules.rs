//! Regras de triagem. Cada achado traz a evidência e explica por que importa;
//! nenhum deles, sozinho, prova que um programa é malicioso.

use crate::bytes::find;
use crate::model::*;
use regex::Regex;
use std::collections::HashMap;

/// (título, nível, tema, explicação, quantas APIs precisam aparecer, APIs)
type ApiRule = (&'static str, &'static str, &'static str, &'static str, usize, &'static [&'static str]);

const NATIVE_RULES: &[ApiRule] = &[
    ("Escreve e executa código em outro processo", "alto", "Injeção",
     "Reservar memória, escrever e iniciar uma thread em outro processo é a receita clássica de injeção. Depuradores e alguns antivírus também fazem isso.",
     3, &["VirtualAllocEx", "WriteProcessMemory", "CreateRemoteThread", "CreateRemoteThreadEx", "NtMapViewOfSection", "QueueUserAPC", "SetThreadContext", "NtUnmapViewOfSection", "RtlCreateUserThread"]),
    ("Pode capturar o teclado", "alto", "Espionagem",
     "Ganchos e leitura contínua do estado das teclas aparecem em keyloggers, mas também em jogos e programas de atalho. Veja o que a função faz com as teclas lidas.",
     1, &["SetWindowsHookEx", "GetAsyncKeyState", "GetKeyboardState", "RegisterRawInputDevices"]),
    ("Verifica se está sendo depurado", "atencao", "Anti-análise",
     "O programa consegue mudar de comportamento quando há um depurador. O runtime do Visual C++ usa IsDebuggerPresent sozinho, então confira quem chama.",
     1, &["IsDebuggerPresent", "CheckRemoteDebuggerPresent", "NtQueryInformationProcess", "NtSetInformationThread", "ptrace"]),
    ("Abre outros programas", "atencao", "Execução",
     "Veja nas funções que chamam estas APIs qual comando é montado.",
     1, &["CreateProcess", "ShellExecute", "ShellExecuteEx", "WinExec", "CreateProcessAsUser", "system", "execve", "execl", "execvp", "popen", "posix_spawn"]),
    ("Cria ou controla serviços do Windows", "atencao", "Persistência",
     "Serviços iniciam junto com o sistema e podem rodar com privilégios altos.",
     1, &["CreateService", "StartService", "ChangeServiceConfig"]),
    ("Altera o registro do Windows", "info", "Sistema",
     "Comum em qualquer programa. Importa quando o texto da chave aponta para inicialização automática ou configurações de segurança.",
     1, &["RegSetValueEx", "RegSetValue", "RegCreateKeyEx", "RegSetKeyValue"]),
    ("Acessa a internet", "info", "Rede",
     "Cruze com os endereços encontrados nos textos para saber com quem ele fala.",
     1, &["InternetOpen", "InternetOpenUrl", "HttpSendRequest", "WinHttpOpen", "WinHttpConnect", "WinHttpSendRequest", "URLDownloadToFile", "WSAStartup", "connect", "getaddrinfo", "curl_easy_init", "DnsQuery"]),
    ("Usa criptografia do sistema", "info", "Criptografia",
     "Serve tanto para proteger dados quanto para embaralhar arquivos. Procure de onde vem a chave.",
     1, &["CryptEncrypt", "CryptDecrypt", "CryptAcquireContext", "BCryptEncrypt", "BCryptDecrypt", "CryptUnprotectData", "CryptProtectData", "EVP_EncryptInit_ex", "EVP_DecryptInit_ex", "EVP_CipherInit_ex"]),
    ("Captura a tela ou a área de transferência", "atencao", "Espionagem",
     "Ferramentas de captura fazem isso, e programas espiões também.",
     1, &["BitBlt", "GetClipboardData", "PrintWindow", "AddClipboardFormatListener"]),
    ("Procura ou manipula outros processos", "atencao", "Processos",
     "Usado por gerenciadores de tarefas, trapaças de jogos e programas que tentam encerrar o antivírus.",
     2, &["CreateToolhelp32Snapshot", "Process32First", "Process32Next", "OpenProcess", "TerminateProcess", "ReadProcessMemory", "EnumProcesses"]),
    ("Pede privilégios extras", "atencao", "Privilégios",
     "Ajustar privilégios permite, por exemplo, abrir processos do sistema.",
     1, &["AdjustTokenPrivileges", "ImpersonateLoggedOnUser", "DuplicateTokenEx", "setuid", "setreuid"]),
    ("Carrega código em tempo de execução", "info", "Execução",
     "Funções resolvidas por nome não aparecem na lista de importações. Se houver poucas importações, é provável que o resto esteja escondido assim.",
     2, &["LoadLibrary", "LoadLibraryEx", "GetProcAddress", "LdrLoadDll", "dlopen", "dlsym"]),
];

const ANDROID_RULES: &[ApiRule] = &[
    ("Envia SMS por código", "alto", "Mensagens",
     "Pode gerar cobrança ou repassar códigos de verificação. Veja o número e o texto na função que chama.",
     1, &["android.telephony.SmsManager.sendTextMessage", "android.telephony.SmsManager.sendMultipartTextMessage"]),
    ("Carrega código de fora do APK", "alto", "Execução",
     "O app consegue baixar e executar código que não está neste arquivo. Descubra de onde vem o DEX carregado.",
     1, &["dalvik.system.DexClassLoader.<init>", "dalvik.system.PathClassLoader.<init>", "dalvik.system.InMemoryDexClassLoader.<init>"]),
    ("Executa comandos do sistema", "atencao", "Execução",
     "Usado para detectar root, coletar dados ou rodar binários embutidos.",
     1, &["java.lang.Runtime.exec", "java.lang.ProcessBuilder.start"]),
    ("Página web pode chamar código do app", "atencao", "WebView",
     "Uma página carregada nesse WebView ganha acesso aos métodos expostos. Confira se só conteúdo confiável é aberto.",
     1, &["android.webkit.WebView.addJavascriptInterface"]),
    ("Lê identificadores do aparelho", "atencao", "Privacidade",
     "IMEI, número e identificadores permitem rastrear a pessoa entre apps.",
     1, &["android.telephony.TelephonyManager.getDeviceId", "android.telephony.TelephonyManager.getImei", "android.telephony.TelephonyManager.getLine1Number", "android.telephony.TelephonyManager.getSubscriberId", "android.telephony.TelephonyManager.getSimSerialNumber"]),
    ("Obtém a localização", "info", "Privacidade",
     "Veja quando a coleta começa e para onde o resultado vai.",
     1, &["android.location.LocationManager.requestLocationUpdates", "android.location.LocationManager.getLastKnownLocation"]),
    ("Usa reflexão", "info", "Anti-análise",
     "Chamadas por nome escondem o destino. Muitas bibliotecas usam; código ofuscado usa bastante.",
     1, &["java.lang.reflect.Method.invoke"]),
    ("Usa criptografia", "info", "Criptografia",
     "Procure a chave perto da chamada: chave fixa no código é uma falha comum.",
     1, &["javax.crypto.Cipher.getInstance", "javax.crypto.spec.SecretKeySpec.<init>"]),
    ("Carrega biblioteca nativa", "info", "Execução",
     "Parte da lógica está em arquivos .so. Abra-os pela página Pacote para continuar a análise.",
     1, &["java.lang.System.loadLibrary", "java.lang.System.load"]),
];

const TEXT_RULES: &[(&str, &str, &str, &str, &str)] = &[
    (
        "Referência à inicialização automática",
        "atencao",
        "Persistência",
        "Chaves Run, tarefas agendadas e cron fazem um programa voltar a abrir sozinho.",
        r"(?i)CurrentVersion\\Run|schtasks|/etc/cron|\.config/autostart|/etc/systemd/system",
    ),
    (
        "PowerShell com sinais de download ou ocultação",
        "alto",
        "Execução",
        "Comando codificado, janela oculta e download direto para a memória são típicos de instaladores maliciosos.",
        r"(?i)powershell.{0,200}(?:-e(?:nc|ncodedcommand)?\s|-w(?:indowstyle)?\s+hidden|downloadstring|downloadfile|\biex\b|invoke-expression|bypass)",
    ),
    (
        "Tenta apagar cópias de segurança do Windows",
        "alto",
        "Destruição",
        "Apagar cópias de sombra impede recuperar arquivos. É um passo comum de ransomware.",
        r"(?i)vssadmin.{0,20}delete|wmic.{0,20}shadowcopy|wbadmin.{0,20}delete|bcdedit.{0,40}recoveryenabled",
    ),
    (
        "Procura sinais de máquina virtual ou de análise",
        "atencao",
        "Anti-análise",
        "O programa pode se comportar de outro jeito em um laboratório.",
        r"(?i)\b(?:vboxservice|vboxguest|vmtoolsd|vmwaretray|sbiedll|qemu-ga|wireshark\.exe|procmon\.exe|x64dbg|ollydbg|frida-server)\b",
    ),
    (
        "Credencial ou chave escrita no arquivo",
        "alto",
        "Segredos",
        "Qualquer pessoa com o arquivo consegue ler. Se o programa for seu, troque a chave e tire-a do código.",
        r"(?:^|[^0-9A-Za-z+/])AKIA[0-9A-Z]{16}(?:$|[^0-9A-Za-z+/])|gh[pousr]_[0-9A-Za-z]{36}|-----BEGIN [A-Z ]*PRIVATE KEY-----.|xox[baprs]-[0-9A-Za-z-]{10,}",
    ),
    (
        "Chave de API do Google no arquivo",
        "info",
        "Segredos",
        "Costuma ser esperada em apps, mas precisa estar restrita no painel do Google.",
        r"AIza[0-9A-Za-z_-]{35}",
    ),
    (
        "Endereço .onion (rede Tor)",
        "alto",
        "Rede",
        "Serviços ocultos são usados para esconder servidores de controle e páginas de resgate.",
        r"\b[a-z2-7]{16,56}\.onion\b",
    ),
    (
        "Verifica se o aparelho tem root",
        "info",
        "Anti-análise",
        "Apps de banco fazem isso por segurança. Para estudar o app, é a primeira checagem que você vai encontrar.",
        r"^/(?:system|sbin|data)/.{0,30}/su$|com\.topjohnwu\.magisk|eu\.chainfire\.supersu",
    ),
];

const AES_SBOX: &[u8] =
    &[0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76];
const SHA256_K: &[u8] = &[0x98, 0x2f, 0x8a, 0x42, 0x91, 0x44, 0x37, 0x71, 0xcf, 0xfb, 0xc0, 0xb5];

pub fn evaluate(a: &Analysis) -> Vec<Finding> {
    let mut out = Vec::new();
    apis(a, &mut out);
    texts(a, &mut out);
    match a.kind {
        Kind::Apk => package(a, &mut out),
        Kind::Pe | Kind::Dotnet | Kind::Elf => structure(a, &mut out),
        _ => {}
    }
    constants(a, &mut out);
    if a.python.is_some() {
        out.push(finding(
            "Programa em Python dentro do executável",
            "info",
            "Empacotamento",
            "As funções e os textos deste arquivo são do carregador do PyInstaller, igual em todo programa feito assim. Extraia o Python para ver o que o autor escreveu.",
            Vec::new(),
        ));
    }
    out.sort_by_key(|f| ["alto", "atencao", "info"].iter().position(|l| *l == f.level));
    out
}

/// "CreateFileW" e "CreateFileA" são a mesma API com texto diferente.
pub fn base_name(name: &str) -> &str {
    let bytes = name.as_bytes();
    match bytes {
        [.., before, b'A' | b'W'] if before.is_ascii_lowercase() || before.is_ascii_digit() => &name[..name.len() - 1],
        _ => name,
    }
}

fn apis(a: &Analysis, out: &mut Vec<Finding>) {
    let native = a.native.is_some();
    let mut index: HashMap<String, Vec<&Import>> = HashMap::new();
    for import in &a.imports {
        let key =
            if native { base_name(&import.name).to_string() } else { format!("{}.{}", import.library, import.name) };
        index.entry(key).or_default().push(import);
    }
    let rules = if native { NATIVE_RULES } else { ANDROID_RULES };
    for (title, level, topic, explain, needed, names) in rules {
        let hits: Vec<&Import> = names.iter().filter_map(|n| index.get(*n)).map(|list| list[0]).collect();
        if hits.len() < *needed {
            continue;
        }
        out.push(Finding {
            title: (*title).into(),
            level,
            topic,
            explain: (*explain).into(),
            evidence: hits
                .iter()
                .map(|i| Evidence {
                    label: if native {
                        i.name.clone()
                    } else {
                        format!("{}.{}", i.library.rsplit('.').next().unwrap_or(""), i.name)
                    },
                    kind: "import",
                    target: format!("0x{:x}", i.id),
                })
                .collect(),
        });
    }
}

fn texts(a: &Analysis, out: &mut Vec<Finding>) {
    for (title, level, topic, explain, pattern) in TEXT_RULES {
        let regex = Regex::new(pattern).expect("regra de texto válida");
        let evidence: Vec<Evidence> = a
            .strings
            .iter()
            .enumerate()
            .filter(|(_, text)| regex.is_match(&text.value))
            .take(12)
            .map(|(index, text)| Evidence {
                label: text.value.chars().take(120).collect(),
                kind: "string",
                target: index.to_string(),
            })
            .collect();
        if !evidence.is_empty() {
            out.push(Finding { title: (*title).into(), level, topic, explain: (*explain).into(), evidence });
        }
    }
}

fn finding(title: &str, level: &'static str, topic: &'static str, explain: &str, evidence: Vec<Evidence>) -> Finding {
    Finding { title: title.into(), level, topic, explain: explain.into(), evidence }
}

fn structure(a: &Analysis, out: &mut Vec<Finding>) {
    let section = |s: &Section| Evidence {
        label: format!("{} ({}, entropia {:.2})", s.name, s.perms, s.entropy),
        kind: "section",
        target: format!("0x{:x}", s.offset),
    };
    let packed: Vec<Evidence> =
        a.sections.iter().filter(|s| s.executable() && s.size > 4096 && s.entropy > 7.2).map(section).collect();
    if !packed.is_empty() {
        out.push(finding(
            "Código provavelmente compactado ou cifrado", "alto", "Empacotamento",
            "Código comum fica entre 5,5 e 6,7 de entropia. Acima de 7,2, o que está no disco é um pacote que só se abre na memória, então a análise estática mostra apenas o desempacotador.",
            packed,
        ));
    }
    let writable: Vec<Evidence> = a.sections.iter().filter(|s| s.perms == "rwx" && s.vsize > 0).map(section).collect();
    if !writable.is_empty() {
        out.push(finding(
            "Seção que pode ser escrita e executada", "atencao", "Empacotamento",
            "Permite alterar o próprio código enquanto roda. Empacotadores precisam disso; compiladores comuns não geram.",
            writable,
        ));
    }
    if let Some(entry) = a.native.as_ref().and_then(|n| n.entry) {
        let last = a.sections.iter().rfind(|s| s.va != 0);
        if let Some(s) = a
            .section_at(entry)
            .filter(|s| a.kind == Kind::Pe && a.sections.len() > 2 && Some(s.va) == last.map(|l| l.va))
        {
            out.push(finding(
                "O programa começa na última seção",
                "atencao",
                "Empacotamento",
                "Compiladores colocam o início em .text. Começar no fim sugere código acrescentado depois.",
                vec![section(s)],
            ));
        }
    }
    if a.kind == Kind::Pe && a.imports.len() < 12 && a.bytes.len() > 40_000 {
        out.push(finding(
            "Pouquíssimas importações", "atencao", "Anti-análise",
            "Programas deste tamanho costumam importar dezenas de funções. As demais podem ser resolvidas em tempo de execução.",
            vec![],
        ));
    }
}

fn package(a: &Analysis, out: &mut Vec<Finding>) {
    let Some(p) = &a.package else { return };
    let item = |label: String| Evidence { label, kind: "package", target: String::new() };
    if p.id.is_empty() {
        return;
    }
    if p.debuggable {
        out.push(finding("App em modo de depuração", "alto", "Configuração",
            "Com debuggable ativo, qualquer pessoa com o aparelho conectado lê dados internos do app. Não deveria chegar a usuários.",
            vec![item("android:debuggable=\"true\"".into())]));
    }
    if p.cleartext {
        out.push(finding(
            "Permite conexões sem criptografia",
            "atencao",
            "Rede",
            "O app aceita HTTP comum, que pode ser lido e alterado por quem está na mesma rede.",
            vec![item(format!("usesCleartextTraffic (Android alvo: API {})", p.target_sdk))],
        ));
    }
    if p.allow_backup {
        out.push(finding(
            "Dados podem sair pelo backup",
            "info",
            "Configuração",
            "Com allowBackup ativo, dados internos entram no backup do aparelho.",
            vec![item("android:allowBackup".into())],
        ));
    }
    if p.schemes == ["v1 (JAR)"] {
        out.push(finding(
            "Assinado só com o esquema antigo",
            "atencao",
            "Assinatura",
            "Só com v1, versões antigas do Android aceitam APKs alterados (falha Janus, CVE-2017-13156).",
            vec![item("v1 (JAR)".into())],
        ));
    }
    let open: Vec<Evidence> = p
        .components
        .iter()
        .filter(|c| c.exported && c.permission.is_empty() && c.name != p.main_activity)
        .take(30)
        .map(|c| item(format!("{}: {}", c.kind, c.name)))
        .collect();
    if !open.is_empty() {
        out.push(finding("Componentes abertos a outros apps", "atencao", "Superfície de ataque",
            "Qualquer app instalado pode chamar estes componentes, porque nenhuma permissão é exigida. É um bom ponto de partida para procurar falhas.",
            open));
    }
    let sensitive: Vec<Evidence> = p
        .permissions
        .iter()
        .filter(|x| x.sensitive)
        .map(|x| item(format!("{}: {}", x.name.rsplit('.').next().unwrap_or(""), x.explain)))
        .collect();
    if !sensitive.is_empty() {
        out.push(finding(
            "Pede permissões sensíveis",
            if sensitive.len() > 6 { "atencao" } else { "info" },
            "Privacidade",
            "Compare cada permissão com o que o app diz fazer.",
            sensitive,
        ));
    }
}

fn constants(a: &Analysis, out: &mut Vec<Finding>) {
    if a.native.is_none() {
        return;
    }
    let mut evidence = Vec::new();
    for (name, bytes) in [("Tabela S-box do AES", AES_SBOX), ("Constantes do SHA-256", SHA256_K)] {
        if let Some(at) = find(&a.bytes, bytes, 0) {
            evidence.push(Evidence { label: name.into(), kind: "section", target: format!("0x{at:x}") });
        }
    }
    if !evidence.is_empty() {
        out.push(finding(
            "Algoritmo de criptografia embutido",
            "info",
            "Criptografia",
            "Estas tabelas identificam o algoritmo mesmo sem nomes de funções. Quem as lê é a rotina de cifra ou hash.",
            evidence,
        ));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn junta_variantes_a_e_w_da_mesma_api() {
        assert_eq!(base_name("CreateProcessW"), "CreateProcess");
        assert_eq!(base_name("ShellExecuteExA"), "ShellExecuteEx");
        assert_eq!(base_name("WSA"), "WSA");
        assert_eq!(base_name("DDA"), "DDA");
    }

    #[test]
    fn todas_as_regras_de_texto_compilam() {
        for rule in TEXT_RULES {
            assert!(Regex::new(rule.4).is_ok(), "{}", rule.0);
        }
    }
}
