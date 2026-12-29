/* Programa de treino usado nas imagens do README. Só confere uma senha.
   Compilar com o MinGW: gcc -O2 -s crackme.c -o crackme.exe */
#include <stdio.h>
#include <string.h>
#include <windows.h>

int confere(const char *senha) {
    return strcmp(senha, "senha-secreta") == 0;
}

/* Só abre a chave para leitura: serve para o app mostrar o sinal de inicialização automática. */
void inicializacao(void) {
    HKEY chave;
    RegOpenKeyExA(HKEY_CURRENT_USER, "Software\\Microsoft\\Windows\\CurrentVersion\\Run", 0, KEY_READ,
                  &chave);
}

int main(int argc, char **argv) {
    if (IsDebuggerPresent()) puts("depurador detectado");
    if (argc > 1 && confere(argv[1])) {
        MessageBoxW(0, L"Acesso liberado", L"Laboratório", 0);
        puts("http://exemplo.com/api/v1");
    } else {
        puts("Acesso negado");
    }
    inicializacao();
    return 0;
}
