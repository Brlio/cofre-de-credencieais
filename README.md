<p align="center">
  <img src="assets/cofre.png" width="96" alt="Cofre">
</p>

<h1 align="center">Cofre</h1>

<p align="center">
  Gerenciador de senhas para Windows: local, criptografado e simples.
</p>

<p align="center">
  <img src="docs/screenshot.png" alt="Tela principal do Cofre" width="820">
</p>

## Recursos

- **100% local**: nada vai para a internet. Os dados ficam em `%APPDATA%\Cofre`.
- **Criptografia forte**: AES-256-GCM, com chave derivada da senha mestra por scrypt.
- **Salvamento automático** a cada alteração, com backup da versão anterior.
- **Bloqueio automático** ao minimizar e após 1 minuto sem uso (configurável).
- **Windows Hello** (rosto, digital ou PIN) para desbloquear, opcional.
- **Vários tipos de item**: Login, Cartão, Banco, Wi-Fi, Documento, Nota segura e Outro.
- **Campos personalizados**, anotações, favoritos, busca e filtro por categoria.
- **Gerador de senhas** com medidor de força.
- **Área de transferência segura**: o que você copia é apagado em 30 s e não entra no histórico do Windows (Win+V).
- Proteção contra tentativas repetidas de senha.

## Download

Baixe o `Cofre.exe` na página de [Releases](../../releases) e abra. Não precisa instalar nada.

> O Windows pode mostrar "O Windows protegeu o computador", porque o executável não é assinado.
> Clique em **Mais informações → Executar assim mesmo**.

## Rodar a partir do código

Requisitos: Windows 10/11 e Python 3 (testado com o 3.15).

```powershell
py -m pip install -r requirements.txt
pyw cofre.py
```

## Gerar o executável

```powershell
powershell -ExecutionPolicy Bypass -File build.ps1
```

O arquivo sai em `dist\Cofre.exe`.

## Como funciona a segurança

| Item | Detalhe |
|---|---|
| Derivação da chave | scrypt (N=2¹⁷, r=8, p=1) com sal aleatório de 16 bytes |
| Cifra | AES-256-GCM, nonce novo a cada salvamento |
| Arquivo | `cofre.vault` (JSON com sal, nonce e texto cifrado) |
| Windows Hello | a chave do cofre é guardada com DPAPI (só o seu usuário do Windows lê) e liberada após a verificação do Hello |

A senha mestra **não pode ser recuperada**. Se ela for esquecida, os dados não podem ser abertos.

Com o Windows Hello ativado, quem tiver acesso à sua conta do Windows já logada consegue, em teoria, obter a chave do cofre. Para segurança máxima, use só a senha mestra.

## Backup

Copie `%APPDATA%\Cofre\cofre.vault` para um pendrive ou para a nuvem. O arquivo é criptografado. Para restaurar em outro PC, coloque-o na mesma pasta.

## Atalhos

| Tecla | Ação |
|---|---|
| `Ctrl+N` | Nova entrada |
| `Ctrl+F` | Buscar |
| `Ctrl+L` | Bloquear |

## Diagnóstico

```powershell
Cofre.exe --diagnostico
```

Verifica a criptografia, a proteção do Windows e o Windows Hello neste PC.

A variável de ambiente `COFRE_DIR` permite usar outra pasta de dados (útil para testes ou para uso portátil).
